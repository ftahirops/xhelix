// Package chainmirror implements a client-side off-host chain mirror
// prototype. A configured push sends a (sequence, prev-hash, current-hash,
// signed-manifest) tuple over mutually-authenticated TLS and checks a bounded
// receipt. This repository does not ship or wire an independent receiver, so
// this package alone does not establish remote anchoring or completeness.
//
// Compromise of the victim host can no longer rewrite history
// without ALSO compromising the mirror (different blast radius)
// or denying the push (which itself alarms — the gap IS the
// signal).
//
// This package provides:
//   - Pusher: client-side push pipeline
//   - Manifest: the on-the-wire tuple
//   - mTLS config with operator-supplied cert/key
//   - Backoff + retry with bounded queue
//
// The receiver and its independently administered durable log remain an
// external integration requirement.
package chainmirror

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Manifest is the wire-format tuple pushed per batch.
type Manifest struct {
	Version      int       `json:"version"`       // protocol version (1)
	HostID       string    `json:"host_id"`       // logical host name
	Sequence     uint64    `json:"sequence"`      // batch # within the chain
	PrevHashHex  string    `json:"prev_hash_hex"` // hash of batch N-1 (or "")
	HashHex      string    `json:"hash_hex"`      // hash of THIS batch
	SignatureHex string    `json:"sig_hex"`       // ed25519 sig over hash
	PubKeyHex    string    `json:"pub_hex"`       // matching pubkey (for rotation)
	FlushedAt    time.Time `json:"flushed_at"`
}

// Receipt is what the mirror returns after persisting a manifest.
type Receipt struct {
	Sequence    uint64    `json:"sequence"`
	TailHashHex string    `json:"tail_hash_hex"` // mirror's own tail
	StoredAt    time.Time `json:"stored_at"`
	WarningGap  uint64    `json:"warning_gap,omitempty"` // if N seq > local prev
}

// Config bundles the operator-supplied push targets.
type Config struct {
	// URL is the mirror endpoint, e.g.
	// "https://chain-mirror.internal.example/v1/append".
	// Empty URL → pusher disabled (no-op).
	URL string `yaml:"url"`
	// HostID identifies this xhelix instance to the mirror.
	HostID string `yaml:"host_id"`
	// ClientCert / ClientKey: mTLS material. Path to PEM files.
	ClientCert string `yaml:"client_cert"`
	ClientKey  string `yaml:"client_key"`
	// CABundle: PEM file of the mirror's CA, or "" to trust system roots.
	CABundle string `yaml:"ca_bundle"`
	// Timeout per push attempt.
	Timeout time.Duration `yaml:"timeout"`
	// MaxQueue is the in-memory bounded queue size for pending
	// pushes (when the mirror is unreachable). Excess pushes
	// trigger a "mirror-backlog" alarm.
	MaxQueue int `yaml:"max_queue"`
	// MaxInFlight bounds asynchronous network calls made by Push.
	MaxInFlight int `yaml:"max_in_flight"`
}

// Defaults applies a sane default config on top of user input.
func Defaults(c Config) Config {
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	if c.MaxQueue == 0 {
		c.MaxQueue = 1024
	}
	if c.MaxInFlight == 0 {
		c.MaxInFlight = 8
	}
	if c.HostID == "" {
		c.HostID = "unknown-host"
	}
	return c
}

// AlarmFn is the daemon-side hook for "mirror is unhealthy" events.
// Implementations should route the alarm through the alert bus.
type AlarmFn func(reason string, gap uint64)

// Pusher is the per-batch sender. Create one per xhelix process.
type Pusher struct {
	cfg    Config
	client *http.Client
	alarm  AlarmFn

	queueMu  sync.Mutex
	queue    []*Manifest
	drainMu  sync.Mutex
	inFlight chan struct{}

	stats struct {
		pushed  atomic.Uint64
		failed  atomic.Uint64
		dropped atomic.Uint64
		lastSeq atomic.Uint64
	}
}

// New constructs a Pusher. URL == "" gives a disabled (no-op) pusher
// so the daemon's call sites don't need branches.
func New(cfg Config, alarm AlarmFn) (*Pusher, error) {
	cfg = Defaults(cfg)
	p := &Pusher{cfg: cfg, alarm: alarm}
	if cfg.URL == "" {
		return p, nil
	}

	if cfg.MaxQueue < 1 || cfg.MaxQueue > 1<<20 || cfg.MaxInFlight < 1 || cfg.MaxInFlight > 128 || cfg.Timeout < time.Millisecond || cfg.Timeout > 5*time.Minute {
		return nil, errors.New("invalid chain mirror queue or in-flight limit")
	}
	if strings.TrimSpace(cfg.HostID) == "" || len(cfg.HostID) > 256 || strings.ContainsAny(cfg.HostID, "\x00\r\n") {
		return nil, errors.New("invalid chain mirror host id")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("chain mirror URL must be an https URL without user info or fragment")
	}
	if (cfg.ClientCert == "") != (cfg.ClientKey == "") || cfg.ClientCert == "" {
		return nil, errors.New("chain mirror requires a client certificate and key for mutual TLS")
	}
	cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("load chain mirror client identity: %w", err)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if cfg.CABundle != "" {
		pem, readErr := os.ReadFile(cfg.CABundle)
		if readErr != nil {
			return nil, fmt.Errorf("read chain mirror CA bundle: %w", readErr)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("chain mirror CA bundle contains no certificates")
		}
		tlsCfg.RootCAs = roots
	}
	p.inFlight = make(chan struct{}, cfg.MaxInFlight)
	p.client = &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			TLSClientConfig:    tlsCfg,
			DisableCompression: false,
			MaxIdleConns:       2,
			IdleConnTimeout:    30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return p, nil
}

// Disabled returns true if no URL is configured.
func (p *Pusher) Disabled() bool { return p.cfg.URL == "" }

// Push submits one manifest without blocking the caller. Failures are counted
// and sent to AlarmFn; saturation enters the bounded retry queue. The local
// signed chain remains authoritative while the mirror is unavailable.
func (p *Pusher) Push(ctx context.Context, m Manifest) {
	if p.Disabled() {
		return
	}
	m.Version = 1
	if m.HostID == "" {
		m.HostID = p.cfg.HostID
	}
	if m.FlushedAt.IsZero() {
		m.FlushedAt = time.Now().UTC()
	}
	if !validManifest(m) {
		p.stats.failed.Add(1)
		if p.alarm != nil {
			p.alarm("invalid chain mirror manifest rejected", 0)
		}
		return
	}
	select {
	case p.inFlight <- struct{}{}:
		go func() {
			defer func() { <-p.inFlight }()
			p.pushOne(ctx, m)
		}()
	default:
		p.enqueueRetry(m, errors.New("mirror in-flight capacity reached"))
	}
}

func (p *Pusher) pushOne(ctx context.Context, m Manifest) {
	body, err := json.Marshal(m)
	if err != nil {
		p.stats.failed.Add(1)
		return
	}
	req, err := http.NewRequestWithContext(ctx, "POST", p.cfg.URL,
		bytes.NewReader(body))
	if err != nil {
		p.stats.failed.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Xhelix-Host", m.HostID)

	resp, err := p.client.Do(req)
	if err != nil {
		p.enqueueRetry(m, fmt.Errorf("transport: %w", err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		p.enqueueRetry(m, fmt.Errorf("status %d: %s", resp.StatusCode, b))
		return
	}
	receiptBody, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil || len(receiptBody) > 64<<10 {
		p.enqueueRetry(m, errors.New("mirror receipt exceeds response budget"))
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(receiptBody))
	decoder.DisallowUnknownFields()
	var r Receipt
	if err := decoder.Decode(&r); err != nil {
		p.enqueueRetry(m, fmt.Errorf("decode receipt: %w", err))
		return
	}
	if decoder.Decode(new(any)) != io.EOF || r.Sequence != m.Sequence || r.TailHashHex != m.HashHex || !validHash(r.TailHashHex) || r.StoredAt.IsZero() {
		p.stats.failed.Add(1)
		if p.alarm != nil {
			p.alarm(fmt.Sprintf("mirror receipt mismatch seq=%d local=%s remote=%s",
				m.Sequence, m.HashHex, r.TailHashHex), 0)
		}
		return
	}
	p.stats.pushed.Add(1)
	p.stats.lastSeq.Store(m.Sequence)
}

func (p *Pusher) enqueueRetry(m Manifest, cause error) {
	p.stats.failed.Add(1)
	p.queueMu.Lock()
	if len(p.queue) >= p.cfg.MaxQueue {
		queued := len(p.queue)
		p.queueMu.Unlock()
		p.stats.dropped.Add(1)
		if p.alarm != nil {
			p.alarm(fmt.Sprintf("mirror queue overflow (drop seq=%d): %v",
				m.Sequence, cause), uint64(queued))
		}
		return
	}
	p.queue = append(p.queue, &m)
	queued := len(p.queue)
	p.queueMu.Unlock()
	if p.alarm != nil && queued == 1 {
		p.alarm(fmt.Sprintf("mirror unreachable, queueing (cause: %v)", cause),
			uint64(queued))
	}
}

// Drain attempts to push every queued manifest. Run from a
// periodic ticker (every ~30s). Manifests still failing stay
// queued.
func (p *Pusher) Drain(ctx context.Context) {
	if p.Disabled() {
		return
	}
	p.drainMu.Lock()
	defer p.drainMu.Unlock()
	p.queueMu.Lock()
	pending := p.queue
	p.queue = nil
	p.queueMu.Unlock()
	for _, m := range pending {
		p.pushOne(ctx, *m)
	}
}

func validHash(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validManifest(m Manifest) bool {
	if m.Version != 1 || m.HostID == "" || len(m.HostID) > 256 || strings.ContainsAny(m.HostID, "\x00\r\n") || m.Sequence == 0 || m.FlushedAt.IsZero() || !validHash(m.HashHex) {
		return false
	}
	if m.PrevHashHex != "" && !validHash(m.PrevHashHex) {
		return false
	}
	if len(m.SignatureHex) != 128 || len(m.PubKeyHex) != 64 {
		return false
	}
	if _, err := hex.DecodeString(m.SignatureHex); err != nil {
		return false
	}
	_, err := hex.DecodeString(m.PubKeyHex)
	return err == nil
}

// Stats exposes counters for the dashboard / Witness'd config.
type Stats struct {
	Pushed, Failed, Dropped uint64
	LastSeq                 uint64
	QueueLen                int
}

func (p *Pusher) Stats() Stats {
	p.queueMu.Lock()
	qlen := len(p.queue)
	p.queueMu.Unlock()
	return Stats{
		Pushed:   p.stats.pushed.Load(),
		Failed:   p.stats.failed.Load(),
		Dropped:  p.stats.dropped.Load(),
		LastSeq:  p.stats.lastSeq.Load(),
		QueueLen: qlen,
	}
}
