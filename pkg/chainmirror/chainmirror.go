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
	"crypto/ed25519"
	"crypto/sha256"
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

	"github.com/xhelix/xhelix/pkg/chain"
)

// Manifest is the wire-format tuple pushed per batch.
type Manifest struct {
	Version      int       `json:"version"`  // mirror manifest protocol (2)
	HostID       string    `json:"host_id"`  // operator-configured logical host identity
	Sequence     uint64    `json:"sequence"` // 1-based sequence (BatchID + 1)
	BatchID      uint64    `json:"batch_id"`
	EventCount   uint32    `json:"event_count"`
	StartTime    time.Time `json:"start_time"`
	EndTime      time.Time `json:"end_time"`
	PrevHashHex  string    `json:"prev_hash_hex"` // previous chain tail
	BodyHashHex  string    `json:"body_hash_hex"`
	HashHex      string    `json:"hash_hex"` // local SHA-256(header || body); receiver cannot recompute without body
	HostKeyIDHex string    `json:"host_key_id_hex"`
	SignatureHex string    `json:"sig_hex"` // ed25519 signature over PrevHash || BodyHash
	PubKeyHex    string    `json:"pub_hex"` // self-contained key; receiver must pin it to HostID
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
	// MaxQueue bounds retries for clients without a durable Outbox. When an
	// Outbox is enabled, its independent disk bounds govern pending records.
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

	queueMu   sync.Mutex
	queue     []*Manifest
	drainGate chan struct{}
	inFlight  chan struct{}
	lifeMu    sync.Mutex
	closed    bool
	workers   sync.WaitGroup
	waitDone  chan struct{}
	outbox    *Outbox

	receiptMu      sync.Mutex
	receiptChanged chan struct{}
	receipts       map[uint64]receiptResult
	receiptOrder   []uint64

	stats struct {
		pushed      atomic.Uint64
		failed      atomic.Uint64
		dropped     atomic.Uint64
		lastSeq     atomic.Uint64
		warningGaps atomic.Uint64
	}
}

const receiptCacheLimit = 4096

type receiptResult struct {
	receipt  Receipt
	conflict bool
	rejected bool
}

// ErrReceiptMismatch means the mirror returned a receipt for this sequence,
// but its tail hash did not match the requested manifest (or receipts for the
// same sequence conflicted).
var ErrReceiptMismatch = errors.New("chain mirror receipt does not match requested manifest")

// New constructs a Pusher. URL == "" gives a disabled (no-op) pusher
// so the daemon's call sites don't need branches.
func New(cfg Config, alarm AlarmFn) (*Pusher, error) {
	requestedHostID := cfg.HostID
	cfg = Defaults(cfg)
	p := &Pusher{cfg: cfg, alarm: alarm, receiptChanged: make(chan struct{}), receipts: make(map[uint64]receiptResult)}
	if cfg.URL == "" {
		return p, nil
	}
	if strings.TrimSpace(requestedHostID) == "" || requestedHostID != strings.TrimSpace(requestedHostID) {
		return nil, errors.New("chain mirror requires an explicit configured host id")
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
	p.drainGate = make(chan struct{}, 1)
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

// NoteGap records a known local sequence hole. It is intentionally sticky for
// this process and prevents Close from reporting a healthy complete mirror.
func (p *Pusher) NoteGap(reason string, gap uint64) {
	p.stats.warningGaps.Add(max(uint64(1), gap))
	if p.alarm != nil {
		p.alarm(reason, gap)
	}
}

// EnableOutbox attaches a disk-backed retry store. Call before Push or Drain.
// Existing entries are replayed by Drain; callers should reconcile retained
// local chain batches before starting event sources.
func (p *Pusher) EnableOutbox(o *Outbox) error {
	if p == nil || p.Disabled() || o == nil {
		return errors.New("outbox requires an enabled pusher")
	}
	p.lifeMu.Lock()
	if p.closed || p.outbox != nil {
		p.lifeMu.Unlock()
		return errors.New("outbox must be enabled exactly once before pusher use")
	}
	p.outbox = o
	warnings := o.WarningGaps()
	if warnings != 0 {
		p.stats.warningGaps.Store(warnings)
	}
	p.lifeMu.Unlock()
	if warnings != 0 && p.alarm != nil {
		p.alarm("mirror has persisted sequence-gap warning(s) from prior receipts", warnings)
	}
	return nil
}

// Push submits one manifest without blocking the caller. Failures are counted
// and sent to AlarmFn; saturation enters the bounded retry queue. The local
// signed chain remains authoritative while the mirror is unavailable.
func (p *Pusher) Push(ctx context.Context, m Manifest) {
	if p.Disabled() {
		return
	}
	m.Version = 2
	if m.HostID == "" {
		m.HostID = p.cfg.HostID
	}
	if m.FlushedAt.IsZero() {
		m.FlushedAt = time.Now().UTC()
	}
	if m.HostID != p.cfg.HostID || !validManifest(m) {
		p.stats.failed.Add(1)
		p.stats.dropped.Add(1)
		if p.alarm != nil {
			p.alarm("invalid chain mirror manifest rejected", 0)
		}
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p.lifeMu.Lock()
	if p.closed {
		p.lifeMu.Unlock()
		p.stats.failed.Add(1)
		p.stats.dropped.Add(1)
		if p.alarm != nil {
			p.alarm("chain mirror push rejected after close", 0)
		}
		return
	}
	if p.outbox != nil {
		if err := p.outbox.Put(m); err != nil {
			p.lifeMu.Unlock()
			p.stats.failed.Add(1)
			p.stats.dropped.Add(1)
			if p.alarm != nil {
				p.alarm("chain mirror durable outbox rejected manifest: "+err.Error(), 1)
			}
			return
		}
		if p.outbox.IsCheckpointed(m.Sequence) {
			p.lifeMu.Unlock()
			return
		}
	}
	select {
	case p.inFlight <- struct{}{}:
		p.workers.Add(1)
		p.lifeMu.Unlock()
		go func() {
			defer p.workers.Done()
			defer func() { <-p.inFlight }()
			p.pushOne(ctx, m)
		}()
	default:
		reason, gap := p.queueRetry(m, errors.New("mirror in-flight capacity reached"))
		p.lifeMu.Unlock()
		if reason != "" && p.alarm != nil {
			p.alarm(reason, gap)
		}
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
	if decoder.Decode(new(any)) != io.EOF || r.Sequence != m.Sequence || !validHash(r.TailHashHex) || r.StoredAt.IsZero() {
		p.stats.failed.Add(1)
		p.stats.dropped.Add(1)
		if p.alarm != nil {
			p.alarm(fmt.Sprintf("mirror receipt mismatch seq=%d local=%s remote=%s",
				m.Sequence, m.HashHex, r.TailHashHex), 0)
		}
		return
	}
	if r.TailHashHex != m.HashHex {
		p.rememberReceipt(r, false)
		p.stats.failed.Add(1)
		p.stats.dropped.Add(1)
		if p.alarm != nil {
			p.alarm(fmt.Sprintf("mirror receipt mismatch seq=%d local=%s remote=%s", m.Sequence, m.HashHex, r.TailHashHex), 0)
		}
		return
	}
	p.stats.pushed.Add(1)
	p.stats.lastSeq.Store(m.Sequence)
	if r.WarningGap != 0 {
		p.stats.warningGaps.Add(r.WarningGap)
		if p.alarm != nil {
			p.alarm(fmt.Sprintf("mirror accepted sequence %d with warning gap", m.Sequence), r.WarningGap)
		}
	}
	if p.outbox != nil {
		if err := p.outbox.Ack(m, r); err != nil {
			p.stats.failed.Add(1)
			if p.alarm != nil {
				p.alarm("chain mirror receipt could not be durably recorded: "+err.Error(), 1)
			}
			return
		}
	}
	p.rememberReceipt(r, true)
}

// WaitForReceipt waits until this pusher has observed and accepted an exact
// receipt for sequence/hash. The result is retained in a bounded recent cache,
// so a receipt completed before the caller starts waiting is still returned.
func (p *Pusher) WaitForReceipt(ctx context.Context, sequence uint64, hash string) (Receipt, error) {
	if p == nil || p.Disabled() {
		return Receipt{}, errors.New("chain mirror is disabled")
	}
	if sequence == 0 || !validHash(hash) {
		return Receipt{}, errors.New("invalid chain mirror receipt wait identity")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		p.receiptMu.Lock()
		result, ok := p.receipts[sequence]
		changed := p.receiptChanged
		p.receiptMu.Unlock()
		if ok {
			if result.rejected || result.conflict || result.receipt.TailHashHex != hash {
				return Receipt{}, fmt.Errorf("sequence %d: %w", sequence, ErrReceiptMismatch)
			}
			return result.receipt, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return Receipt{}, ctx.Err()
		}
	}
}

func (p *Pusher) rememberReceipt(r Receipt, accepted bool) {
	p.receiptMu.Lock()
	defer p.receiptMu.Unlock()
	if old, ok := p.receipts[r.Sequence]; ok {
		if old.receipt.TailHashHex != r.TailHashHex {
			old.conflict = true
			p.receipts[r.Sequence] = old
		}
	} else {
		p.receipts[r.Sequence] = receiptResult{receipt: r, rejected: !accepted}
		p.receiptOrder = append(p.receiptOrder, r.Sequence)
		for len(p.receiptOrder) > receiptCacheLimit {
			seq := p.receiptOrder[0]
			p.receiptOrder = p.receiptOrder[1:]
			delete(p.receipts, seq)
		}
	}
	close(p.receiptChanged)
	p.receiptChanged = make(chan struct{})
}

func (p *Pusher) enqueueRetry(m Manifest, cause error) {
	reason, gap := p.queueRetry(m, cause)
	if reason != "" && p.alarm != nil {
		p.alarm(reason, gap)
	}
}

func (p *Pusher) queueRetry(m Manifest, cause error) (string, uint64) {
	p.stats.failed.Add(1)
	if p.outbox != nil {
		return fmt.Sprintf("chain mirror retry remains in durable outbox seq=%d (cause: %v)", m.Sequence, cause), 1
	}
	p.queueMu.Lock()
	if len(p.queue) >= p.cfg.MaxQueue {
		queued := len(p.queue)
		p.queueMu.Unlock()
		p.stats.dropped.Add(1)
		return fmt.Sprintf("mirror queue overflow (drop seq=%d): %v", m.Sequence, cause), uint64(queued)
	}
	p.queue = append(p.queue, &m)
	queued := len(p.queue)
	p.queueMu.Unlock()
	if queued == 1 {
		return fmt.Sprintf("mirror unreachable, queueing (cause: %v)", cause), uint64(queued)
	}
	return "", 0
}

// Drain attempts to push every queued manifest. Run from a
// periodic ticker (every ~30s). Manifests still failing stay
// queued.
func (p *Pusher) Drain(ctx context.Context) error {
	if p.Disabled() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case p.drainGate <- struct{}{}:
		defer func() { <-p.drainGate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	var durable []Manifest
	if p.outbox != nil {
		durable = p.outbox.Pending()
	}
	p.queueMu.Lock()
	attempts := len(p.queue) // each item pending at entry gets at most one retry
	if p.outbox != nil {
		attempts = len(durable)
	}
	p.queueMu.Unlock()
	for i := 0; i < attempts; i++ {
		select {
		case p.inFlight <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		if p.outbox != nil {
			m := durable[i]
			p.pushOne(ctx, m)
			<-p.inFlight
			if err := ctx.Err(); err != nil {
				return err
			}
			continue
		}
		p.queueMu.Lock()
		if len(p.queue) == 0 {
			p.queueMu.Unlock()
			<-p.inFlight
			return nil
		}
		m := p.queue[0]
		p.queue = p.queue[1:]
		p.queueMu.Unlock()
		p.pushOne(ctx, *m)
		<-p.inFlight
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Close fences new pushes, joins all previously admitted asynchronous calls,
// and gives each queued retry exactly one final attempt. Callers must stop and
// join periodic Drain loops first. A nil result means all admitted manifests
// received a matching remote receipt; it does not establish completeness for
// manifests previously dropped or authenticate remote storage beyond TLS.
func (p *Pusher) Close(ctx context.Context) error {
	if p == nil || p.Disabled() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p.lifeMu.Lock()
	p.closed = true
	if p.waitDone == nil {
		p.waitDone = make(chan struct{})
		go func(done chan struct{}) {
			p.workers.Wait()
			close(done)
		}(p.waitDone)
	}
	done := p.waitDone
	p.lifeMu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return fmt.Errorf("wait for in-flight chain mirror pushes: %w", ctx.Err())
	}
	if err := p.Drain(ctx); err != nil {
		return fmt.Errorf("drain chain mirror retries: %w", err)
	}
	if stats := p.Stats(); stats.QueueLen != 0 {
		return fmt.Errorf("chain mirror close left %d retry manifests queued", stats.QueueLen)
	}
	if dropped := p.stats.dropped.Load(); dropped != 0 {
		return fmt.Errorf("chain mirror dropped %d manifests; remote completeness is not established", dropped)
	}
	if gaps := p.Stats().WarningGaps; gaps != 0 {
		return fmt.Errorf("mirror reported %d sequence gap(s); remote completeness is not established", gaps)
	}
	return nil
}

func validHash(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validManifest(m Manifest) bool {
	if m.Version != 2 || m.HostID == "" || len(m.HostID) > 256 || strings.ContainsAny(m.HostID, "\x00\r\n") || m.Sequence == 0 || m.BatchID == ^uint64(0) || m.Sequence != m.BatchID+1 || m.EventCount == 0 || m.StartTime.IsZero() || m.EndTime.IsZero() || m.FlushedAt.IsZero() || !validHash(m.PrevHashHex) || !validHash(m.HashHex) || !validHash(m.BodyHashHex) {
		return false
	}
	if len(m.SignatureHex) != 128 || len(m.PubKeyHex) != 64 || len(m.HostKeyIDHex) != 32 {
		return false
	}
	sig, err := hex.DecodeString(m.SignatureHex)
	if err != nil {
		return false
	}
	pub, err := hex.DecodeString(m.PubKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	keyID, err := hex.DecodeString(m.HostKeyIDHex)
	if err != nil || len(keyID) != 16 {
		return false
	}
	keyHash := sha256.Sum256(pub)
	if !bytes.Equal(keyID, keyHash[:16]) {
		return false
	}
	prev, _ := hex.DecodeString(m.PrevHashHex)
	bodyHash, _ := hex.DecodeString(m.BodyHashHex)
	var p32, b32 [32]byte
	var k16 [16]byte
	copy(p32[:], prev)
	copy(b32[:], bodyHash)
	copy(k16[:], keyID)
	// v2 signatures also cover batch id, times, count and key id; legacy ones do not.
	return chain.VerifyBatchSignature(ed25519.PublicKey(pub), m.BatchID, m.StartTime, m.EndTime, m.EventCount, p32, b32, k16, sig)
}

// Stats exposes counters for the dashboard / Witness'd config.
type Stats struct {
	Pushed, Failed, Dropped uint64
	LastSeq, WarningGaps    uint64
	QueueLen                int
}

func (p *Pusher) Stats() Stats {
	if p.outbox != nil {
		qlen := len(p.outbox.Pending())
		gaps := p.stats.warningGaps.Load()
		if stored := p.outbox.WarningGaps(); stored > gaps {
			gaps = stored
		}
		return Stats{Pushed: p.stats.pushed.Load(), Failed: p.stats.failed.Load(), Dropped: p.stats.dropped.Load(), LastSeq: p.stats.lastSeq.Load(), WarningGaps: gaps, QueueLen: qlen}
	}
	p.queueMu.Lock()
	qlen := len(p.queue)
	p.queueMu.Unlock()
	return Stats{
		Pushed:      p.stats.pushed.Load(),
		Failed:      p.stats.failed.Load(),
		Dropped:     p.stats.dropped.Load(),
		LastSeq:     p.stats.lastSeq.Load(),
		WarningGaps: p.stats.warningGaps.Load(),
		QueueLen:    qlen,
	}
}
