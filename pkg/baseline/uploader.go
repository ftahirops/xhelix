package baseline

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Uploader ships windows to a remote xhub. It is fail-soft: failed
// uploads are queued to disk so they retry across restarts; the
// agent never blocks waiting on the hub.
//
// Wire format is identical to baselinehub.Upload (we use a local
// definition to avoid importing the hub package — keeps the agent's
// build graph small).
type Uploader struct {
	cfg    UploaderConfig
	log    *slog.Logger
	client *http.Client

	mu         sync.Mutex // admission and worker accounting
	queueDir   string
	queueMu    sync.Mutex // publish complete files before the retry loop reads them
	ctx        context.Context
	cancel     context.CancelFunc
	stopParent func() bool
	started    bool
	stopping   bool
	active     int
	done       chan struct{}
	lastCohort CohortTags // last completed contextual metadata snapshot, under mu

	stats struct {
		queued   atomic.Uint64
		uploaded atomic.Uint64
		failed   atomic.Uint64
		bytes    atomic.Uint64
	}
}

// ErrUploaderClosed indicates network admission was closed by cancellation or
// Shutdown. Durable Push calls remain permitted for the next daemon's retry loop.
var ErrUploaderClosed = errors.New("baseline: uploader closed")

// UploaderConfig is the public knobs.
type UploaderConfig struct {
	URL                   string // https://xhub.example.com:18444
	HostTag               string
	RoleTag               string
	XhelixVer             string
	AuthToken             string
	UploadInterval        time.Duration // default 5m
	QueueDir              string        // for failed uploads
	TLSInsecureSkipVerify bool
	Logger                *slog.Logger
	// CohortFn, if set, is called on every POST to produce the
	// per-upload CohortTags. Returning a zero value is fine — the
	// hub treats empty cohort as "uncategorized." We use a closure
	// rather than a static value so operators can hot-reload
	// fleet_cohort config without restarting the agent.
	CohortFn func() CohortTags
	// CohortContextFn optionally fetches cohort metadata with the uploader's
	// lifetime context. It takes precedence over CohortFn. Fetches are admitted,
	// cancelled, and joined by Shutdown, including fetches in durable Push calls.
	// After cancellation, durable Push uses the last completed snapshot (or zero
	// tags), without starting another fetch. Legacy CohortFn should only resolve
	// local metadata; its signature cannot support cancellation of network I/O.
	CohortContextFn func(context.Context) CohortTags
	// VerdictFn, if set, is drained per upload to populate
	// Upload.VerdictSummary (counts since the last upload). Closure form
	// mirrors CohortFn for hot-reload-free wiring. Returning nil omits
	// the field. NOTE: the closure is expected to RESET (drain) its
	// source counter on each call, so it is invoked exactly once per
	// envelope build (see Push / uploadOnce). The drained counts then
	// travel with that envelope — including into the on-disk retry queue
	// if the POST fails — so a failed-then-retried upload does not lose
	// or double-count verdicts.
	VerdictFn func() *VerdictSummary
}

// VerdictSummary mirrors baselinehub.VerdictSummary. Duplicated here to
// keep pkg/baseline → pkg/baselinehub import-cycle-free (same rationale
// as CohortTags). JSON tags match the canonical type so the wire format
// is identical. Kept in lockstep with pkg/baselinehub/types.go.
type VerdictSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Total    int `json:"total"`
}

// CohortTags mirrors baselinehub.CohortTags. Duplicated here to keep
// pkg/baseline → pkg/baselinehub import-cycle-free. Kept in lockstep
// with the canonical definition in pkg/baselinehub/types.go.
type CohortTags struct {
	HostRole      string `json:"host_role,omitempty"`
	AppRole       string `json:"app_role,omitempty"`
	OSFamily      string `json:"os_family,omitempty"`
	PackageOrigin string `json:"package_origin,omitempty"`
	VersionFamily string `json:"version_family,omitempty"`
	Environment   string `json:"environment,omitempty"`
	ControlPanel  string `json:"control_panel,omitempty"`
	NetworkZone   string `json:"network_zone,omitempty"`
	Tenant        string `json:"tenant,omitempty"`
}

// uploadEnvelope mirrors baselinehub.Upload. Defined locally to keep
// pkg/baseline independent of pkg/baselinehub.
type uploadEnvelope struct {
	HostTag        string          `json:"host_tag"`
	RoleTag        string          `json:"role_tag,omitempty"`
	XhelixVer      string          `json:"xhelix_ver,omitempty"`
	UploadedAt     time.Time       `json:"uploaded_at"`
	Cohort         CohortTags      `json:"cohort,omitempty"`
	VerdictSummary *VerdictSummary `json:"verdict_summary,omitempty"`
	Windows        []*Window       `json:"windows"`
}

// NewUploader returns an unstarted uploader. Call Start() with the
// daemon's context to begin the retry loop.
func NewUploader(cfg UploaderConfig) (*Uploader, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("uploader: empty URL")
	}
	if cfg.HostTag == "" {
		return nil, fmt.Errorf("uploader: empty HostTag")
	}
	if cfg.UploadInterval <= 0 {
		cfg.UploadInterval = 5 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.QueueDir != "" {
		if err := os.MkdirAll(cfg.QueueDir, 0o700); err != nil {
			return nil, err
		}
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: cfg.TLSInsecureSkipVerify}
	ctx, cancel := context.WithCancel(context.Background())
	return &Uploader{
		cfg:      cfg,
		log:      cfg.Logger,
		queueDir: cfg.QueueDir,
		ctx:      ctx,
		cancel:   cancel,
		done:     make(chan struct{}),
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   tlsCfg,
				DisableKeepAlives: false,
			},
		},
	}, nil
}

// Push synchronously writes windows to the on-disk retry queue, without waiting
// for HTTP delivery. This remains available after Shutdown for final durable
// batches. Without QueueDir it starts an admitted, cancellable best-effort upload
// and returns ErrUploaderClosed if network admission has closed. Push before
// Start is supported in both modes. Callers must not mutate windows until their
// asynchronous no-queue upload has finished.
func (u *Uploader) Push(windows []*Window) error {
	if len(windows) == 0 {
		return nil
	}
	if u.queueDir == "" {
		// No queue dir = best-effort in-memory only.
		ctx, err := u.admit()
		if err != nil {
			return err
		}
		go func() {
			defer u.finished()
			u.uploadOnce(ctx, windows)
		}()
		return nil
	}
	env := uploadEnvelope{
		HostTag:    u.cfg.HostTag,
		RoleTag:    u.cfg.RoleTag,
		XhelixVer:  u.cfg.XhelixVer,
		UploadedAt: time.Now().UTC(),
		Cohort:     u.cohort(),
		Windows:    cohortWindows(windows),
	}
	// Drain the verdict tally into this envelope exactly once. The counts
	// now travel with this batch into the retry queue, so a failed POST
	// still preserves them.
	if u.cfg.VerdictFn != nil {
		env.VerdictSummary = u.cfg.VerdictFn()
	}
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	// Nanosecond timestamp + per-process counter so that even rapid
	// systemd restarts within the same UTC second don't collide and
	// silently overwrite a not-yet-uploaded batch from the prior run.
	// O_EXCL ensures any residual collision fails loudly rather than
	// truncating data.
	name := fmt.Sprintf("%s-%d.json",
		time.Now().UTC().Format("20060102T150405.000000000"),
		u.stats.queued.Add(1))
	path := filepath.Join(u.queueDir, name)
	u.queueMu.Lock()
	defer u.queueMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// Start launches the retry goroutine once and binds all network work (including
// no-queue Push calls admitted before Start) to ctx cancellation. Start after
// Shutdown or lifetime cancellation is a no-op.
func (u *Uploader) Start(ctx context.Context) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.started || u.stopping || u.ctx.Err() != nil {
		return
	}
	u.started = true
	// AfterFunc only cancels the lifetime context; no I/O runs in its callback.
	// Detach it when the retry worker exits to release the parent's references.
	stopParent := context.AfterFunc(ctx, u.cancel)
	u.stopParent = stopParent
	if ctx.Err() != nil {
		u.cancel()
	}
	u.active++
	go func() {
		defer u.finished()
		defer stopParent()
		u.loop(u.ctx)
	}()
}

func (u *Uploader) admit() (context.Context, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.stopping || u.ctx.Err() != nil {
		return nil, ErrUploaderClosed
	}
	u.active++
	return u.ctx, nil
}

func (u *Uploader) finished() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.active--
	u.finishShutdownLocked()
}

func (u *Uploader) finishShutdownLocked() {
	if u.stopping && u.active == 0 {
		select {
		case <-u.done:
			return
		default:
		}
		u.client.CloseIdleConnections()
		close(u.done)
	}
}

// Shutdown permanently closes network admission, cancels all admitted HTTP work,
// and joins the retry loop, no-queue uploads, and PullRare calls. Concurrent and
// repeated calls are safe, including before Start. ctx bounds only the wait;
// cancellation remains in effect after a deadline, and a later Shutdown may join.
// No waiter goroutines are created. Durable Push calls remain synchronous and
// caller-owned, and may persist final batches after Shutdown returns.
func (u *Uploader) Shutdown(ctx context.Context) error {
	u.mu.Lock()
	if !u.stopping {
		u.stopping = true
		u.cancel()
		if u.stopParent != nil {
			u.stopParent()
		}
	}
	u.finishShutdownLocked()
	u.mu.Unlock()
	select {
	case <-u.done:
		return nil
	default:
	}
	select {
	case <-u.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (u *Uploader) loop(ctx context.Context) {
	t := time.NewTicker(u.cfg.UploadInterval)
	defer t.Stop()
	// Try once immediately so the first batch ships fast.
	u.flushQueue(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			u.flushQueue(ctx)
		}
	}
}

// flushQueue tries to upload every queued file in age order. Stops
// on the first failure to avoid hammering a down hub. Successfully-
// uploaded files are deleted; failures stay for the next tick.
func (u *Uploader) flushQueue(ctx context.Context) {
	if u.queueDir == "" {
		return
	}
	entries, err := os.ReadDir(u.queueDir)
	if err != nil {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // alphabetic == chronological for our naming
	for _, name := range names {
		select {
		case <-ctx.Done():
			return
		default:
		}
		path := filepath.Join(u.queueDir, name)
		u.queueMu.Lock()
		body, err := os.ReadFile(path)
		u.queueMu.Unlock()
		if err != nil {
			continue
		}
		if err := u.send(ctx, body); err != nil {
			u.stats.failed.Add(1)
			u.log.Debug("uploader: send failed; will retry", "name", name, "err", err)
			return // back off; don't loop
		}
		_ = os.Remove(path)
		u.stats.uploaded.Add(1)
		u.stats.bytes.Add(uint64(len(body)))
	}
}

// uploadOnce is the admitted no-queue path, with no retry.
func (u *Uploader) uploadOnce(ctx context.Context, windows []*Window) {
	env := uploadEnvelope{
		HostTag:    u.cfg.HostTag,
		RoleTag:    u.cfg.RoleTag,
		XhelixVer:  u.cfg.XhelixVer,
		UploadedAt: time.Now().UTC(),
		Cohort:     u.cohort(),
		Windows:    cohortWindows(windows),
	}
	// Same drain-once semantics as Push (no-queue path).
	if u.cfg.VerdictFn != nil {
		env.VerdictSummary = u.cfg.VerdictFn()
	}
	body, err := json.Marshal(env)
	if err != nil {
		u.stats.failed.Add(1)
		return
	}
	if err := u.send(ctx, body); err != nil {
		u.stats.failed.Add(1)
		u.log.Debug("uploader: oneshot send failed", "err", err)
		return
	}
	u.stats.uploaded.Add(1)
	u.stats.bytes.Add(uint64(len(body)))
}

// cohort resolves the current CohortTags for this upload. Returns
// the zero value if no CohortFn is configured — the hub treats that
// as "uncategorized fleet."
func (u *Uploader) cohort() CohortTags {
	if u.cfg.CohortContextFn != nil {
		ctx, err := u.admit()
		if err != nil {
			u.mu.Lock()
			defer u.mu.Unlock()
			return u.lastCohort
		}
		defer u.finished()
		tags := u.cfg.CohortContextFn(ctx)
		u.mu.Lock()
		defer u.mu.Unlock()
		if ctx.Err() == nil {
			u.lastCohort = tags
		}
		return u.lastCohort
	}
	if u.cfg.CohortFn == nil {
		return CohortTags{}
	}
	return u.cfg.CohortFn()
}

func (u *Uploader) send(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		u.cfg.URL+"/api/upload", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if u.cfg.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+u.cfg.AuthToken)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("hub returned %d", resp.StatusCode)
	}
	return nil
}

// RareEndpoint mirrors baselinehub.RareEndpoint locally so this
// package doesn't import the hub package.
type RareEndpoint struct {
	Binary     string  `json:"binary"`
	Endpoint   string  `json:"endpoint"`
	HostsSeen  int     `json:"hosts_seen"`
	TotalHosts int     `json:"total_hosts"`
	Rarity     float64 `json:"rarity"`
}

// rareListResp matches baselinehub.RareList for unmarshalling.
type rareListResp struct {
	Binary       string         `json:"binary"`
	GeneratedAt  time.Time      `json:"generated_at"`
	TotalHosts   int            `json:"total_hosts"`
	RarityCutoff float64        `json:"rarity_cutoff"`
	Rare         []RareEndpoint `json:"rare"`
}

// PullRare fetches the cross-fleet rare-endpoint list for one binary.
// Returns (nil, nil) on a benign error so the caller can degrade
// silently when the hub is down — Phase 3 fleet correlation is
// enrichment, not a hard dependency. Returns ErrUploaderClosed when network
// admission has closed; admitted calls honor both ctx and uploader cancellation.
func (u *Uploader) PullRare(ctx context.Context, binary string) ([]RareEndpoint, error) {
	lifetime, err := u.admit()
	if err != nil {
		return nil, err
	}
	defer u.finished()
	// Honor both the caller's deadline and the uploader's shutdown cancellation.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)
	defer stop()
	defer cancel()
	if lifetime.Err() != nil {
		cancel()
	}
	if u.cfg.URL == "" {
		return nil, nil
	}
	endpoint := u.cfg.URL + "/api/rare/?binary=" + urlQueryEscape(binary)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if u.cfg.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+u.cfg.AuthToken)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, nil
	}
	var r rareListResp
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	return r.Rare, nil
}

// urlQueryEscape: avoid pulling net/url for one call.
func urlQueryEscape(s string) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			out = append(out, c)
		default:
			out = append(out, '%', hex[c>>4], hex[c&0xf])
		}
	}
	return string(out)
}

// Stats reports uploader counters.
type UploaderStats struct {
	Queued       uint64
	Uploaded     uint64
	Failed       uint64
	Bytes        uint64
	QueuedOnDisk int
}

func (u *Uploader) Stats() UploaderStats {
	out := UploaderStats{
		Queued:   u.stats.queued.Load(),
		Uploaded: u.stats.uploaded.Load(),
		Failed:   u.stats.failed.Load(),
		Bytes:    u.stats.bytes.Load(),
	}
	if u.queueDir != "" {
		entries, _ := os.ReadDir(u.queueDir)
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".json" {
				out.QueuedOnDisk++
			}
		}
	}
	return out
}

// Keep precise local peers and application/tenant context out of fleet
// uploads. Fleet endpoint cohorts retain their existing CIDR representation.
func cohortWindows(windows []*Window) []*Window {
	out := make([]*Window, 0, len(windows))
	for _, w := range windows {
		if w == nil {
			continue
		}
		copy := *w
		copy.Peers = nil
		copy.Subject = nil
		copy.DatabaseUsage = nil
		copy.LearningEvidence = nil
		copy.RelatedSHAs = nil
		copy.Syscalls = make(map[string]uint64, len(w.Syscalls))
		for key, count := range w.Syscalls {
			if !strings.HasPrefix(key, "runtime-database-v1:") && !strings.HasPrefix(key, "runtime-secret-v1:") {
				copy.Syscalls[key] = count
			}
		}
		out = append(out, &copy)
	}
	return out
}
