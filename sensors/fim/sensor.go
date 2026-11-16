// Package fim implements the Sensor interface for file-integrity monitoring.
//
// It wraps pkg/fim baseline + periodic verify, emitting events when files
// change, are removed, or are added outside the baseline.
package fim

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/fim"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// Sensor combines real-time inotify file-watching (sub-second event
// emission on create/write/delete/move) with a periodic SHA256
// baseline verifier (catches drift accumulated while the daemon
// was down or via VFS-bypassing writes).
type Sensor struct {
	dbPath     string
	watchPaths []string
	host       string
	interval   time.Duration

	mu       sync.Mutex
	statusMu sync.Mutex
	workers  sync.WaitGroup
	shutdown *shutdownResult
	out      chan<- model.Event
	cancel   context.CancelFunc
	running  atomic.Bool
	baseline *fim.Baseline
	healthy  atomic.Bool
	dropped  atomic.Uint64
	reason   string

	// inotifyArmed records how many paths the real-time watcher
	// successfully bound to. Surfaces via Health() so operators
	// can confirm inotify isn't silently disabled.
	inotifyArmed  int
	inotifyReason string
}

// Each run owns its result, so a concurrent restart cannot replace the
// completion or error observed by callers stopping the previous run.
type shutdownResult struct {
	done chan struct{}
	err  error
}

// NewSensor creates a FIM sensor.
func NewSensor(dbPath string, watchPaths []string, host string, interval time.Duration) *Sensor {
	if interval == 0 {
		interval = 5 * time.Minute
	}
	return &Sensor{
		dbPath:     dbPath,
		watchPaths: watchPaths,
		host:       host,
		interval:   interval,
	}
}

// Name implements sensors.Sensor.
func (s *Sensor) Name() string { return "fim" }

// Start opens the baseline database, builds it if empty, and starts
// the periodic verify loop.
func (s *Sensor) Start(parent context.Context, out chan<- model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running.CompareAndSwap(false, true) {
		return fmt.Errorf("fim: already started")
	}

	b, err := fim.Open(s.dbPath)
	if err != nil {
		s.running.Store(false)
		return fmt.Errorf("fim open: %w", err)
	}
	s.baseline = b

	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	s.out = out
	shutdown := &shutdownResult{done: make(chan struct{})}
	s.shutdown = shutdown
	s.statusMu.Lock()
	s.inotifyArmed = 0
	s.statusMu.Unlock()

	// Mark sensor healthy IMMEDIATELY so the daemon's systemd notify
	// fires fast. Baseline build runs in background — walking
	// /var/www/vhosts/* on a busy Plesk box takes 2-5 minutes; the
	// rest of the daemon (sensors, pipeline, web UI) should not wait.
	// Events arriving before the baseline is built will simply not
	// be matched against it (acceptable — we'd rather start than block).
	s.setStatus(true, "baseline build in background")
	built := make(chan struct{})
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		defer close(built)
		count, err := b.Build(ctx, s.watchPaths)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.setStatus(false, fmt.Sprintf("build failed: %v", err))
		} else {
			s.setStatus(true, fmt.Sprintf("baseline %d entries", count))
		}
	}()

	// Real-time inotify watcher (Linux only — see inotify_linux.go).
	// Soft-fails to periodic-only on non-Linux or if inotify_init
	// is unavailable (rare; CONFIG_INOTIFY_USER is on in every
	// stock kernel).
	if armed, err := s.startInotify(ctx); err != nil {
		s.statusMu.Lock()
		s.inotifyReason = "; inotify off: " + err.Error()
		s.statusMu.Unlock()
	} else {
		s.statusMu.Lock()
		s.inotifyArmed = armed
		s.inotifyReason = ""
		s.statusMu.Unlock()
	}

	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		select {
		case <-ctx.Done():
			return
		case <-built:
		}
		s.loop(ctx)
	}()
	// One shutdown owner joins every producer before releasing the database.
	// It also handles parent cancellation when Stop isn't called explicitly.
	go func() {
		<-ctx.Done()
		s.workers.Wait()
		shutdown.err = b.Close()
		s.mu.Lock()
		s.setStatus(false, "stopped")
		s.running.Store(false)
		close(shutdown.done)
		s.mu.Unlock()
	}()
	return nil
}

// Stop halts the verify loop and closes the baseline database.
func (s *Sensor) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.shutdown == nil {
		s.mu.Unlock()
		return nil
	}
	s.cancel()
	shutdown := s.shutdown
	s.mu.Unlock()
	// A stopped sensor remains idempotent even with an expired caller context.
	select {
	case <-shutdown.done:
		return shutdown.err
	default:
	}
	select {
	case <-shutdown.done:
		return shutdown.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health implements sensors.Sensor.
func (s *Sensor) Health() sensors.Health {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	r := s.reason + s.inotifyReason
	if s.inotifyArmed > 0 {
		r = fmt.Sprintf("%s; inotify=%d paths", r, s.inotifyArmed)
	}
	return sensors.Health{
		Healthy:   s.healthy.Load(),
		Reason:    r,
		DropCount: s.dropped.Load(),
	}
}

func (s *Sensor) setStatus(healthy bool, reason string) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.reason = reason
	s.healthy.Store(healthy)
}

func (s *Sensor) loop(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.verify(ctx)
		}
	}
}

func (s *Sensor) verify(ctx context.Context) {
	if s.baseline == nil {
		return
	}
	drifts, err := s.baseline.Verify(ctx, s.watchPaths)
	if err != nil {
		if ctx.Err() == nil {
			s.setStatus(false, fmt.Sprintf("verify error: %v", err))
		}
		return
	}

	s.setStatus(true, fmt.Sprintf("verify ok, %d drifts", len(drifts)))

	for _, d := range drifts {
		ev := model.NewEvent("fim.drift", model.SeverityHigh)
		ev.Time = time.Now().UTC()
		ev.Host = s.host
		ev.Tags["path"] = d.Path
		ev.Tags["reason"] = d.Reason
		// Stamp the boolean tags rules look for so periodic drift
		// events match the same predicates as real-time inotify
		// events. Without these, every existing FIM rule that
		// checks event.tags["write"] / ["create"] was dormant on
		// the periodic path. Reason-string mapping:
		switch d.Reason {
		case "missing", "removed":
			ev.Tags["delete"] = "true"
		case "new":
			ev.Tags["create"] = "true"
		default:
			// "hash-changed", "size-changed", etc. → treat as write.
			ev.Tags["write"] = "true"
		}
		if d.Got.SHA256 != "" {
			ev.Tags["sha256"] = d.Got.SHA256
		}
		if d.Want.SHA256 != "" {
			ev.Tags["expected_sha256"] = d.Want.SHA256
		}
		select {
		case <-ctx.Done():
			return
		case s.out <- ev:
		}
	}
}
