// Package procmem implements the Sensor for periodic /proc-based
// memory-execution checks (deleted-binary + thread-outside-module).
// The heavy lifting lives in pkg/procmem; this file is the
// sensors.Sensor adapter.
package procmem

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	pmem "github.com/xhelix/xhelix/pkg/procmem"
	"github.com/xhelix/xhelix/sensors"
)

// Sensor periodically scans /proc and emits findings.
type Sensor struct {
	host     string
	interval time.Duration
	scanner  interface{ Scan() []pmem.Finding }

	life    lifecycle
	mu      sync.Mutex
	healthy atomic.Bool
	reason  string

	lastFindings atomic.Uint64
}

// NewSensor creates a procmem sensor.
//
//	interval: how often to walk /proc. Default 60s. Lower values
//	          tighten the detection window but cost more CPU
//	          (~5-15ms per scan on a 100-PID host).
//	allow:    a runtimeallow.Set (or any Allowlister) — processes
//	          whose image/comm matches are exempted from the
//	          thread-outside-module check (JIT runtimes).
func NewSensor(host string, interval time.Duration, allow pmem.Allowlister) *Sensor {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	return &Sensor{
		host:     host,
		interval: interval,
		scanner:  pmem.New(allow),
	}
}

// Name implements sensors.Sensor.
func (s *Sensor) Name() string { return "procmem" }

// Start begins the scan loop.
func (s *Sensor) Start(parent context.Context, out chan<- model.Event) error {
	return s.life.start(parent, "procmem", func(ctx context.Context) (func(), error) {
		s.mu.Lock()
		s.reason = "running"
		s.healthy.Store(true)
		s.mu.Unlock()
		return func() {
			defer s.healthy.Store(false)
			s.loop(ctx, out)
		}, nil
	})
}

// Stop cancels and joins the scan loop. Scan itself cannot be interrupted;
// on a context error callers must retain dependencies and retry the join.
func (s *Sensor) Stop(ctx context.Context) error {
	return s.life.stop(ctx)
}

// Health implements sensors.Sensor.
func (s *Sensor) Health() sensors.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sensors.Health{
		Healthy: s.healthy.Load(),
		Reason:  fmt.Sprintf("%s; last_scan_findings=%d", s.reason, s.lastFindings.Load()),
	}
}

func (s *Sensor) loop(ctx context.Context, out chan<- model.Event) {
	// First scan immediately so operators see results during the
	// first interval rather than waiting a minute.
	s.runOne(ctx, out)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.runOne(ctx, out)
		}
	}
}

func (s *Sensor) runOne(ctx context.Context, out chan<- model.Event) {
	if ctx.Err() != nil {
		return
	}
	fs := s.scanner.Scan()
	s.lastFindings.Store(uint64(len(fs)))
	for _, f := range fs {
		ev := newEvent(s.host, f)
		select {
		case <-ctx.Done():
			return
		case out <- ev:
		default:
			// Drop on full channel — losing one procmem finding
			// is preferable to blocking the scanner.
		}
	}
}

// newEvent maps a Finding to a model.Event with the tag shape that
// the rule predicates consume.
func newEvent(host string, f pmem.Finding) model.Event {
	ev := model.NewEvent("procmem", model.SeverityHigh)
	ev.Time = time.Now().UTC()
	ev.Host = host
	ev.PID = f.PID
	ev.TID = f.TID
	ev.Comm = f.Comm
	ev.Image = f.Image
	ev.UID = f.UID
	ev.Tags["kind"] = f.Kind
	ev.Tags["reason"] = f.Reason
	ev.Tags["detail"] = f.Detail
	ev.Tags["realtime"] = "false" // periodic, not push-based
	return ev
}
