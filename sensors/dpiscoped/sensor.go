package dpiscoped

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// DefaultObjectPath is where the package ships the compiled BPF object.
const DefaultObjectPath = "/usr/lib/xhelix/xhelix-dpiscoped.o"

// DefaultRatePerSec is the per-workload ClientHellos-per-second budget the
// kernel program enforces (a workload over it is counted in RateLimited).
const DefaultRatePerSec = 2000

// Config configures the sensor.
type Config struct {
	// ScopeSlices lists the registered workloads' cage-slice cgroup paths
	// (the same function the eBPF sensor is given). Required: it names the
	// workloads in the counters. Membership itself is decided in the kernel
	// by the eBPF sensor's xh_scope map.
	ScopeSlices func() []string
	// ObjectPath is the compiled dpiscoped.bpf.c (default DefaultObjectPath).
	ObjectPath string
	// RatePerSec is the per-workload budget (default DefaultRatePerSec).
	RatePerSec uint32
	// MaxParse caps the bytes handed to the parser (default and maximum MaxData).
	MaxParse int
	// ReadyTimeout is how long Start's background load waits for the eBPF
	// sensor's scope maps to exist and be in workloads mode (default 2m).
	ReadyTimeout time.Duration
	Logger       *slog.Logger
}

// WorkloadStats is one workload's exact accounting. Kernel side:
// Seen = Emitted + Lost + RateLimited + ReadFail (plus at most the few
// ClientHellos in flight). User side: every record read is exactly one of
// NoHello / Attached / Late / GaveUp / PendingDropped / still Pending.
type WorkloadStats struct {
	Name        string
	Slice       uint64
	Seen        uint64
	Emitted     uint64
	Lost        uint64 // ring full
	RateLimited uint64
	ReadFail    uint64 // user buffer not readable at send time
	User        UserCounts
}

// Stats is a point-in-time copy of every counter.
type Stats struct {
	SendCalls  uint64 // tcp_sendmsg calls the program saw (host wide)
	OutOfScope uint64 // ... outside any registered workload: one lookup, nothing else
	InScope    uint64 // ... inside a registered workload
	AcctFull   uint64 // in-scope ClientHellos not accounted: map full (must be 0)
	RingRead   uint64 // ring records read by userspace (all workloads)
	BadRecords uint64 // ring records that failed to decode (must be 0)
	Workloads  []WorkloadStats
}

// Sensor is the scoped TLS ClientHello capture.
type Sensor struct {
	cfg  Config
	tab  *connstate.Table
	impl impl

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// New returns a Sensor; nothing is loaded until Start.
func New(cfg Config, tab *connstate.Table) *Sensor {
	if cfg.ObjectPath == "" {
		cfg.ObjectPath = DefaultObjectPath
	}
	if cfg.RatePerSec == 0 {
		cfg.RatePerSec = DefaultRatePerSec
	}
	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = 2 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Sensor{cfg: cfg, tab: tab, impl: newImpl()}
}

// Name satisfies sensors.Sensor.
func (s *Sensor) Name() string { return "dpi-scoped" }

// Start validates the configuration and begins loading in the background:
// the eBPF sensor (which owns the scope maps) starts after the DPI sensor in
// the daemon, so loading waits for it. It returns an error only for a
// configuration that can never work; a later load failure is reported by
// Health and logged, and captures NOTHING (never host-wide).
func (s *Sensor) Start(ctx context.Context) error {
	if s.tab == nil {
		return errors.New("dpiscoped: nil conn-table")
	}
	if s.cfg.ScopeSlices == nil {
		return errors.New("dpiscoped: no workload slices configured")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		select {
		case <-s.done:
		default:
			return errors.New("dpiscoped: already started")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	go func() {
		defer close(done)
		s.impl.run(rctx, s.cfg, s.tab)
	}()
	return nil
}

// Stop cancels and joins with a five-second budget.
func (s *Sensor) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

// Shutdown cancels the sensor and waits for its goroutines and kernel
// attachments to be released.
func (s *Sensor) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if done == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Health is nil only while the program is attached and the ring is being read.
func (s *Sensor) Health() error { return s.impl.health() }

// Stats copies the counters. Zero value when not loaded.
func (s *Sensor) Stats() Stats { return s.impl.stats(s.cfg) }
