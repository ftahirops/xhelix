// Package memdiff is the sensors.Sensor adapter for pkg/memdiff —
// periodic /proc/*/maps diffing for new anonymous executable
// mappings.
package memdiff

import (
	"context"
	"fmt"
	"sync"
	"time"

	mdiff "github.com/xhelix/xhelix/pkg/memdiff"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/procmem"
	"github.com/xhelix/xhelix/sensors"
)

// Sensor wraps a memdiff.Scanner and runs its Tick loop.
type Sensor struct {
	host     string
	interval time.Duration
	scanner  interface {
		Run(context.Context, time.Duration, chan<- model.Event, string)
		Stats() mdiff.Stats
	}

	life   lifecycle
	mu     sync.Mutex
	reason string
}

// NewSensor constructs a memdiff sensor.
//
//	interval: default 60s. Lower tightens detection window at small
//	          CPU cost (~10-50ms per scan on a 200-pid host).
//	allow:    JIT runtime allowlist; nil = no exemptions (more noise).
func NewSensor(host string, interval time.Duration, allow procmem.Allowlister) *Sensor {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	return &Sensor{
		host:     host,
		interval: interval,
		scanner:  mdiff.New(allow),
	}
}

// Name implements sensors.Sensor.
func (s *Sensor) Name() string { return "memdiff" }

// Start kicks off the periodic Tick loop.
func (s *Sensor) Start(parent context.Context, out chan<- model.Event) error {
	return s.life.start(parent, "memdiff", func(ctx context.Context) (func(), error) {
		s.mu.Lock()
		s.reason = "running"
		s.mu.Unlock()
		return func() { s.scanner.Run(ctx, s.interval, out, s.host) }, nil
	})
}

// Stop cancels and joins the scan loop. An in-flight Tick cannot be interrupted;
// on a context error callers must retain dependencies and retry the join.
func (s *Sensor) Stop(ctx context.Context) error {
	return s.life.stop(ctx)
}

// Health implements sensors.Sensor.
func (s *Sensor) Health() sensors.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.scanner.Stats()
	return sensors.Health{
		Healthy: s.life.running.Load(),
		Reason: fmt.Sprintf("%s; ticks=%d new_regions=%d allowlisted=%d",
			s.reason, st.Ticks, st.NewRegions, st.Allowlisted),
	}
}
