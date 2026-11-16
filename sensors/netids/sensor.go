// Package netids implements the Sensor interface for network intrusion detection.
//
// It wraps the EveTailer (Suricata EVE JSON) and optionally starts the
// SuricataSupervisor. DGA, beacon, and NXDOMAIN detectors are applied
// to DNS and flow events in the dispatch loop rather than here.
package netids

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// Sensor tails Suricata EVE JSON and emits model.Events.
type Sensor struct {
	evePath       string
	suricataBin   string
	iface         string
	host          string
	newSupervisor func() *SuricataSupervisor // optional factory injection, set before Start

	mu         sync.Mutex
	out        chan<- model.Event
	life       lifecycle
	healthy    atomic.Bool
	reason     string
	supervisor *SuricataSupervisor
	tailer     *EveTailer
}

// NewSensor creates a NetIDS sensor.
func NewSensor(evePath, suricataBin, iface, host string) *Sensor {
	return &Sensor{
		evePath:     evePath,
		suricataBin: suricataBin,
		iface:       iface,
		host:        host,
	}
}

// Name implements sensors.Sensor.
func (s *Sensor) Name() string { return "netids" }

// Start optionally launches Suricata and begins tailing EVE JSON.
func (s *Sensor) Start(parent context.Context, out chan<- model.Event) error {
	return s.life.start(parent, "netids", func(ctx context.Context) (func(), error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.out = out
		s.supervisor, s.tailer = nil, nil

		// If we have a suricata binary and interface, start the supervisor.
		if s.suricataBin != "" && s.iface != "" {
			sup := &SuricataSupervisor{
				BinaryPath: s.suricataBin,
				Interface:  s.iface,
				EveOutPath: s.evePath,
				PIDFile:    "/run/xhelix/suricata.pid",
			}
			if s.newSupervisor != nil {
				sup = s.newSupervisor()
			}
			s.supervisor = sup
			if err := sup.Start(ctx); err != nil {
				s.reason = fmt.Sprintf("suricata start: %v", err)
				s.healthy.Store(false)
			} else {
				s.healthy.Store(true)
				s.reason = "suricata running"
			}
		}

		// Start tailing EVE JSON
		if s.evePath != "" {
			s.tailer = NewEveTailer(s.evePath)
		}

		if s.supervisor == nil && s.tailer == nil {
			s.reason = "no sources configured"
			s.healthy.Store(false)
		}

		sup, tailer := s.supervisor, s.tailer
		return func() {
			defer s.healthy.Store(false)
			if sup != nil {
				defer sup.Stop(context.Background())
				// Keep startup prompt while allowing the EVE file to appear.
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
			if tailer != nil {
				err := tailer.Run(ctx, out)
				if err != nil && ctx.Err() == nil {
					s.mu.Lock()
					s.reason = fmt.Sprintf("eve tailer: %v", err)
					s.healthy.Store(false)
					s.mu.Unlock()
				}
			}
			<-ctx.Done()
		}, nil
	})
}

// Stop cancels and joins the tailer and supervisor. A context error means
// owned work remains; callers must retain dependencies and retry the join.
func (s *Sensor) Stop(ctx context.Context) error {
	return s.life.stop(ctx)
}

// Health implements sensors.Sensor.
func (s *Sensor) Health() sensors.Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	var dropped, received uint64
	var decodeDropped uint64
	if s.tailer != nil {
		received, dropped = s.tailer.deliveryCounts()
		decodeDropped = s.tailer.DecodeDropped()
	}
	return sensors.Health{
		Healthy:          s.healthy.Load(),
		Reason:           s.reason,
		DropCount:        dropped + decodeDropped,
		DropConsumerFull: dropped,
		DropDecode:       decodeDropped,
		EventsReceived:   received + decodeDropped,
	}
}
