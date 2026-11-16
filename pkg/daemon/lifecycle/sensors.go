// Package lifecycle owns ordered startup and teardown of daemon components.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// SensorGroup starts independent sensors in registration order and stops them
// in reverse order. A failed sensor remains visible with its startup error,
// while other sensors continue collecting. The group is single-use.
type SensorGroup struct {
	mu      sync.Mutex
	members []*managedSensor
	started bool
	stopped bool
}

type managedSensor struct {
	sensors.Sensor
	mu        sync.Mutex
	startErr  error
	running   bool
	attempted bool
}

func NewSensorGroup(members []sensors.Sensor) *SensorGroup {
	g := &SensorGroup{}
	for _, member := range members {
		g.members = append(g.members, &managedSensor{Sensor: member})
	}
	return g
}

func (g *SensorGroup) Start(ctx context.Context, out chan<- model.Event) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started || g.stopped {
		return errors.New("sensor group already started or stopped")
	}
	g.started = true
	var failures []error
	for _, member := range g.members {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		if err := member.Start(ctx, out); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", member.Name(), err))
		}
	}
	return errors.Join(failures...)
}

func (g *SensorGroup) Stop(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopped = true
	var failures []error
	for i := len(g.members) - 1; i >= 0; i-- {
		if err := g.members[i].Stop(ctx); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", g.members[i].Name(), err))
		}
	}
	return errors.Join(failures...)
}

// Sensors returns lifecycle-aware views for health reporting.
func (g *SensorGroup) Sensors() []sensors.Sensor {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]sensors.Sensor, len(g.members))
	for i, member := range g.members {
		out[i] = member
	}
	return out
}

func (g *SensorGroup) Started() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var names []string
	for _, member := range g.members {
		member.mu.Lock()
		if member.running {
			names = append(names, member.Name())
		}
		member.mu.Unlock()
	}
	return names
}

func (m *managedSensor) Start(ctx context.Context, out chan<- model.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempted {
		return errors.New("sensor already attempted")
	}
	m.attempted = true
	m.startErr = m.Sensor.Start(ctx, out)
	m.running = m.startErr == nil
	return m.startErr
}

func (m *managedSensor) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.attempted {
		return nil
	}
	// Stop also owns partial resources acquired by a failed Start.
	m.running = false
	err := m.Sensor.Stop(ctx)
	if err == nil {
		m.attempted = false
	}
	return err
}

func (m *managedSensor) Health() sensors.Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.Sensor.Health()
	if m.startErr != nil {
		h.Healthy = false
		h.Reason = "startup failed: " + m.startErr.Error()
	} else if !m.running {
		h.Healthy = false
		h.Reason = "sensor is not running"
	}
	return h
}
