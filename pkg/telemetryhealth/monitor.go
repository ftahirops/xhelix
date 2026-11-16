// Package telemetryhealth tracks telemetry loss using caller-driven polling.
// It performs no I/O and starts no goroutines.
package telemetryhealth

import (
	"sort"
	"sync"
	"time"
)

// Counter describes one source. Total counts successfully delivered events;
// Lost counts dropped events, separately from Total. Both are cumulative.
// QueueDepth and QueueCapacity are informational and do not trigger degradation.
type Counter struct {
	Name          string `json:"name"`
	Total         uint64 `json:"total"`
	Lost          uint64 `json:"lost"`
	QueueDepth    int    `json:"queue_depth"`
	QueueCapacity int    `json:"queue_capacity"`
}

// Config controls evaluation. Nonpositive durations and zero MinLost use defaults:
// Interval = 10 seconds, MinLost = 1 event, Cooldown = 5 minutes.
type Config struct {
	// Interval is the minimum time between accepted observations and the assumed
	// duration of the initial window for each newly seen source.
	Interval time.Duration
	// MinLost is the inclusive per-window loss threshold for entering degradation.
	MinLost uint64
	// Cooldown limits degraded notifications across rapid recovery/loss cycles.
	// Recovery is immediate; a suppressed degradation can be announced on a
	// later accepted observation if the source is still degraded.
	Cooldown time.Duration
}

// Health is a source's latest accepted observation and evaluated window.
type Health struct {
	Counter
	ObservedAt time.Time     `json:"observed_at"`
	Window     time.Duration `json:"window_ns"`
	DeltaTotal uint64        `json:"delta_total"`
	DeltaLost  uint64        `json:"delta_lost"`
	// LostRate is dropped events per second over Window.
	LostRate float64 `json:"lost_per_second"`
	// LossFraction is DeltaLost / (DeltaTotal + DeltaLost), or zero when idle.
	LossFraction float64 `json:"loss_fraction"`
	// Reset indicates either cumulative counter decreased in this window.
	Reset    bool `json:"reset"`
	Degraded bool `json:"degraded"`
}

type TransitionKind string

const (
	Degraded  TransitionKind = "degraded"
	Recovered TransitionKind = "recovered"
)

// Transition includes the complete window that caused the notification.
// Continuous degradation emits only one notification, regardless of cooldown.
type Transition struct {
	Kind TransitionKind
	Health
}

type source struct {
	health    Health
	lastAlarm time.Time
	hasAlarm  bool
	announced bool
}

// Monitor is safe for concurrent Observe and Snapshot calls. Use New to construct
// one. Sources omitted from an accepted observation are forgotten, including their
// cooldowns; callers should supply a complete source list on every poll.
type Monitor struct {
	mu      sync.Mutex
	config  Config
	last    time.Time
	hasLast bool
	sources map[string]source
}

func New(config Config) *Monitor {
	if config.Interval <= 0 {
		config.Interval = 10 * time.Second
	}
	if config.MinLost == 0 {
		config.MinLost = 1
	}
	if config.Cooldown <= 0 {
		config.Cooldown = 5 * time.Minute
	}
	return &Monitor{config: config, sources: make(map[string]source)}
}

// Observe evaluates a complete set of cumulative counters. Polls earlier than
// Interval after the last accepted poll (including repeated/backward timestamps)
// are ignored without consuming counters or changing source membership. The next
// accepted poll includes all intervening increments.
//
// New sources use a zero baseline, preserving preexisting loss. A decreasing
// counter uses its current value as the delta (post-reset activity), independently
// of the other counter. Wraparound is conservatively treated as a reset as well.
// Loss below MinLost cannot start degradation; only zero loss clears it.
// Empty names are ignored and the last occurrence of a duplicate name wins.
// Results and snapshots are sorted by source name for deterministic output.
func (m *Monitor) Observe(now time.Time, counters []Counter) []Transition {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hasLast && now.Sub(m.last) < m.config.Interval {
		return nil
	}
	current := make(map[string]Counter, len(counters))
	for _, c := range counters {
		if c.Name != "" {
			current[c.Name] = c
		}
	}
	names := make([]string, 0, len(current))
	for name := range current {
		names = append(names, name)
	}
	sort.Strings(names)
	next := make(map[string]source, len(current))
	var transitions []Transition
	for _, name := range names {
		c := current[name]
		s, exists := m.sources[name]
		window := m.config.Interval
		if exists {
			window = now.Sub(s.health.ObservedAt)
		}
		dt, rt := delta(c.Total, s.health.Total)
		dl, rl := delta(c.Lost, s.health.Lost)
		h := Health{
			Counter: c, ObservedAt: now, Window: window,
			DeltaTotal: dt, DeltaLost: dl, Reset: rt || rl,
			LostRate: float64(dl) / window.Seconds(),
			Degraded: dl >= m.config.MinLost || (s.health.Degraded && dl != 0),
		}
		// Convert before adding to avoid uint64 overflow at large totals.
		if dt != 0 || dl != 0 {
			h.LossFraction = float64(dl) / (float64(dt) + float64(dl))
		}
		if !h.Degraded && s.health.Degraded {
			transitions = append(transitions, Transition{Kind: Recovered, Health: h})
			s.announced = false
		}
		if h.Degraded && !s.announced && (!s.hasAlarm || now.Sub(s.lastAlarm) >= m.config.Cooldown) {
			transitions = append(transitions, Transition{Kind: Degraded, Health: h})
			s.lastAlarm, s.hasAlarm, s.announced = now, true, true
		}
		s.health = h
		next[name] = s
	}
	m.sources, m.last, m.hasLast = next, now, true
	return transitions
}

func delta(current, previous uint64) (uint64, bool) {
	if current < previous {
		return current, true
	}
	return current - previous, false
}

// Snapshot returns independent value copies for the latest accepted source set.
func (m *Monitor) Snapshot() []Health {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]Health, 0, len(m.sources))
	for _, s := range m.sources {
		result = append(result, s.health)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}
