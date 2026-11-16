package telemetryhealth

import (
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

var epoch = time.Unix(1700000000, 0).UTC()

func TestInitialLossAndCleanRecovery(t *testing.T) {
	m := New(Config{})
	got := m.Observe(epoch, []Counter{{Name: "ring", Total: 90, Lost: 10, QueueDepth: 3, QueueCapacity: 8}})
	if len(got) != 1 || got[0].Kind != Degraded {
		t.Fatalf("initial preexisting loss: %+v", got)
	}
	h := got[0].Health
	if h.DeltaTotal != 90 || h.DeltaLost != 10 || h.Window != 10*time.Second || h.LostRate != 1 || h.LossFraction != .1 || h.Reset || h.QueueDepth != 3 || h.QueueCapacity != 8 {
		t.Fatalf("initial health: %+v", h)
	}
	got = m.Observe(epoch.Add(10*time.Second), []Counter{{Name: "ring", Total: 95, Lost: 10}})
	if len(got) != 1 || got[0].Kind != Recovered || got[0].Degraded || got[0].DeltaTotal != 5 || got[0].LostRate != 0 || got[0].LossFraction != 0 {
		t.Fatalf("clean recovery: %+v", got)
	}
	if got := m.Observe(epoch.Add(20*time.Second), []Counter{{Name: "ring", Total: 95, Lost: 10}}); len(got) != 0 {
		t.Fatalf("idle repeat: %+v", got)
	}
}

func TestThresholdCooldownAndNoContinuousRepeats(t *testing.T) {
	m := New(Config{Interval: time.Second, MinLost: 2, Cooldown: 5 * time.Second})
	steps := []struct {
		second   int
		lost     uint64
		kind     TransitionKind
		degraded bool
	}{
		{0, 1, "", false},
		{1, 3, Degraded, true},
		{2, 4, "", true}, // subthreshold loss cannot recover
		{3, 4, Recovered, false},
		{4, 6, "", true}, // cooldown suppresses a flap, not current health
		{5, 7, "", true},
		{6, 8, Degraded, true}, // pending alarm at exact cooldown boundary
		{12, 20, "", true},     // no reminders during continuous degradation
		{13, 20, Recovered, false},
		{14, 22, Degraded, true},
	}
	for _, step := range steps {
		got := m.Observe(epoch.Add(time.Duration(step.second)*time.Second), []Counter{{Name: "s", Lost: step.lost}})
		if (step.kind == "" && len(got) != 0) || (step.kind != "" && (len(got) != 1 || got[0].Kind != step.kind)) {
			t.Fatalf("second %d: %+v, want %s", step.second, got, step.kind)
		}
		if h := m.Snapshot()[0]; h.Degraded != step.degraded {
			t.Fatalf("second %d health: %+v", step.second, h)
		}
	}
}

func TestResetCountersIndependently(t *testing.T) {
	for _, tc := range []struct {
		name                string
		total, lost, dt, dl uint64
	}{
		{"both", 4, 2, 4, 2},
		{"total", 4, 12, 4, 2},
		{"lost", 104, 2, 4, 2},
		{"zero", 0, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New(Config{Interval: time.Second})
			m.Observe(epoch, []Counter{{Name: "s", Total: 100, Lost: 10}})
			m.Observe(epoch.Add(2*time.Second), []Counter{{Name: "s", Total: tc.total, Lost: tc.lost}})
			h := m.Snapshot()[0]
			if !h.Reset || h.DeltaTotal != tc.dt || h.DeltaLost != tc.dl || h.LostRate != float64(tc.dl)/2 {
				t.Fatalf("reset health: %+v", h)
			}
		})
	}
}

func TestIgnoredTimesPreserveBaselineAndMembership(t *testing.T) {
	m := New(Config{Interval: 2 * time.Second})
	m.Observe(time.Time{}, []Counter{{Name: "s", Total: 10}})
	before := m.Snapshot()
	for _, at := range []time.Time{time.Time{}, time.Time{}.Add(-time.Second), time.Time{}.Add(time.Second)} {
		if got := m.Observe(at, []Counter{{Name: "other", Lost: 100}}); len(got) != 0 {
			t.Fatalf("ignored time produced transition: %+v", got)
		}
		if !reflect.DeepEqual(before, m.Snapshot()) {
			t.Fatal("ignored time changed snapshot")
		}
	}
	m.Observe(time.Time{}.Add(4*time.Second), []Counter{{Name: "s", Total: 30, Lost: 2}})
	h := m.Snapshot()[0]
	if h.Window != 4*time.Second || h.DeltaTotal != 20 || h.DeltaLost != 2 || h.LostRate != .5 {
		t.Fatalf("accumulated window: %+v", h)
	}
}

func TestSourceMembershipDuplicatesAndCopies(t *testing.T) {
	m := New(Config{Interval: time.Second})
	got := m.Observe(epoch, []Counter{{Name: "z", Lost: 1}, {Name: "a", Lost: 1}, {Name: "", Lost: 5}, {Name: "z", Lost: 2}})
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "z" || got[1].DeltaLost != 2 {
		t.Fatalf("deterministic unique sources: %+v", got)
	}
	got[0].Name = "changed"
	snapshot := m.Snapshot()
	snapshot[0].Name = "changed again"
	if m.Snapshot()[0].Name != "a" {
		t.Fatal("returned value aliases monitor")
	}
	for i := 1; i <= 100; i++ {
		m.Observe(epoch.Add(time.Duration(i)*time.Second), []Counter{{Name: time.Duration(i).String()}})
		if len(m.Snapshot()) != 1 || len(m.sources) != 1 {
			t.Fatal("retained stale source state")
		}
	}
	if got := m.Observe(epoch.Add(101*time.Second), nil); len(got) != 0 || len(m.Snapshot()) != 0 || len(m.sources) != 0 {
		t.Fatal("empty source set did not prune state")
	}
	got = m.Observe(epoch.Add(102*time.Second), []Counter{{Name: "a", Lost: 1}})
	if len(got) != 1 || got[0].DeltaLost != 1 || got[0].Window != time.Second {
		t.Fatalf("reintroduced source should start fresh: %+v", got)
	}
}

func TestLargeCountersAndQueueOnly(t *testing.T) {
	m := New(Config{Interval: time.Second})
	m.Observe(epoch, []Counter{{Name: "large", Total: math.MaxUint64, Lost: math.MaxUint64}, {Name: "queue", QueueDepth: 10, QueueCapacity: 10}})
	h := m.Snapshot()
	if h[0].LossFraction != .5 || math.IsInf(h[0].LostRate, 0) || h[1].Degraded || h[1].LossFraction != 0 {
		t.Fatalf("overflow/queue behavior: %+v", h)
	}
}

func TestDefaultConfigAndConcurrentAccess(t *testing.T) {
	m := New(Config{Interval: -1, Cooldown: -1})
	if m.config.Interval != 10*time.Second || m.config.MinLost != 1 || m.config.Cooldown != 5*time.Minute {
		t.Fatalf("defaults: %+v", m.config)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				m.Observe(epoch.Add(time.Duration(j)*10*time.Second), []Counter{{Name: "s", Total: uint64(j)}})
				m.Snapshot()
			}
		}()
	}
	wg.Wait()
	if h := m.Snapshot(); len(h) != 1 || h[0].Total != 99 || h[0].Degraded {
		t.Fatalf("final concurrent snapshot: %+v", h)
	}
}
