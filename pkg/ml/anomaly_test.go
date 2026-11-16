package ml

import (
	"github.com/xhelix/xhelix/pkg/model"
	"sync"
	"testing"
	"time"
)

func TestHourlySpikeAndBoundedHistory(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := NewDetector(3, 3)
	d.now = func() time.Time { return now }
	ev := model.Event{Comm: "nginx", UID: 33}
	for h := 0; h < 3; h++ {
		for i := 0; i < 10; i++ {
			if d.Observe(ev) {
				t.Fatal("warmup alerted")
			}
		}
		now = now.Add(time.Hour)
	}
	for i := 0; i < 10; i++ {
		if d.Observe(ev) {
			t.Fatal("normal volume alerted")
		}
	}
	var detected bool
	for i := 0; i < 10; i++ {
		detected = d.Observe(ev) || detected
	}
	if !detected || d.Score("nginx", 33) == 0 {
		t.Fatal("flat baseline spike was missed")
	}
	for h := 0; h < 20; h++ {
		now = now.Add(time.Hour)
		d.Observe(ev)
	}
	if len(d.profiles[profileKey{"nginx", 33}].eventCounts) > 3 {
		t.Fatal("history unbounded")
	}
	now = now.Add(time.Hour)
	if d.Score("nginx", 33) != 0 {
		t.Fatal("stale score returned")
	}
}

func TestConcurrentObserveAndScore(t *testing.T) {
	d := NewDetector(3, 3)
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				d.Observe(model.Event{Comm: "app"})
				d.Score("app", 0)
			}
		}()
	}
	wg.Wait()
}

func TestAnomalousHoursDoNotTrainNormalVolume(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := NewDetector(3, 3)
	d.now = func() time.Time { return now }
	ev := model.Event{Comm: "app"}
	for h := 0; h < 3; h++ {
		for i := 0; i < 10; i++ {
			d.Observe(ev)
		}
		now = now.Add(time.Hour)
	}
	for h := 0; h < 10; h++ {
		detected := false
		for i := 0; i < 100; i++ {
			detected = d.Observe(ev) || detected
		}
		if !detected {
			t.Fatal("sustained attack trained expected volume")
		}
		now = now.Add(time.Hour)
	}
}

func TestRiskExcludedHoursDoNotTrainEvenBelowAnomalyThreshold(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := NewDetector(3, 3)
	d.now = func() time.Time { return now }
	ev := model.Event{Comm: "app"}
	for h := 0; h < 3; h++ {
		for i := 0; i < 10; i++ {
			d.Observe(ev)
		}
		now = now.Add(time.Hour)
	}
	ev.Tags = map[string]string{"learning_exclusion": "active incident"}
	for h := 0; h < 5; h++ {
		for i := 0; i < 5; i++ {
			d.Observe(ev)
		}
		now = now.Add(time.Hour)
	}
	d.Observe(ev)
	p := d.profiles[profileKey{"app", 0}]
	if len(p.eventCounts) != 3 {
		t.Fatal("established history changed length")
	}
	for _, count := range p.eventCounts {
		if count != 10 {
			t.Fatalf("incident hour trained model: %v", p.eventCounts)
		}
	}
}

func TestRuntimeReportsUseQualifiedApplicationWindowsInsteadOfProcessTraining(t *testing.T) {
	d := NewDetector(3, 3)
	for i := 0; i < 5; i++ {
		if d.Observe(model.Event{Sensor: "runtime.adapter", Comm: "runtime-adapter"}) {
			t.Fatal("unqualified runtime report scored as process behavior")
		}
	}
	if len(d.profiles) != 0 {
		t.Fatal("partial runtime reports trained process-volume model")
	}
}
