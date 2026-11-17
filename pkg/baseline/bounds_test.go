package baseline

import (
	"fmt"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestAggregationBoundsExposeLossAndPreventApproval(t *testing.T) {
	now := time.Now().UTC()
	a := NewAggregator(Config{MaxKeysPerWindow: 3, MaxWindows: 2, MaxBytes: 8192})
	for i := 0; i < 100; i++ {
		a.Observe(model.Event{Image: "app", Sensor: "ebpf.net", Time: now, Tags: map[string]string{"dst_ip": fmt.Sprintf("203.0.113.%d", i+1), "dst_port": "443", "protocol": "tcp"}})
	}
	stats := a.Stats()
	if stats.MemoryBytes > 8192 || stats.DroppedFeatures == 0 {
		t.Fatalf("budget/loss accounting invalid: %+v", stats)
	}
	windows := a.FlushAll()
	if len(windows) != 1 || !windows[0].Incomplete || len(windows[0].Peers) > 3 {
		t.Fatal("overflow did not produce bounded incomplete evidence")
	}
	if a.Stats().MemoryBytes != 0 {
		t.Fatal("flushed memory accounting not released")
	}
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	v := s.Score(windows[0], now)
	if v == nil || !v.EvidenceIncomplete || s.Review().Ready {
		t.Fatal("incomplete evidence became trusted")
	}
}

func TestIncompleteWindowStillReportsRetainedNoveltyWithoutLearning(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1, MinFeatureClasses: 1})
	base := &Window{Binary: "app", Hour: now, Events: 10, Syscalls: map[string]uint64{"read": 10}}
	if v := s.Score(base, now); v != nil {
		t.Fatalf("first observation unexpectedly scored: %+v", v)
	}
	steady := &Window{Binary: "app", Hour: now.Add(time.Hour), Events: 10, Syscalls: map[string]uint64{"read": 10}}
	if v := s.Score(steady, steady.Hour); v != nil {
		t.Fatalf("steady warmup observation unexpectedly scored: %+v", v)
	}
	b := s.baselines["app"]
	if b == nil {
		t.Fatal("expected warm baseline")
	}
	beforeWindows, beforeEvents := b.totalWindows, b.totalEvents
	partial := &Window{Binary: "app", Hour: now.Add(2 * time.Hour), Events: 4, Incomplete: true, Syscalls: map[string]uint64{"connect": 1}}
	v := s.Score(partial, partial.Hour)
	if v == nil || !v.EvidenceIncomplete || !v.LearningFrozen || len(v.NewSyscalls) != 1 || v.NewSyscalls[0] != "connect" {
		t.Fatalf("retained anomaly from incomplete window was hidden: %+v", v)
	}
	if _, ok := b.syscalls["connect"]; ok || b.totalWindows != beforeWindows || b.totalEvents != beforeEvents {
		t.Fatalf("incomplete window changed approved candidate expectations: %+v", b)
	}
	if !s.evidenceBlocked || s.Review().Ready {
		t.Fatal("incomplete window did not block review and promotion")
	}
}

func TestWindowBudgetIncludesQueuedWindows(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{KeepHours: 1, MaxWindows: 2, MaxBytes: 8192})
	for i := 0; i < 20; i++ {
		a.Observe(model.Event{Image: fmt.Sprintf("app-%d", i), Time: now.Add(time.Duration(i) * time.Hour)})
	}
	stats := a.Stats()
	if stats.OpenWindows+stats.QueuedFlush > 2 || stats.DroppedEvents == 0 {
		t.Fatalf("queued windows escaped budget: %+v", stats)
	}
	a.FlushAll()
	if a.Stats().MemoryBytes != 0 {
		t.Fatal("queued reservations leaked")
	}
}
