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
