package alertdedupe

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func mk(at time.Time, rule, exeSHA, dst string, w float64, reason string) Alert {
	return Alert{
		At: at, RuleID: rule, ExeSHA: exeSHA, DstIP: dst,
		Weight: w, Reason: reason,
	}
}

func TestObserveCreatesAndUpdatesCluster(t *testing.T) {
	e := NewEngine()
	t0 := time.Unix(1000, 0)
	c := e.Observe(mk(t0, "beacon.periodic", "shaA", "1.2.3.4", 5, "first"))
	if c.Count != 1 || c.Score != 5 {
		t.Fatalf("first observe: %+v", c)
	}
	c = e.Observe(mk(t0.Add(time.Second), "beacon.periodic", "shaA", "1.2.3.4", 5, "second"))
	if c.Count != 2 {
		t.Fatalf("count = %d, want 2", c.Count)
	}
	if c.Score <= 5 || c.Score > 10 {
		t.Fatalf("score = %v, want >5 and ≤10", c.Score)
	}
}

func TestClusterKeyByExeSHA(t *testing.T) {
	e := NewEngine()
	t0 := time.Unix(1000, 0)
	a := e.Observe(mk(t0, "r", "shaA", "1.1.1.1", 1, ""))
	b := e.Observe(mk(t0, "r", "shaB", "1.1.1.1", 1, "")) // different exe
	if a.Key == b.Key {
		t.Fatal("different exe_sha should produce distinct clusters")
	}
}

func TestSeverityCrossing(t *testing.T) {
	e := NewEngine()
	e.DecayHalfLife = 24 * time.Hour // basically no decay during test
	t0 := time.Unix(1000, 0)

	for i := 0; i < 20; i++ {
		_ = e.Observe(mk(t0.Add(time.Duration(i)*time.Millisecond), "r", "x", "y", 1, ""))
	}
	got := e.Promote(t0.Add(time.Second), SeverityNotice)
	if len(got) != 1 {
		t.Fatalf("promote count = %d", len(got))
	}
	if got[0].Severity < SeverityWarn {
		t.Fatalf("severity = %s, want warn+ at score=%v", got[0].Severity, got[0].Score)
	}
}

func TestDecayHalvesAcrossHalfLife(t *testing.T) {
	e := NewEngine()
	e.DecayHalfLife = time.Minute
	t0 := time.Unix(1000, 0)

	e.Observe(mk(t0, "r", "x", "y", 8, ""))
	// 60s later: should be ~4
	got := e.Promote(t0.Add(time.Minute), SeverityNone)
	if len(got) != 1 {
		t.Fatalf("len = %d", len(got))
	}
	if got[0].Score < 3.0 || got[0].Score > 5.0 {
		t.Fatalf("decayed score = %v, want ~4 after one half-life", got[0].Score)
	}
}

func TestStaleClustersDropped(t *testing.T) {
	e := NewEngine()
	e.WindowDrop = time.Second
	t0 := time.Unix(1000, 0)
	e.Observe(mk(t0, "r", "x", "y", 10, ""))
	got := e.Promote(t0.Add(10*time.Second), SeverityNone)
	if len(got) != 0 {
		t.Fatalf("expected stale cluster dropped; got %+v", got)
	}
}

func TestReasonsBoundedAndOrdered(t *testing.T) {
	e := NewEngine()
	e.MaxReasons = 3
	t0 := time.Unix(1000, 0)
	for i, r := range []string{"one", "two", "three", "four", "five"} {
		e.Observe(mk(t0.Add(time.Duration(i)*time.Second), "r", "x", "y", 1, r))
	}
	got := e.Promote(t0.Add(10*time.Second), SeverityNone)
	if len(got) != 1 {
		t.Fatalf("len = %d", len(got))
	}
	if len(got[0].Reasons) != 3 {
		t.Fatalf("Reasons len = %d, want 3", len(got[0].Reasons))
	}
	// Most recent first
	if got[0].Reasons[0] != "five" {
		t.Errorf("Reasons[0] = %q, want five", got[0].Reasons[0])
	}
}

func TestBucketsGroupBySeverity(t *testing.T) {
	e := NewEngine()
	e.DecayHalfLife = 24 * time.Hour
	t0 := time.Unix(1000, 0)
	// cluster A: many alerts → high severity
	for i := 0; i < 50; i++ {
		e.Observe(mk(t0.Add(time.Duration(i)*time.Millisecond), "r1", "a", "1", 1, ""))
	}
	// cluster B: few → notice/info
	for i := 0; i < 2; i++ {
		e.Observe(mk(t0.Add(time.Duration(i)*time.Millisecond), "r2", "b", "2", 1, ""))
	}
	buckets := e.Buckets(t0.Add(time.Second))
	if len(buckets[SeverityHigh])+len(buckets[SeverityCritical]) == 0 {
		t.Errorf("expected high or critical for cluster A; buckets=%+v", buckets)
	}
}

func TestReset(t *testing.T) {
	e := NewEngine()
	e.Observe(mk(time.Now(), "r", "x", "y", 1, ""))
	e.Reset()
	if len(e.Promote(time.Now(), SeverityNone)) != 0 {
		t.Fatal("Reset did not clear clusters")
	}
}

func TestCustomKeyFunc(t *testing.T) {
	e := NewEngine()
	e.KeyFunc = func(a Alert) string { return "all" }
	t0 := time.Unix(1000, 0)
	e.Observe(mk(t0, "r1", "x", "1.1.1.1", 1, ""))
	e.Observe(mk(t0, "r2", "y", "2.2.2.2", 1, ""))
	got := e.Promote(t0.Add(time.Second), SeverityNone)
	if len(got) != 1 {
		t.Fatalf("expected 1 merged cluster; got %d", len(got))
	}
	if got[0].Count != 2 {
		t.Fatalf("count = %d, want 2", got[0].Count)
	}
}

func TestPromoteOrdersByScoreDesc(t *testing.T) {
	e := NewEngine()
	e.DecayHalfLife = 24 * time.Hour
	t0 := time.Unix(1000, 0)
	for i := 0; i < 5; i++ {
		e.Observe(mk(t0.Add(time.Duration(i)*time.Millisecond), "a", "x", "1", 1, ""))
	}
	for i := 0; i < 20; i++ {
		e.Observe(mk(t0.Add(time.Duration(i)*time.Millisecond), "b", "x", "2", 1, ""))
	}
	got := e.Promote(t0.Add(time.Second), SeverityNone)
	if len(got) != 2 || got[0].Score <= got[1].Score {
		t.Fatalf("expected sorted desc; got %+v", got)
	}
}

func TestDefaultWeightApplied(t *testing.T) {
	e := NewEngine()
	e.DefaultWeight = 7
	t0 := time.Unix(1000, 0)
	c := e.Observe(mk(t0, "r", "x", "y", 0, ""))
	if c.Score != 7 {
		t.Fatalf("score = %v, want 7", c.Score)
	}
}

func TestClusterCardinalityIsBoundedAndOverflowIsVisible(t *testing.T) {
	e := NewEngine()
	e.MaxClusters = 3 // two ordinary clusters plus one reserved summary slot
	e.DecayHalfLife = time.Hour
	t0 := time.Unix(1000, 0)
	for i := 0; i < 20; i++ {
		_ = e.Observe(mk(t0.Add(time.Duration(i)*time.Second), "rule", "sha", string(rune('a'+i)), 1, "saturated"))
	}
	stats := e.StateStats()
	if stats.Clusters != 3 || stats.MaxClusters != 3 || stats.OverflowedObservations != 18 || !stats.Degraded {
		t.Fatalf("capacity health = %+v, want bounded/degraded with 18 overflowed keys", stats)
	}
	clusters := e.Promote(t0.Add(time.Minute), SeverityNone)
	var summary *Cluster
	for i := range clusters {
		if clusters[i].Key == overflowClusterKey {
			summary = &clusters[i]
		}
	}
	if summary == nil || summary.Count != 18 || summary.RuleID != "alertdedupe.capacity" {
		t.Fatalf("overflow summary missing or inaccurate: %+v", clusters)
	}
}

func TestStaleClusterIsExpiredDuringObserveWithoutPromote(t *testing.T) {
	e := NewEngine()
	e.MaxClusters = 2
	e.WindowDrop = time.Second
	t0 := time.Unix(1000, 0)
	e.Observe(mk(t0, "old", "sha", "one", 1, ""))
	// Insertion itself reclaims stale state, even when callers never invoke
	// Promote (which is normally driven by the UI/API polling loop).
	e.Observe(mk(t0.Add(2*time.Second), "new", "sha", "two", 1, ""))
	stats := e.StateStats()
	if stats.Clusters != 1 || stats.OverflowedObservations != 0 || stats.Degraded {
		t.Fatalf("stale state was not reclaimed on insertion: %+v", stats)
	}
}

func TestInventoryChargesClustersAndReleasesStaleState(t *testing.T) {
	inv := budget.NewInventory(8)
	e, err := NewEngineWithInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	e.WindowDrop = time.Second
	t0 := time.Unix(1000, 0)
	a := mk(t0, "rule", "sha", "192.0.2.1", 1, "reason")
	e.Observe(a)
	assertDedupeInventory(t, e, inv)
	if e.inventoryBytes <= overflowClusterEstimate() {
		t.Fatal("normal cluster did not consume inventory")
	}
	e.Promote(t0.Add(2*time.Second), SeverityNone)
	assertDedupeInventory(t, e, inv)
	if e.inventoryBytes != overflowClusterEstimate() || e.inventoryClusters != 1 || len(e.clusters) != 0 {
		t.Fatalf("stale cluster was not released: bytes=%d clusters=%d state=%d", e.inventoryBytes, e.inventoryClusters, len(e.clusters))
	}
}

func TestInventoryPressureKeepsAlertsRepresentedByOverflow(t *testing.T) {
	first := mk(time.Unix(1000, 0), "rule", "sha", "192.0.2.1", 1, "")
	firstCluster := &Cluster{Key: defaultKey(first), RuleID: first.RuleID, ExeSHA: first.ExeSHA, DstIP: first.DstIP}
	limit := uint64(overflowClusterEstimate() + clusterEstimate(firstCluster))
	inv := budget.NewInventory(8)
	if err := inv.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", limit); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngineWithInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	e.MaxReasons = maxInventoryReasons + 100 // public tuning cannot exceed the reserved bound
	if got := e.Observe(first); got == nil || got.Count != 1 {
		t.Fatalf("first cluster rejected: %+v", got)
	}
	second := mk(first.At.Add(time.Second), "rule", "sha", "192.0.2.2", 1, "")
	if got := e.Observe(second); got == nil || got.Key != overflowClusterKey || got.Count != 1 {
		t.Fatalf("capacity pressure did not return an explicit overflow observation: %+v", got)
	}
	for i := 2; i < 24; i++ {
		e.Observe(mk(first.At.Add(time.Duration(i)*time.Second), "rule", "sha", fmt.Sprintf("192.0.2.%d", i+1), 1, ""))
	}
	if summary := e.clusters[overflowClusterKey]; summary == nil || len(summary.Reasons) != e.maxReasons() {
		t.Fatalf("reserved overflow summary did not honor bounded reason capacity: %+v", summary)
	}
	// Reason growth is best-effort under pressure, but the existing alert still
	// advances its score/count and the rejection is visible in health.
	update := first
	update.At = first.At.Add(30 * time.Second)
	update.Reason = "reason cannot fit in remaining shared budget"
	got := e.Observe(update)
	if got == nil || got.Count != 2 || got.Score <= 1 || got.Score > 2 || len(got.Reasons) != 0 {
		t.Fatalf("reason pressure suppressed the existing cluster observation: %+v", got)
	}
	stats := e.StateStats()
	if !stats.Degraded || stats.OverflowedObservations != 23 || stats.InventoryRejected < 2 {
		t.Fatalf("budget pressure was not surfaced: %+v", stats)
	}
	assertDedupeInventory(t, e, inv)
}

func TestInventoryResetReleasesNormalClustersButKeepsSummaryReserve(t *testing.T) {
	inv := budget.NewInventory(8)
	e, err := NewEngineWithInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		e.Observe(mk(time.Unix(1000+int64(i), 0), "rule", "sha", string(rune('a'+i)), 1, "reason"))
	}
	e.Reset()
	assertDedupeInventory(t, e, inv)
	if len(e.clusters) != 0 || e.inventoryBytes != overflowClusterEstimate() || e.inventoryClusters != 1 {
		t.Fatalf("reset did not return to summary reserve: state=%d bytes=%d clusters=%d", len(e.clusters), e.inventoryBytes, e.inventoryClusters)
	}
}

func TestInventoryDedupeObserveAndPromotionAreRaceSafe(t *testing.T) {
	inv := budget.NewInventory(8)
	e, err := NewEngineWithInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				at := time.Unix(int64(2000+n), 0)
				e.Observe(mk(at, "rule", "sha", string(rune('a'+id%4)), 1, "bounded reason"))
				e.Promote(at, SeverityNone)
			}
		}(i)
	}
	wg.Wait()
	assertDedupeInventory(t, e, inv)
}

func assertDedupeInventory(t *testing.T, e *Engine, inv *budget.Inventory) {
	t.Helper()
	var wantBytes int64 = overflowClusterEstimate()
	var wantClusters uint64 = 1
	for key, cluster := range e.clusters {
		if key == overflowClusterKey {
			continue
		}
		wantBytes += clusterEstimate(cluster)
		wantClusters++
	}
	if e.inventoryBytes != wantBytes || e.inventoryClusters != wantClusters {
		t.Fatalf("local dedupe inventory=(%d,%d) want=(%d,%d)", e.inventoryBytes, e.inventoryClusters, wantBytes, wantClusters)
	}
	for _, resource := range inv.Snapshot() {
		switch resource.Name {
		case budget.EngineEstimatedBytesResource:
			if resource.Used != uint64(wantBytes) {
				t.Fatalf("shared dedupe byte usage=%d want=%d", resource.Used, wantBytes)
			}
		case clusterInventoryResource:
			if resource.Used != wantClusters {
				t.Fatalf("shared dedupe cluster usage=%d want=%d", resource.Used, wantClusters)
			}
		}
	}
}
