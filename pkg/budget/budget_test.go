package budget

import (
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC)

func TestBudget_SingleAdd_NoCapsNotExceeded(t *testing.T) {
	b := NewBudget(Caps{})
	r := b.Add(t0, 50)
	if r.OperationTotal != 50 || r.HourTotal != 50 || r.DayTotal != 50 {
		t.Errorf("totals = (op=%d hr=%d day=%d), want 50/50/50",
			r.OperationTotal, r.HourTotal, r.DayTotal)
	}
	if r.AnyExceeded() {
		t.Error("no caps configured → nothing should be exceeded")
	}
}

func TestBudget_AccumulatesAcrossAdds(t *testing.T) {
	b := NewBudget(Caps{})
	for i := 0; i < 5; i++ {
		b.Add(t0.Add(time.Duration(i)*time.Second), 10)
	}
	snap := b.Snapshot()
	if snap.OperationTotal != 50 || snap.HourTotal != 50 || snap.DayTotal != 50 {
		t.Errorf("snap = %+v, want 50/50/50", snap)
	}
}

func TestBudget_OperationCapExceeded(t *testing.T) {
	b := NewBudget(Caps{MaxPerOperation: 100})
	r := b.Add(t0, 50)
	if r.OperationExceeded {
		t.Error("50 ≤ 100 should not exceed")
	}
	r = b.Add(t0, 60)
	if !r.OperationExceeded {
		t.Errorf("110 > 100 should exceed, got %+v", r)
	}
}

func TestBudget_HourCap_SlidingWindow(t *testing.T) {
	b := NewBudget(Caps{MaxPerHour: 100})

	// Add 80 at t0.
	r := b.Add(t0, 80)
	if r.HourExceeded {
		t.Fatal("80 ≤ 100, should not exceed")
	}

	// Add 30 a minute later — total within the hour = 110, should exceed.
	r = b.Add(t0.Add(1*time.Minute), 30)
	if !r.HourExceeded || r.HourTotal != 110 {
		t.Errorf("110 > 100 within 1h: got %+v", r)
	}

	// Jump so far ahead that BOTH prior adds (at t0 and t0+1) have
	// aged out of the rolling hour. Add 10 fresh.
	r = b.Add(t0.Add(62*time.Minute), 10)
	if r.HourTotal != 10 {
		t.Errorf("after 62-min advance both adds aged out, hour total = %d, want 10", r.HourTotal)
	}
	if r.HourExceeded {
		t.Errorf("10 ≤ 100 should not exceed: %+v", r)
	}

	// And a case where one of two prior adds is still inside the
	// hour: add 25 at t0+30, jump to t0+45, the 25 should still
	// count.
	b2 := NewBudget(Caps{MaxPerHour: 100})
	b2.Add(t0, 50)
	b2.Add(t0.Add(30*time.Minute), 25)
	r = b2.Add(t0.Add(45*time.Minute), 5)
	// At t0+45: t0 is 45 min ago (in-hour), t0+30 is 15 min ago
	// (in-hour), so total = 50+25+5 = 80.
	if r.HourTotal != 80 {
		t.Errorf("partial in-hour: total = %d, want 80", r.HourTotal)
	}
}

func TestBudget_DayCap_SlidingWindow(t *testing.T) {
	b := NewBudget(Caps{MaxPerDay: 100})

	b.Add(t0, 50)
	r := b.Add(t0.Add(12*time.Hour), 40)
	if r.DayTotal != 90 || r.DayExceeded {
		t.Errorf("within day: total=%d exceeded=%v, want 90 false", r.DayTotal, r.DayExceeded)
	}

	// 25 hours later: the original 50 has aged out.
	r = b.Add(t0.Add(25*time.Hour), 20)
	if r.DayTotal != 60 {
		t.Errorf("after 25h, day total = %d, want 60", r.DayTotal)
	}
}

func TestBudget_LongIdle_ClearsEntireRing(t *testing.T) {
	b := NewBudget(Caps{})
	b.Add(t0, 500)

	// 2 days later — the whole ring should be stale.
	r := b.Add(t0.Add(48*time.Hour), 10)
	if r.HourTotal != 10 || r.DayTotal != 10 {
		t.Errorf("after 48h: hour=%d day=%d, want 10/10", r.HourTotal, r.DayTotal)
	}
}

func TestBudget_CounterOverflowSaturatesAndFailsClosed(t *testing.T) {
	max := ^uint64(0)
	b := NewBudget(Caps{MaxPerOperation: max, MaxPerHour: max, MaxPerDay: max})
	if got := b.Add(t0, max-1); got.AnyExceeded() || got.OperationTotal != max-1 {
		t.Fatalf("pre-overflow total = %+v", got)
	}
	got := b.Add(t0.Add(time.Second), 2)
	if got.OperationTotal != max || got.HourTotal != max || got.DayTotal != max {
		t.Fatalf("overflow wrapped instead of saturating: %+v", got)
	}
	if !got.AccountingFault || !got.AnyExceeded() {
		t.Fatalf("overflow must be an explicit fail-closed result: %+v", got)
	}
	got = b.Add(t0.Add(2*time.Second), 1)
	if !got.AccountingFault || !got.AnyExceeded() || got.OperationTotal != max {
		t.Fatalf("accounting fault must remain sticky without wrapping: %+v", got)
	}
	if !b.Snapshot().AccountingFault {
		t.Fatal("snapshot omitted sticky accounting fault")
	}
}

func TestBudget_EpochMinuteZeroIsInitializedAndNegativeTimeFailsClosed(t *testing.T) {
	b := NewBudget(Caps{MaxPerOperation: 10})
	first := b.Add(time.Unix(0, 0), 2)
	second := b.Add(time.Unix(60, 0), 3)
	if first.OperationTotal != 2 || second.OperationTotal != 5 || second.AccountingFault {
		t.Fatalf("minute-zero initialization lost valid accounting: first=%+v second=%+v", first, second)
	}
	negative := NewBudget(Caps{})
	got := negative.Add(time.Unix(-60, 0), 1)
	if !got.AccountingFault || !got.AnyExceeded() || got.OperationTotal != 0 {
		t.Fatalf("negative event time must fail closed without corrupting counters: %+v", got)
	}
	preEpochFraction := NewBudget(Caps{})
	got = preEpochFraction.Add(time.Unix(-1, 900_000_000), 1)
	if !got.AccountingFault || !got.AnyExceeded() {
		t.Fatalf("pre-epoch fractional-minute event must fail closed: %+v", got)
	}
}

func TestBudget_LateEventsAreAssignedToRetainedWindowsWithoutRegressingClock(t *testing.T) {
	b := NewBudget(Caps{})
	b.Add(t0, 10)
	latest := b.Add(t0.Add(2*time.Hour), 5)
	if latest.HourTotal != 5 || latest.DayTotal != 15 {
		t.Fatalf("latest totals = %+v", latest)
	}

	// Exactly 60 minutes behind the latest minute is retained for the day,
	// but falls outside the 60-minute hour window.
	lateHourEdge := b.Add(t0.Add(time.Hour), 3)
	if lateHourEdge.HourTotal != 5 || lateHourEdge.DayTotal != 18 || lateHourEdge.OperationTotal != 18 {
		t.Fatalf("late event at hour boundary was misbucketed: %+v", lateHourEdge)
	}
	// 59 minutes behind is inside both windows.
	lateInsideHour := b.Add(t0.Add(time.Hour+time.Minute), 2)
	if lateInsideHour.HourTotal != 7 || lateInsideHour.DayTotal != 20 || lateInsideHour.OperationTotal != 20 {
		t.Fatalf("late event inside hour was misbucketed: %+v", lateInsideHour)
	}
	if !b.Snapshot().LastActivity.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("late event regressed LastActivity: %s", b.Snapshot().LastActivity)
	}

	// A fresh event advances the window from the greatest observed minute,
	// not from the last delayed event timestamp.
	fresh := b.Add(t0.Add(3*time.Hour), 4)
	if fresh.HourTotal != 4 || fresh.DayTotal != 24 || fresh.OperationTotal != 24 {
		t.Fatalf("fresh event after late arrivals used a regressed clock: %+v", fresh)
	}
}

func TestBudget_LateEventsAcrossDayBoundaryOnlyCountInOperation(t *testing.T) {
	b := NewBudget(Caps{})
	b.Add(t0, 10)
	b.Add(t0.Add(48*time.Hour), 5)
	withinDay := b.Add(t0.Add(25*time.Hour), 3)
	if withinDay.DayTotal != 8 || withinDay.HourTotal != 5 || withinDay.OperationTotal != 18 {
		t.Fatalf("late event inside 24-hour window was misbucketed: %+v", withinDay)
	}
	outsideDay := b.Add(t0.Add(24*time.Hour), 2)
	if outsideDay.DayTotal != 8 || outsideDay.HourTotal != 5 || outsideDay.OperationTotal != 20 {
		t.Fatalf("late event older than 24 hours affected rolling totals: %+v", outsideDay)
	}
	boundary := b.Add(t0.Add(24*time.Hour+time.Minute), 4)
	if boundary.DayTotal != 12 || boundary.HourTotal != 5 || boundary.OperationTotal != 24 {
		t.Fatalf("late event at the retained day boundary was misbucketed: %+v", boundary)
	}
	if !b.Snapshot().LastActivity.Equal(t0.Add(48 * time.Hour)) {
		t.Fatalf("delayed event regressed LastActivity: %s", b.Snapshot().LastActivity)
	}
}

func TestBudget_ConcurrentAdds_Race(t *testing.T) {
	// -race in CI catches torn updates inside the ring.
	b := NewBudget(Caps{MaxPerHour: 1_000_000})
	var wg sync.WaitGroup
	const goroutines = 50
	const each = 200
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				b.Add(t0.Add(time.Duration(j)*time.Second), 1)
			}
		}()
	}
	wg.Wait()
	snap := b.Snapshot()
	want := uint64(goroutines * each)
	if snap.OperationTotal != want {
		t.Errorf("op total = %d, want %d", snap.OperationTotal, want)
	}
}

func TestTracker_AutoCreatesWithDefault(t *testing.T) {
	tr := NewTracker(Caps{MaxPerHour: 50})
	r := tr.Add(t0, "lineage:1", 60)
	if !r.HourExceeded {
		t.Errorf("60 > 50 should exceed under default caps: %+v", r)
	}
}

func TestTracker_KeyCapacityFailsClosedWithoutEvictingLifetimeBudget(t *testing.T) {
	tr := NewTrackerWithLimit(Caps{MaxPerOperation: 10}, 1)
	first := tr.Add(t0, "request:first", 4)
	if first.AnyExceeded() || first.OperationTotal != 4 {
		t.Fatalf("first key was not tracked: %+v", first)
	}
	second := tr.Add(t0, "request:second", 1)
	if !second.TrackingUnavailable || !second.AnyExceeded() {
		t.Fatalf("capacity exhaustion must be explicit and fail-closed: %+v", second)
	}
	if tr.Size() != 1 {
		t.Fatalf("capacity failure changed tracked keys: got %d", tr.Size())
	}
	first = tr.Add(t0.Add(time.Minute), "request:first", 7)
	if !first.OperationExceeded || first.OperationTotal != 11 {
		t.Fatalf("existing lifetime budget was evicted/reset: %+v", first)
	}
}

func TestTracker_RejectsUnboundedKeysAndReportsRegistrationCapacity(t *testing.T) {
	tr := NewTrackerWithLimit(Caps{}, 1)
	if got := tr.Add(t0, "", 1); !got.TrackingUnavailable || !got.AnyExceeded() {
		t.Fatalf("empty key must not become untracked acceptance: %+v", got)
	}
	if got := tr.Add(t0, string(make([]byte, MaxBudgetKeyBytes+1)), 1); !got.TrackingUnavailable || !got.AnyExceeded() {
		t.Fatalf("oversized key must not become untracked acceptance: %+v", got)
	}
	if err := tr.Register("configured:first", Caps{}); err != nil {
		t.Fatal(err)
	}
	if err := tr.Register("configured:second", Caps{}); err == nil {
		t.Fatal("registration beyond hard key limit succeeded")
	}
}

func TestTracker_RegisterOverridesDefault(t *testing.T) {
	tr := NewTracker(Caps{MaxPerHour: 50})
	tr.Register("user:8821", Caps{MaxPerHour: 1000})

	r := tr.Add(t0, "user:8821", 100)
	if r.HourExceeded {
		t.Errorf("100 ≤ 1000 (registered override) should not exceed: %+v", r)
	}
}

func TestTracker_Drop(t *testing.T) {
	tr := NewTracker(Caps{})
	tr.Add(t0, "request:abc", 10)
	if tr.Size() != 1 {
		t.Fatalf("size = %d after Add, want 1", tr.Size())
	}
	tr.Drop("request:abc")
	if tr.Size() != 0 {
		t.Errorf("size = %d after Drop, want 0", tr.Size())
	}
}

func TestTracker_SweepInactive(t *testing.T) {
	tr := NewTracker(Caps{})
	tr.Add(t0, "stale", 1)
	tr.Add(t0.Add(48*time.Hour), "fresh", 1)

	n := tr.SweepInactive(t0.Add(24 * time.Hour))
	if n != 1 {
		t.Errorf("swept %d, want 1", n)
	}
	if tr.Size() != 1 {
		t.Errorf("after sweep size = %d, want 1", tr.Size())
	}
	if _, ok := tr.Snapshot("fresh"); !ok {
		t.Error("fresh key should survive sweep")
	}
}

func TestTracker_Snapshot_UnknownKey(t *testing.T) {
	tr := NewTracker(Caps{})
	if _, ok := tr.Snapshot("never-added"); ok {
		t.Error("Snapshot of unknown key should return ok=false")
	}
}

func BenchmarkBudget_Add_SameMinute(b *testing.B) {
	bg := NewBudget(Caps{MaxPerHour: 1_000_000})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bg.Add(t0, 1)
	}
}

func BenchmarkBudget_Add_MinuteRollover(b *testing.B) {
	bg := NewBudget(Caps{MaxPerHour: 1_000_000})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bg.Add(t0.Add(time.Duration(i)*time.Minute), 1)
	}
}

func BenchmarkTracker_Add_Hot(b *testing.B) {
	tr := NewTracker(Caps{})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tr.Add(t0, "hot-key", 1)
	}
}

func TestInventoryBoundsRegistrationAndFailsClosedAtomically(t *testing.T) {
	i := NewInventory(2)
	if err := i.Register("queue.events", "events", 4); err != nil {
		t.Fatal(err)
	}
	if err := i.Register("another", "items", 1); err != nil {
		t.Fatal(err)
	}
	if err := i.Register("third", "items", 1); err == nil {
		t.Fatal("registration above inventory cap succeeded")
	}
	if err := i.Acquire(map[string]uint64{"queue.events": 3}); err != nil {
		t.Fatal(err)
	}
	if err := i.Acquire(map[string]uint64{"queue.events": 2, "missing": 1}); err == nil {
		t.Fatal("oversized or unknown reservation succeeded")
	}
	s := i.Snapshot()
	var queue ResourceSnapshot
	for _, r := range s {
		if r.Name == "queue.events" {
			queue = r
		}
	}
	if len(s) != 2 || queue.Used != 3 || queue.Rejected == 0 {
		t.Fatalf("failed multi-resource reservation partially committed: %+v", s)
	}
	if h := i.Health(); h.Healthy || h.Rejected == 0 {
		t.Fatalf("failed admission not surfaced in health: %+v", h)
	}
}

func TestInventoryAdjustAndReleaseAccountingFault(t *testing.T) {
	i := NewInventory(2)
	if err := i.Register("cache.bytes", "bytes", 100); err != nil {
		t.Fatal(err)
	}
	if err := i.Register("cache.items", "items", 10); err != nil {
		t.Fatal(err)
	}
	if err := i.Acquire(map[string]uint64{"cache.bytes": 60, "cache.items": 2}); err != nil {
		t.Fatal(err)
	}
	if err := i.Adjust(map[string]uint64{"cache.bytes": 60}, map[string]uint64{"cache.bytes": 110}); err == nil {
		t.Fatal("over-cap replace was accepted")
	}
	if got := i.Snapshot()[0].Used; got != 60 {
		t.Fatalf("failed adjust changed accounting: used=%d, want 60", got)
	}
	if err := i.Release("cache.items", 3); err == nil {
		t.Fatal("release underflow was accepted")
	}
	if h := i.Health(); h.Healthy || h.AccountingFault == 0 {
		t.Fatalf("accounting underflow not surfaced: %+v", h)
	}
}

func TestInventoryCeilingAcceptsStricterCapWithoutWidening(t *testing.T) {
	i := NewInventory(2)
	if err := i.Register("engine.bytes", "bytes", 64); err != nil {
		t.Fatal(err)
	}
	if err := i.RegisterCeiling("engine.bytes", "bytes", 128); err != nil {
		t.Fatal(err)
	}
	if !i.Healthy() {
		t.Fatal("a stricter existing shared cap should remain healthy")
	}
	if err := i.RegisterCeiling("engine.bytes", "bytes", 32); err == nil {
		t.Fatal("ceiling accepted an existing looser registration")
	}
	if i.Healthy() {
		t.Fatal("failed ceiling validation was not sticky")
	}
}
