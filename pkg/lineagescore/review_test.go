package lineagescore

import (
	"strconv"
	"testing"
	"time"
)

func TestBatchedEvictionAndProtection(t *testing.T) {
	const cap = 1000
	e := New(Opts{Threshold: 80, Window: time.Hour, MaxStates: cap})
	t0 := time.Unix(1_000_000, 0)
	// a real chain: fired AND well-scored
	e.Observe(sig("c:real", "request", "r1", 50, t0))
	if v := e.Observe(sig("c:real", "request", "r2", 40, t0.Add(time.Second))); v == nil {
		t.Fatal("real chain must fire")
	}
	// a half-scored (>= threshold/2) unfired chain is protected too
	e.Observe(sig("c:warm", "request", "r1", 45, t0.Add(2*time.Second)))
	// burst of 3x cap distinct cheap keys
	for i := 0; i < 3*cap; i++ {
		e.Observe(sig("c:burst"+strconv.Itoa(i), "request", "r", 1, t0.Add(time.Duration(10+i)*time.Millisecond)))
	}
	if _, ok := e.Narrative("c:real"); !ok {
		t.Fatal("a fired chain's state was laundered out by a burst of cheap keys")
	}
	if _, ok := e.Narrative("c:warm"); !ok {
		t.Fatal("a high-score chain's state was evicted before low-score ones")
	}
	st := e.Stats()
	if st.StatesLive > cap+cap/evictSlackDiv {
		t.Fatalf("table not bounded: %d", st.StatesLive)
	}
	if st.StatesEvicted == 0 || st.StatesEvictedInWindow != st.StatesEvicted {
		t.Fatalf("in-window evictions must be counted: %+v", st)
	}
	if st.FiredStatesEvicted != 0 {
		t.Fatalf("no fired state should have been evicted: %d", st.FiredStatesEvicted)
	}
	// the chain must still not re-fire from scratch (hasFired survived): a tiny
	// extra signal inside cooldown stays quiet
	if v := e.Observe(sig("c:real", "request", "r3", 5, t0.Add(time.Minute))); v != nil {
		t.Fatalf("laundered state would re-fire: %+v", v)
	}
}

func TestBatchEvictionIsAmortised(t *testing.T) {
	const cap = 1000
	e := New(Opts{Threshold: 1 << 30, MaxStates: cap})
	t0 := time.Unix(1_000_000, 0)
	evictBatches := 0
	prev := uint64(0)
	for i := 0; i < 5*cap; i++ {
		e.Observe(sig("c:"+strconv.Itoa(i), "request", "r", 1, t0.Add(time.Duration(i)*time.Millisecond)))
		if s := e.st.StatesEvicted; s != prev {
			evictBatches++
			prev = s
		}
	}
	// each batch frees ~20% of cap, so evicting 4*cap states needs ~ 4cap/(0.2cap) = 20 batches,
	// not one per new key (the old code swept+sorted on EVERY new key over the cap)
	if evictBatches > 40 {
		t.Fatalf("eviction ran %d times for %d new keys: not batched", evictBatches, 5*cap)
	}
}

func Benchmark25kKeys(b *testing.B) {
	e := New(Opts{Threshold: 1 << 30})
	t0 := time.Unix(1_000_000, 0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Observe(sig("c:"+strconv.Itoa(i%25000), "request", "r", 1, t0.Add(time.Duration(i)*time.Microsecond)))
	}
}

func TestPerSignalCostBoundedAt25kKeys(t *testing.T) {
	e := New(Opts{Threshold: 1 << 30})
	t0 := time.Unix(1_000_000, 0)
	start := time.Now()
	for i := 0; i < 25000; i++ {
		e.Observe(sig("c:"+strconv.Itoa(i), "request", "r", 1, t0.Add(time.Duration(i)*time.Millisecond)))
	}
	elapsed := time.Since(start)
	// The old code did a full scan plus sort.Slice of ~20k states on EVERY
	// signal over the cap: roughly 5000 signals x several ms = tens of
	// seconds. Batch eviction takes tens of milliseconds in total. The bound
	// is on the TOTAL, not the single slowest call: a per-call maximum failed
	// under a loaded host on one GC pause or scheduler stall (2026-12-24: it
	// failed in the full suite and passed 3/3 alone), while a regression
	// cannot hide in a total.
	if elapsed > 5*time.Second {
		t.Fatalf("25000 signals took %v: per-signal eviction cost is no longer bounded", elapsed)
	}
	if got := e.Stats().StatesLive; got > defaultMaxStates+defaultMaxStates/evictSlackDiv {
		t.Fatalf("states %d", got)
	}
}

func TestClockSkewGuard(t *testing.T) {
	now := time.Unix(2_000_000, 0)
	e := New(Opts{Threshold: 1 << 30, Window: time.Hour, Now: func() time.Time { return now }})
	e.Observe(sig("c:a", "request", "r", 1, now))
	// an attacker/future timestamp must not push maxAt forward and expire everything
	e.Observe(sig("c:future", "request", "r", 1, now.Add(100*24*time.Hour)))
	for i := 0; i < sweepEvery; i++ {
		e.Observe(sig("c:x"+strconv.Itoa(i), "request", "r", 1, now))
	}
	if _, ok := e.Narrative("c:a"); !ok {
		t.Fatal("a future timestamp deleted live state")
	}
	st := e.Stats()
	if st.SignalsClamped != 1 {
		t.Fatalf("clamped = %d, want 1", st.SignalsClamped)
	}
	// ancient timestamp is clamped to now-window (still counted)
	e.Observe(sig("c:old", "request", "r", 1, now.Add(-10*365*24*time.Hour)))
	if e.Stats().SignalsClamped != 2 {
		t.Fatal("past clamp not counted")
	}
}

func TestSensorBucketIsBoundedLabelledAndNeverChain(t *testing.T) {
	e := New(Opts{Threshold: 80})
	t0 := time.Unix(1000, 0)
	mk := func(sensor, rid string, w int, at time.Time) Signal {
		s := sig("s:"+sensor, "fallback_sensor", rid, w, at)
		return s
	}
	// weak FIM signals accumulate in ONE bucket (old code: one u:N state per signal)
	var v *Verdict
	for i := 0; i < 20 && v == nil; i++ {
		v = e.Observe(mk("fim", "fim.r"+strconv.Itoa(i), 20, t0.Add(time.Duration(i)*time.Second)))
	}
	if v == nil || v.Key != "s:fim" || v.KeyKind != "fallback_sensor" {
		t.Fatalf("weak identity-less signals must accumulate to a labelled bucket verdict: %+v", v)
	}
	if v.Score < 160 {
		t.Fatalf("the sensor bucket has its own (2x) threshold: fired at %d", v.Score)
	}
	// a chain's state is never affected
	if _, ok := e.Narrative("c:a"); ok {
		t.Fatal("chain state must be separate")
	}
	// bucket count is bounded (<= 64 + overflow)
	e2 := New(Opts{Threshold: 1 << 30})
	for i := 0; i < 500; i++ {
		e2.Observe(mk("sensor"+strconv.Itoa(i), "r", 1, t0))
	}
	st := e2.Stats()
	if st.SensorBuckets > maxSensorBuckets+1 || st.SensorBucketOverflow == 0 || st.FallbackScored != 500 {
		t.Fatalf("sensor buckets must be bounded and counted as fallback: %+v", st)
	}
}

func TestDuplicateConnectCountsOnce(t *testing.T) {
	e := New(Opts{Threshold: 80})
	t0 := time.Unix(1000, 0)
	mk := func(rid, conn string, w int, at time.Time) Signal {
		s := sig("c:a", "request", rid, w, at)
		s.Conn = conn
		return s
	}
	// the tracepoint + kprobe pair for ONE connect: same key/rule/pidgen/dst within 2s
	e.Observe(mk("net.weak", "198.51.100.1:4444", 30, t0))
	e.Observe(mk("net.weak", "198.51.100.1:4444", 30, t0.Add(40*time.Millisecond)))
	n, _ := e.Narrative("c:a")
	if n.Score != 30 || len(n.Steps) != 1 {
		t.Fatalf("one connect must count once: %+v", n)
	}
	if e.Stats().DuplicateSignalsSuppressed != 1 || e.Stats().EventsScored != 1 {
		t.Fatalf("counters: %+v", e.Stats())
	}
	// a different destination / port is a different connect
	e.Observe(mk("net.weak", "198.51.100.2:4444", 30, t0.Add(100*time.Millisecond)))
	e.Observe(mk("net.weak", "198.51.100.1:4445", 30, t0.Add(110*time.Millisecond)))
	// the same dst again AFTER the window is a distinct connect
	e.Observe(mk("net.weak", "198.51.100.1:4444", 30, t0.Add(5*time.Second)))
	n, _ = e.Narrative("c:a")
	if len(n.Steps) != 4 {
		t.Fatalf("two real distinct connects count twice (4 here): %d", len(n.Steps))
	}
}

func TestRuleRepeatCap(t *testing.T) {
	e := New(Opts{Threshold: 80})
	t0 := time.Unix(1000, 0)
	// one weak rule (+20) repeated 30 times can never reach 80 alone
	for i := 0; i < 30; i++ {
		if v := e.Observe(sig("c:a", "request", "weak.rule", 20, t0.Add(time.Duration(i)*time.Second))); v != nil {
			t.Fatalf("a single repeated weak rule reached the threshold at i=%d: %+v", i, v)
		}
	}
	n, _ := e.Narrative("c:a")
	if n.Score != 60 {
		t.Fatalf("cap = 3 x max weight = 60, got %d", n.Score)
	}
	// a second distinct rule still adds normally (existing semantics)
	if v := e.Observe(sig("c:a", "request", "other.rule", 25, t0.Add(time.Minute))); v == nil {
		t.Fatal("distinct rules still add: 60 + 25 >= 80")
	}
}

func TestCampaignDiversityAndIPWeight(t *testing.T) {
	t0 := time.Unix(1000, 0)
	mk := func(camp, chain, rid string, w int, at time.Time) Signal {
		s := sig("c:"+chain, "request", rid, w, at)
		s.Campaign = camp
		return s
	}
	run := func(camp string, weights [3]int, chains int) *Verdict {
		e := New(Opts{Threshold: 1000})
		var got *Verdict
		for i, r := range []string{"a", "b", "c"} {
			_, c := e.ObserveBoth(mk(camp, "c"+strconv.Itoa(i%chains), r, weights[i], t0.Add(time.Duration(i)*time.Second)))
			if c != nil {
				got = c
			}
		}
		return got
	}
	// 2 chains on an IP campaign never fire; 3 do (given a heavy member)
	if run("ip:1.2.3.4", [3]int{60, 40, 40}, 2) != nil {
		t.Fatal("2 chains must not form an IP campaign")
	}
	if run("ip:1.2.3.4", [3]int{60, 40, 40}, 3) == nil {
		t.Fatal("3 chains with a heavy member form an IP campaign")
	}
	// NAT risk: three chains of only weak signals (all < 50) never form an IP campaign
	if run("ip:1.2.3.4", [3]int{40, 40, 40}, 3) != nil {
		t.Fatal("an IP campaign needs a member signal >= 50")
	}
	// ... but a session campaign has no IP-sharing risk
	if run("ses:1.2.3.4:1000.7", [3]int{40, 40, 40}, 3) == nil {
		t.Fatal("session campaign")
	}
	// shared dropped origin: 2 chains suffice, no IP, no heavy requirement
	if run("orig:aaaaaaaaaaaaaaaa", [3]int{40, 40, 40}, 2) == nil {
		t.Fatal("2 chains + shared dropped origin form a campaign")
	}
	// chains that already FIRED as incidents do not count as diversity
	e := New(Opts{Threshold: 80})
	for _, c := range []string{"c1", "c2"} {
		e.Observe(sig("c:"+c, "request", "x", 90, t0)) // fires
	}
	var camp *Verdict
	for i, r := range []string{"a", "b", "c"} {
		_, c := e.ObserveBoth(mk("ses:9.9.9.9:1.1", "c"+strconv.Itoa(1+i%2), r, 41, t0.Add(time.Duration(i)*time.Second)))
		if c != nil {
			camp = c
		}
	}
	if camp != nil {
		t.Fatal("already-fired chains must not count as chain diversity")
	}
	if e.Stats().CampaignsDiversityRefused == 0 {
		t.Fatal("diversity refusals must be surfaced")
	}
}

func TestRearmCampaignAfterEmitFailure(t *testing.T) {
	e := New(Opts{Threshold: 1000})
	t0 := time.Unix(1000, 0)
	mk := func(chain, rid string, at time.Time) Signal {
		s := sig("c:"+chain, "request", rid, 40, at)
		s.Campaign = "ses:1.1.1.1:5.5"
		return s
	}
	var camp *Verdict
	for i, r := range []string{"a", "b", "c"} {
		_, c := e.ObserveBoth(mk("c"+strconv.Itoa(i), r, t0.Add(time.Duration(i)*time.Second)))
		if c != nil {
			camp = c
		}
	}
	if camp == nil {
		t.Fatal("campaign should have fired")
	}
	// the emit failed (queue full / sealed): without a re-arm the next signal is
	// suppressed for the whole window; with it, it re-emits
	if _, c := e.ObserveBoth(mk("c3", "d", t0.Add(10*time.Second))); c != nil {
		t.Fatal("precondition: suppressed within cooldown")
	}
	e.RearmCampaign(camp.Key)
	_, c := e.ObserveBoth(mk("c4", "e", t0.Add(11*time.Second)))
	if c == nil {
		t.Fatal("a campaign whose emission failed must re-fire")
	}
	if e.Stats().CampaignsEmitFailed != 1 {
		t.Fatal("emit failure counted")
	}
}

func TestLinkedFromSideReference(t *testing.T) {
	e := New(Opts{Threshold: 80})
	t0 := time.Unix(1000, 0)
	s := sig("c:exec", "request", "r1", 50, t0)
	s.LinkedFrom = "aaaaaaaaaaaaaaaa"
	e.Observe(s)
	v := e.Observe(sig("c:exec", "request", "r2", 40, t0.Add(time.Second)))
	if v == nil || len(v.LinkedFrom) != 1 || v.LinkedFrom[0] != "aaaaaaaaaaaaaaaa" || v.KeyKind != "request" || v.Key != "c:exec" {
		t.Fatalf("linked_from must be a side reference, key unchanged: %+v", v)
	}
}
