package lineagescore

import (
	"strconv"
	"testing"
	"time"
)

func sig(key, kind, rid string, w int, at time.Time) Signal {
	return Signal{Key: key, KeyKind: kind, RuleID: rid, Weight: w, At: at, Sensor: "s", Kind: "k", PIDGen: "1.2"}
}

func TestKeyedBucketsAreIndependent(t *testing.T) {
	e := New(Opts{Threshold: 80})
	t0 := time.Unix(1000, 0)
	if v := e.Observe(sig("c:a", "request", "r1", 50, t0)); v != nil {
		t.Fatal("below threshold")
	}
	if v := e.Observe(sig("c:b", "request", "r2", 50, t0)); v != nil {
		t.Fatal("a different key must not add to the first")
	}
	v := e.Observe(sig("c:a", "request", "r3", 40, t0.Add(time.Second)))
	if v == nil || v.Key != "c:a" || v.KeyKind != "request" || len(v.Steps) != 2 || v.Signals != 2 {
		t.Fatalf("verdict for c:a: %+v", v)
	}
}

func TestStepsOrderedAndBounded(t *testing.T) {
	e := New(Opts{Threshold: 1 << 30})
	t0 := time.Unix(1000, 0)
	for i := 0; i < 80; i++ {
		e.Observe(sig("c:a", "request", "r"+strconv.Itoa(i), 1, t0.Add(time.Duration(79-i)*time.Second)))
	}
	n, ok := e.Narrative("c:a")
	if !ok || len(n.Steps) != maxSteps {
		t.Fatalf("steps must be bounded to %d: %d", maxSteps, len(n.Steps))
	}
	for i := 1; i < len(n.Steps); i++ {
		if n.Steps[i].At.Before(n.Steps[i-1].At) {
			t.Fatal("steps must be time-ordered")
		}
	}
}

func TestStateSweepAndCap(t *testing.T) {
	e := New(Opts{Threshold: 1 << 30, Window: time.Minute})
	t0 := time.Unix(1000, 0)
	for i := 0; i < 600; i++ {
		e.Observe(sig("c:"+strconv.Itoa(i), "request", "r", 1, t0))
	}
	// jump past the window: old states must be swept on the next sweep tick
	for i := 0; i < sweepEvery; i++ {
		e.Observe(sig("c:late"+strconv.Itoa(i), "request", "r", 1, t0.Add(10*time.Minute)))
	}
	if st := e.Stats(); st.StatesLive > sweepEvery+1 {
		t.Fatalf("expired states must be swept: %d live", st.StatesLive)
	}
}

func TestEntryCapCounted(t *testing.T) {
	e := New(Opts{Threshold: 1 << 30})
	t0 := time.Unix(1000, 0)
	for i := 0; i < maxEntriesPerKey+10; i++ {
		e.Observe(sig("c:a", "request", "r", 1, t0.Add(time.Duration(i)*time.Millisecond)))
	}
	if e.Stats().EntriesEvicted != 10 {
		t.Fatalf("evictions must be counted: %d", e.Stats().EntriesEvicted)
	}
}

func TestLegacyPathUnchanged(t *testing.T) {
	e := New(Opts{Threshold: 80, LineageOf: func(uint32) uint32 { return 7 }})
	t0 := time.Unix(1000, 0)
	e.Observe(Signal{PID: 1, RuleID: "a", Weight: 50, At: t0})
	v := e.Observe(Signal{PID: 2, RuleID: "b", Weight: 50, At: t0})
	if v == nil || v.LineageRoot != 7 || v.Key != "p:7" {
		t.Fatalf("legacy keyed verdict: %+v", v)
	}
	if st := e.Stats(); st.EventsByKeyKind["legacy_lineage"] != 2 || st.FallbackShare != 1 {
		t.Fatalf("legacy signals count as fallback: %+v", st)
	}
}

func TestCampaignCriteria(t *testing.T) {
	t0 := time.Unix(1000, 0)
	mk := func(chain, rid string, w int, at time.Time) Signal {
		s := sig("c:"+chain, "request", rid, w, at)
		s.Campaign = "ses:1.2.3.4:1000.7"
		return s
	}
	// one chain alone, even with many rules: never a campaign (MinChains)
	e := New(Opts{Threshold: 1000})
	var camp *Verdict
	for i, r := range []string{"a", "b", "c", "d"} {
		_, camp = e.ObserveBoth(mk("x", r, 40, t0.Add(time.Duration(i)*time.Second)))
	}
	if camp != nil {
		t.Fatal("a single chain must not form a campaign")
	}
	// many chains, ONE rule: never (MinRules)
	e = New(Opts{Threshold: 1000})
	for i := 0; i < 10; i++ {
		_, camp = e.ObserveBoth(mk("c"+strconv.Itoa(i), "same", 40, t0.Add(time.Duration(i)*time.Second)))
	}
	if camp != nil {
		t.Fatal("one repeated rule must not form a campaign")
	}
	// 3 chains, 3 distinct rules, 40 each = 120
	e = New(Opts{Threshold: 1000})
	var got *Verdict
	for i, r := range []string{"a", "b", "c"} {
		_, c := e.ObserveBoth(mk("c"+strconv.Itoa(i), r, 40, t0.Add(time.Duration(i)*time.Second)))
		if c != nil {
			got = c
		}
	}
	if got == nil || !got.Campaign || got.KeyKind != "campaign" || len(got.Members) != 3 || got.Score != 120 {
		t.Fatalf("campaign: %+v", got)
	}
	// outside the campaign window: entries expire
	e = New(Opts{Threshold: 1000})
	for i, r := range []string{"a", "b", "c"} {
		_, c := e.ObserveBoth(mk("c"+strconv.Itoa(i), r, 40, t0.Add(time.Duration(i)*7*time.Hour)))
		if c != nil {
			t.Fatal("evidence spread past the campaign window must not combine")
		}
	}
	// cooldown: a campaign does not re-fire at the same tier
	e = New(Opts{Threshold: 1000})
	fires := 0
	for i := 0; i < 8; i++ {
		_, c := e.ObserveBoth(mk("c"+strconv.Itoa(i%4), []string{"a", "b", "c"}[i%3], 40, t0.Add(time.Duration(i)*time.Second)))
		if c != nil {
			fires++
		}
	}
	if fires != 1 {
		t.Fatalf("campaign must fire once per tier within cooldown, fired %d", fires)
	}
}
