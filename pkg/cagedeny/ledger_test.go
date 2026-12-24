package cagedeny

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

type fakeSource struct {
	snap egressguard.DenySnapshot
	err  error
}

func (f *fakeSource) DenyStats() (egressguard.DenySnapshot, error) { return f.snap, f.err }

const owner = uint64(4242)

func tup(ip string, port uint16, denied, allowed uint64) egressguard.DenyTuple {
	return egressguard.DenyTuple{Owner: owner, Kind: egressguard.StatKindEgress, Protocol: 6, Port: port, IP: netip.MustParseAddr(ip), Denied: denied, Allowed: allowed, FirstNS: 1, LastNS: 100}
}

func snapOf(total uint64, ts ...egressguard.DenyTuple) egressguard.DenySnapshot {
	return egressguard.DenySnapshot{Tuples: ts, TotalDenied: map[uint64]uint64{owner: total}}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTest(src *fakeSource, c *clock) *Ledger {
	return New(Config{Source: src, Owners: func() map[uint64]string { return map[uint64]string{owner: "app1"} }, Now: c.now})
}

func TestDeltasAreAttributedAndExact(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(3, tup("8.8.8.8", 53, 3, 0))}
	l := newTest(src, c)
	ev, err := l.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 2 || ev[0].Kind != "tuple" || ev[0].Workload != "app1" || ev[0].Tuple.Port != 53 || ev[1].Kind != "summary" || ev[1].Denied != 3 || ev[1].Total != 3 {
		t.Fatalf("first poll: %+v", ev)
	}
	// Nothing new: silence.
	c.t = c.t.Add(2 * time.Second)
	if ev, _ = l.Poll(); len(ev) != 0 {
		t.Fatalf("idle poll produced events: %+v", ev)
	}
	// Two more denials of the same tuple: a summary of exactly 2, no new tuple event.
	c.t = c.t.Add(11 * time.Second)
	src.snap = snapOf(5, tup("8.8.8.8", 53, 5, 0))
	ev, _ = l.Poll()
	if len(ev) != 1 || ev[0].Kind != "summary" || ev[0].Denied != 2 || ev[0].Novel != 0 || ev[0].Tuples != 1 {
		t.Fatalf("second poll: %+v", ev)
	}
}

// A 50k-denied-attempt flood across thousands of unique destinations must
// produce a bounded number of events, lose no count, and report what the
// budget held back.
func TestFloodIsRateLimitedAndLosesNoCount(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{}
	l := newTest(src, c)
	var ts []egressguard.DenyTuple
	for i := 0; i < 5000; i++ {
		ts = append(ts, tup(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}).String(), 443, 10, 0))
	}
	src.snap = snapOf(50000, ts...)
	events, summed := 0, uint64(0)
	var lastSummary Event
	for i := 0; i < 3; i++ { // three polls within 6 s
		ev, err := l.Poll()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ev {
			events++
			if e.Kind == "summary" {
				summed += e.Denied
				lastSummary = e
			}
		}
		c.t = c.t.Add(2 * time.Second)
	}
	if events > 20 {
		t.Fatalf("flood produced %d events, want a bounded handful", events)
	}
	if summed != 50000 || lastSummary.Suppressed < 4900 {
		t.Fatalf("summed=%d suppressed=%d: counts must be exact and the suppression visible", summed, lastSummary.Suppressed)
	}
	// Continued flood across a long run: one summary budget, never more.
	events = 0
	total := uint64(50000)
	for i := 0; i < 60; i++ { // 60 polls x 2 s = 2 min
		total += 7000
		src.snap = snapOf(total, ts...)
		ev, _ := l.Poll()
		events += len(ev)
		c.t = c.t.Add(2 * time.Second)
	}
	if events > 2*60/10+defaultSummaryBurst {
		t.Fatalf("sustained flood produced %d events in 2 minutes", events)
	}
	st := l.Status().Workloads["app1"]
	if st.Denied != total {
		t.Fatalf("status total %d != kernel total %d", st.Denied, total)
	}
}

func TestStatusListsMostDeniedDestinations(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	var ts []egressguard.DenyTuple
	for i := 0; i < 15; i++ {
		ts = append(ts, tup(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}).String(), 443, uint64(i+1), 0))
	}
	l := newTest(&fakeSource{snap: snapOf(120, ts...)}, c)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	top := l.Status().Workloads["app1"].Top
	if got := l.Status().Workloads["app1"].Allowed; got != 0 {
		t.Fatalf("allowed=%d", got)
	}
	if len(top) != maxTopTuples || top[0].Denied != 15 || top[0].IP != "10.0.0.15" || top[0].Proto != "tcp" || top[9].Denied != 6 {
		t.Fatalf("top: %+v", top)
	}
}

func TestStatusCountsAllowedAttempts(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	l := newTest(&fakeSource{snap: snapOf(2, tup("1.0.0.1", 443, 2, 0), tup("1.1.1.1", 443, 0, 40), tup("9.9.9.9", 53, 0, 2))}, c)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if got := l.Status().Workloads["app1"].Allowed; got != 42 {
		t.Fatalf("allowed=%d want 42", got)
	}
}

func TestEvictionIsAccounted(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(100, tup("1.1.1.1", 80, 40, 0))}
	l := newTest(src, c)
	ev, _ := l.Poll()
	var sum Event
	for _, e := range ev {
		if e.Kind == "summary" {
			sum = e
		}
	}
	if sum.Evicted != 60 || l.Status().Workloads["app1"].Evicted != 60 {
		t.Fatalf("evicted not reported: %+v", sum)
	}
}

func TestJudgeDeniedOnlyMixedAndLaterAllowed(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(9,
		tup("1.0.0.1", 443, 5, 0),  // only denied
		tup("1.1.1.1", 443, 0, 12), // only allowed
		tup("9.9.9.9", 53, 3, 2),   // mixed
		tup("::ffff:7.7.7.7", 80, 1, 0),
	)}
	l := newTest(src, c)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip   string
		port uint16
		want bool
	}{
		{"1.0.0.1", 443, true},
		{"1.1.1.1", 443, false},
		{"9.9.9.9", 53, false},
		{"7.7.7.7", 80, true},
		{"::ffff:7.7.7.7", 80, true},
		{"2.2.2.2", 443, false}, // never seen
		{"1.0.0.1", 80, false},  // other port
		{"not-an-ip", 80, false},
	}
	for _, tc := range cases {
		if got := l.DeniedOnly("app1", tc.ip, tc.port); got != tc.want {
			t.Errorf("DeniedOnly(%s,%d)=%v want %v", tc.ip, tc.port, got, tc.want)
		}
	}
	if l.DeniedOnly("other", "1.0.0.1", 443) {
		t.Error("another workload's denial leaked")
	}
	// A new policy allows the destination and it succeeds: learnable again.
	c.t = c.t.Add(time.Second)
	src.snap = snapOf(9, tup("1.0.0.1", 443, 5, 1))
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if l.DeniedOnly("app1", "1.0.0.1", 443) {
		t.Error("a tuple that later succeeded is still judged denied-only")
	}
}

// An attacker floods unique destinations so the kernel LRU evicts most of
// them. The evicted ones look never-seen, so a naive judge would learn them.
// Once evictions are visible the judge must demand proof of success.
func TestEvictionFlipsTheJudgeToProofOfSuccess(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(100, tup("1.0.0.1", 443, 5, 0), tup("1.1.1.1", 443, 0, 9))}
	l := newTest(src, c)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if !l.DeniedOnly("app1", "1.0.0.1", 443) || l.DeniedOnly("app1", "1.1.1.1", 443) {
		t.Fatal("precondition: the held tuples are judged")
	}
	// 95 of the 100 denials belong to tuples the kernel no longer holds.
	if l.DeniedOnly("app1", "10.9.9.9", 443) == false {
		// strict mode: a destination with no allowed attempt is not learnable
		t.Fatal("an evicted tuple was judged learnable")
	}
	if l.DeniedOnly("app1", "1.1.1.1", 443) {
		t.Fatal("a destination the cage allowed must stay learnable")
	}
	// Without evictions an unseen destination is NOT judged denied (pre-arm /
	// observe-mode windows must not lose data).
	src.snap = snapOf(5, tup("1.0.0.1", 443, 5, 0))
	c.t = c.t.Add(time.Second)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if l.DeniedOnly("app1", "10.9.9.9", 443) {
		t.Fatal("without evictions an unseen destination must be learnable")
	}
}

func TestBindJudge(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := egressguard.DenyTuple{Owner: owner, Kind: egressguard.StatKindBind, Protocol: 6, Port: 8081, Denied: 2}
	l := newTest(&fakeSource{snap: snapOf(2, b)}, c)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	if !l.DeniedBindOnly("app1", 8081) || l.DeniedBindOnly("app1", 8082) || l.DeniedOnly("app1", "0.0.0.0", 8081) {
		t.Fatal("bind judge must be separate from the egress judge")
	}
}

func TestPollErrorKeepsPreviousJudgeAndIsCounted(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(5, tup("1.0.0.1", 443, 5, 0))}
	l := newTest(src, c)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	src.err = errors.New("map read failed")
	if _, err := l.Poll(); err == nil {
		t.Fatal("error swallowed")
	}
	if !l.DeniedOnly("app1", "1.0.0.1", 443) || l.Status().PollErrors != 1 || l.Status().LastError == "" {
		t.Fatal("a failed read must keep the last judgement and be visible")
	}
}

func TestRestartReportsOnlyWhatIsNew(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deny.json")
	boot := "boot-A"
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(10, tup("1.0.0.1", 443, 10, 0))}
	mk := func(s *fakeSource) *Ledger {
		return New(Config{Source: s, Owners: func() map[uint64]string { return map[uint64]string{owner: "app1"} }, Now: c.now, StatePath: path, BootID: func() string { return boot }})
	}
	l := mk(src)
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	l.Flush()
	// Daemon restarts; the pinned kernel counters carry on. 4 more denials
	// happened while it was down, on a destination newer than the watermark.
	c.t = c.t.Add(time.Minute)
	t2 := tup("1.0.0.1", 443, 10, 0)
	t3 := tup("5.5.5.5", 25, 4, 0)
	t3.LastNS = 500
	src2 := &fakeSource{snap: snapOf(14, t2, t3)}
	l2 := mk(src2)
	ev, err := l2.Poll()
	if err != nil {
		t.Fatal(err)
	}
	var sum *Event
	tuples := 0
	for i := range ev {
		if ev[i].Kind == "summary" {
			sum = &ev[i]
		} else {
			tuples++
			if ev[i].Tuple.Port != 25 {
				t.Fatalf("old destination re-announced: %+v", ev[i])
			}
		}
	}
	if sum == nil || sum.Denied != 4 || tuples != 1 {
		t.Fatalf("after restart: sum=%+v tuples=%d events=%+v", sum, tuples, ev)
	}
	// A different boot: counters and cgroup ids are new; nothing is carried.
	l.Flush()
	boot = "boot-B"
	l3 := mk(&fakeSource{snap: snapOf(3, tup("1.0.0.1", 443, 3, 0))})
	ev, _ = l3.Poll()
	if len(ev) != 2 || ev[1].Denied != 3 {
		t.Fatalf("new boot must start from the full counters: %+v", ev)
	}
}

func TestCounterGoingBackwardsIsNotNegative(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: snapOf(50, tup("1.0.0.1", 443, 50, 0))}
	l := newTest(src, c)
	_, _ = l.Poll()
	c.t = c.t.Add(time.Minute)
	src.snap = snapOf(4, tup("1.0.0.1", 443, 4, 0)) // recreated after a reload
	ev, _ := l.Poll()
	if len(ev) != 1 || ev[0].Denied != 4 {
		t.Fatalf("reset counters: %+v", ev)
	}
}
