package cagedeny

import (
	"fmt"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// twinSnap builds n distinct UDP twin destinations (each with an allowed TCP
// twin), each refused `each` times.
func twinSnap(n int, each uint64) egressguard.DenySnapshot {
	var ts []egressguard.DenyTuple
	for i := 0; i < n; i++ {
		ip := fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)
		ts = append(ts, tup(ip, 443, 0, 3), udpTup(ip, 443, each))
	}
	return snapOf(uint64(n)*each, ts...)
}

func twinLedger(src *fakeSource, c *clock, cfg Config) *Ledger {
	cfg.Source, cfg.Now = src, c.now
	cfg.Owners = func() map[uint64]string { return map[uint64]string{owner: "app1"} }
	return New(cfg)
}

func wl(t *testing.T, l *Ledger) *WorkloadStatus {
	t.Helper()
	w := l.Status().Workloads["app1"]
	if w == nil {
		t.Fatal("no workload status")
	}
	return w
}

// F14: the sort-probe suppression must not make twin refusals invisible. They
// stay out of the probing summary (no event below the threshold) but are
// counted exactly, per workload and per destination.
func TestTwinRefusalsAreCountedButDoNotAlertBelowThreshold(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: twinSnap(5, 4)} // 20 refusals
	l := twinLedger(src, c, Config{TwinThreshold: 100})
	ev, err := l.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 0 {
		t.Fatalf("below threshold produced events: %+v", ev)
	}
	w := wl(t, l)
	if w.Twin != 20 || w.TwinTracked != 5 || w.TwinOther != 0 {
		t.Fatalf("twin counters: %+v", w)
	}
	if len(w.TwinTop) != 5 || w.TwinTop[0].Denied != 4 || w.TwinTop[0].Proto != "udp" {
		t.Fatalf("twin top: %+v", w.TwinTop)
	}
	if !w.LastDenial.IsZero() {
		t.Fatalf("twin refusals must not count as a recent real denial")
	}
}

func TestTwinRefusalsOverThresholdEmitOneRateLimitedEvent(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: twinSnap(60, 4)} // 240 refusals
	l := twinLedger(src, c, Config{TwinThreshold: 100, TwinWindow: 5 * time.Minute})
	ev, _ := l.Poll()
	if len(ev) != 1 || ev[0].Kind != "twin_summary" || ev[0].Denied != 240 || ev[0].Tuples != 60 || ev[0].Total != 240 {
		t.Fatalf("expected one twin_summary of 240, got %+v", ev)
	}
	// More twin traffic inside the same window: counted, not re-alerted.
	c.t = c.t.Add(10 * time.Second)
	src.snap = twinSnap(60, 8)
	if ev, _ = l.Poll(); len(ev) != 0 {
		t.Fatalf("same window re-alerted: %+v", ev)
	}
	if w := wl(t, l); w.Twin != 480 {
		t.Fatalf("exact count lost: %d", w.Twin)
	}
	// A new window that is again over threshold alerts again.
	c.t = c.t.Add(6 * time.Minute)
	src.snap = twinSnap(60, 12)
	if ev, _ = l.Poll(); len(ev) != 1 || ev[0].Kind != "twin_summary" || ev[0].Denied != 240 {
		t.Fatalf("next window: %+v", ev)
	}
	// The twin_summary is not a probing summary and carries no destination.
	m := ToModel(ev[0], "h")
	if m.Tags["kind"] != "cage_twin_refusals" || m.Tags["twin_probing"] != "true" || m.Tags["probing"] != "" || m.Tags["denied_ip"] != "" {
		t.Fatalf("tags: %+v", m.Tags)
	}
}

func TestTwinTableIsBoundedAndOverflowIsCounted(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	src := &fakeSource{snap: twinSnap(300, 2)}
	l := twinLedger(src, c, Config{TwinThreshold: 1 << 30, TwinTopMax: 64})
	if _, err := l.Poll(); err != nil {
		t.Fatal(err)
	}
	w := wl(t, l)
	if w.Twin != 600 {
		t.Fatalf("exact total: %d", w.Twin)
	}
	if w.TwinTracked != 64 || w.TwinOther != 472 || w.TwinOtherDests != 236 {
		t.Fatalf("bound/overflow: tracked=%d other=%d otherDests=%d", w.TwinTracked, w.TwinOther, w.TwinOtherDests)
	}
	if len(w.TwinTop) > maxTopTuples {
		t.Fatalf("top not capped: %d", len(w.TwinTop))
	}
}

// A refused tuple must never become learnable because it is a twin: the
// twin accounting must not touch the learning judge. A destination that was
// only ever denied stays DeniedOnly; the twin's own endpoint keeps the
// judge's existing verdict (mixed because TCP was allowed).
func TestTwinAccountingDoesNotFeedLearning(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	ts := []egressguard.DenyTuple{tup("1.1.1.1", 443, 0, 3), udpTup("1.1.1.1", 443, 50), tup("6.6.6.6", 4444, 7, 0)}
	src := &fakeSource{snap: snapOf(57, ts...)}
	l := twinLedger(src, c, Config{TwinThreshold: 10})
	l.Poll()
	if !l.DeniedOnly("app1", "6.6.6.6", 4444) {
		t.Fatal("a denied-only tuple must stay unlearnable")
	}
	if l.DeniedOnly("app1", "1.1.1.1", 443) {
		t.Fatal("the allowed TCP endpoint is mixed, not denied-only (unchanged behaviour)")
	}
	// A UDP-only refusal with no allowed TCP twin is not a twin and stays denied-only.
	src.snap = snapOf(60, append(ts, udpTup("7.7.7.7", 53, 3))...)
	l.Poll()
	if !l.DeniedOnly("app1", "7.7.7.7", 53) {
		t.Fatal("UDP-only refusal must stay unlearnable")
	}
}
