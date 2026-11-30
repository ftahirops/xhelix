package shadowgate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// Regression tests for the independent adversarial review of the P5 gate.

func recDirOf(h *harness, id string) string { return filepath.Join(h.dir, tUnit, tSHA, id) }

func evKeys(g cagepolicy.GateReport) []string {
	var k []string
	for _, u := range g.Shadow.Unexpected {
		k = append(k, u.Key)
	}
	return k
}

// F1: stop -> start must not discard an earlier would-block.
func TestF1StopStartDoesNotDiscardEarlierWouldBlock(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	fired := false
	h.run(2*24*time.Hour, func(now time.Time) {
		h.goodTraffic(now)
		if !fired {
			fired = true
			h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), sysObs(tSHA))
		}
	})
	if _, err := h.svc.Stop(tUnit, tSHA, "oops"); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(2 * time.Second)
	h.start()
	h.run(sevenDaysPlus+time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "unexpected would-block") {
		t.Fatalf("stop->start laundered a would-block: %s run=%d %v", g.Result, g.Shadow.RunWindows, g.Blockers)
	}
	if k := evKeys(g); len(k) != 1 || k[0] != "egress:203.0.113.5|80" {
		t.Fatalf("keys %v", k)
	}
}

// F1: evidence-holding records are never evicted; the number of cycles is capped.
func TestF1NineStartStopCyclesRefusedNotEvicted(t *testing.T) {
	h := newHarness(t, nil)
	first := h.start()
	h.run(70*time.Minute, func(now time.Time) {
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), sysObs(tSHA))
	})
	var lastErr error
	for n := 0; n < 10; n++ {
		if _, err := h.svc.Stop(tUnit, tSHA, "cycle"); err != nil {
			t.Fatal(err)
		}
		h.clk.Advance(2 * time.Second)
		if _, _, err := h.svc.Start(tUnit, tSHA, 1); err != nil {
			lastErr = err
			break
		}
	}
	if _, err := os.Stat(recDirOf(h, first.ID)); err != nil {
		t.Fatalf("the oldest record (holding a would-block) was evicted: %v", err)
	}
	if lastErr == nil || !strings.Contains(lastErr.Error(), "never evicted") {
		t.Fatalf("start beyond the cap must be refused with a clear error, got %v", lastErr)
	}
}

// F1: every stop is audit-logged with its reason.
func TestF1StopIsAuditedWithReason(t *testing.T) {
	h := newHarness(t, nil)
	r := h.start()
	if _, err := h.svc.Stop(tUnit, tSHA, ""); err != nil {
		t.Fatal(err)
	}
	d := recDir{dir: recDirOf(h, r.ID)}
	es, _, _ := d.loadAudit(r)
	var found bool
	for _, e := range es {
		if e.Event == "stop" && strings.TrimSpace(e.Detail) != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("stop without a reason entry: %+v", es)
	}
}

// F2: a window that fails to persist must leave an evidence_lost mark that
// blocks the gate, even after 168 clean windows.
func TestF2WindowWriteFailureIsEvidenceLost(t *testing.T) {
	h := newHarness(t, nil)
	r := h.start()
	h.run(2*time.Hour, h.goodTraffic)
	// the next hour's window filename is squatted by a directory
	cur := h.clk.Wall().Truncate(time.Hour)
	squat := filepath.Join(recDirOf(h, r.ID), windowName(cur))
	if err := os.Mkdir(squat, 0o700); err != nil {
		t.Fatal(err)
	}
	h.run(40*time.Minute, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), sysObs(tSHA)) // would-block in the lost hour
	})
	h.run(10*time.Minute, h.goodTraffic) // the hour closes while the squat is in place
	os.Remove(squat)
	h.run(sevenDaysPlus+time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "evidence lost") {
		t.Fatalf("a window that failed to persist must block the gate: %s run=%d %v", g.Result, g.Shadow.RunWindows, g.Blockers)
	}
	// a NEW policy version (new hash) is the only way out: a fresh record is clean
	d := recDir{dir: recDirOf(h, r.ID)}
	rec, _ := d.loadRecord()
	if len(rec.EvidenceLost) == 0 {
		t.Fatal("the evidence_lost mark must be in the record header")
	}
	es, _, _ := d.loadAudit(rec)
	var seen bool
	for _, e := range es {
		if e.Event == "evidence_lost" {
			seen = true
		}
	}
	if !seen {
		t.Fatal("no evidence_lost audit entry")
	}
}

// F2: a window discarded because the wall clock regressed across a daemon
// restart is evidence lost, not silently dropped.
func TestF2ClockRegressionDiscardIsEvidenceLost(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(3*time.Hour, h.goodTraffic) // windows 09,10,11 closed
	h.clk.Jump(-2 * time.Hour)        // the clock regressed while the daemon was down
	h.build()                         // restart: resumes with an open window of an hour already recorded
	h.run(40*time.Minute, func(now time.Time) {
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), sysObs(tSHA)) // lands in the discarded window
	})
	h.run(sevenDaysPlus+3*time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "evidence lost") {
		t.Fatalf("a window discarded on clock regression must be evidence lost: %s run=%d %v", g.Result, g.Shadow.RunWindows, g.Blockers)
	}
}

// F2: an oversize window is shrunk deterministically, never dropped.
func TestF2OversizeWindowIsShrunkNotDropped(t *testing.T) {
	w := Window{Format: WindowFormat, Evaluated: map[string]uint64{}, Unexpected: 100000}
	for i := 0; i < MaxUnexpectedRows; i++ {
		w.UnexpectedRows = append(w.UnexpectedRows, cagepolicy.ShadowBlock{Kind: "file_write", Key: "file:/" + strings.Repeat("\x01", 20000), Count: uint64(1000 - i)})
	}
	w.shrinkToFit()
	raw, _ := marshalWindow(w)
	if len(raw) > maxWindowBytes {
		t.Fatalf("still %d bytes", len(raw))
	}
	if w.Unexpected != 100000 || w.UnexpectedOverflow == 0 {
		t.Fatalf("counters must be kept and dropped rows accounted: %+v", w.UnexpectedOverflow)
	}
}

// F3: a different-sha child exec'ing /tmp/payload, connecting out and
// writing a cron file is judged against the unit's policy.
func TestF3ChildBinaryActivityIsJudged(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		child := sysObs(tOtherSHA)
		child.ExePath = "/tmp/payload"
		child.ParentSHA256 = tSHA
		h.svc.ObserveUnitEvent(execEv(now, "/tmp/payload"), child)
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), child)
		h.svc.ObserveUnitEvent(fileWriteEv(now, "/etc/cron.d/x"), child)
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail {
		t.Fatalf("child-binary payload passed the gate: run=%d", g.Shadow.RunWindows)
	}
	want := map[string]bool{"exec:" + tOtherSHA + "|/tmp/payload": false, "egress:203.0.113.5|80": false, "file:/etc/cron.d/x": false}
	for _, k := range evKeys(g) {
		if _, ok := want[k]; ok {
			want[k] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Fatalf("missing canonical key %s in %v", k, evKeys(g))
		}
	}
	if g.Shadow.ChildExecs == 0 {
		t.Fatal("child exec count missing from evidence")
	}
}

// F3: grandchildren (same cgroup, parent is not the unit's binary) are judged too.
func TestF3GrandchildIsJudged(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(30*time.Minute, nil)
	gc := sysObs(strings.Repeat("c", 64))
	gc.ParentSHA256 = tOtherSHA
	h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "203.0.113.5", 80, true), gc)
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	if st.Report.Shadow.UnexpectedBlocks != 1 {
		t.Fatalf("%+v", st.Report.Shadow)
	}
}

// F4a: any skipped kernel program makes every window incomplete.
func TestF4SkippedProgramsBlock(t *testing.T) {
	h := newHarness(t, nil)
	h.loss.with(func(l *Loss) { l.Skipped = 1 })
	h.start()
	h.run(sevenDaysPlus+time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || g.Shadow.RunWindows != 0 {
		t.Fatalf("skipped programs must restart the soak: %s run=%d %v", g.Result, g.Shadow.RunWindows, g.Blockers)
	}
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	var ok bool
	for _, w := range st.Windows {
		for _, r := range w.Reasons {
			if r == "sensor_programs_skipped" {
				ok = true
			}
		}
	}
	if !ok {
		t.Fatalf("reason not shown: %+v", st.Windows)
	}
}

// F4a: aggregate drops that grow with no itemised counter growing.
func TestF4UnitemisedDropsMakeWindowIncomplete(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(3*time.Hour, h.goodTraffic)
	h.loss.with(func(l *Loss) { l.DropAggregate += 7 })
	h.run(2*time.Hour, h.goodTraffic)
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	var ok bool
	for _, w := range st.Windows {
		for _, r := range w.Reasons {
			if r == "drops_not_itemised" {
				ok = true
			}
		}
	}
	if !ok {
		t.Fatalf("%+v", st.Windows)
	}
}

// F4b: a unit that emits one trivial event per day cannot pass.
func TestF4MinimumEventsPerActiveDay(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus+time.Hour, func(now time.Time) {
		if now.Minute() < 4 { // about one event per hour, 24 per day
			h.svc.ObserveUnitEvent(bindEv(now, 8080), sysObs(tSHA))
		}
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "min_events_per_active_day") {
		t.Fatalf("%s %v days=%d", g.Result, g.Blockers, g.Shadow.ActiveDays)
	}
	if g.Shadow.MinEventsPerActiveDay != MinEventsPerActiveDay {
		t.Fatalf("threshold not in evidence: %d", g.Shadow.MinEventsPerActiveDay)
	}
}

// F5: one hidden unjudgeable event per tick among 120 benign ones must not pass.
func TestF5HiddenUnattributedEventDegrades(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus+time.Hour, func(now time.Time) {
		for i := 0; i < 40; i++ {
			h.goodTraffic(now)
		}
		h.svc.ObserveUnitEvent(execEv(now, "/tmp/hidden"), sysObs("")) // exec with no digest: cannot be judged
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail {
		t.Fatalf("hidden unattributed exec per tick passed the gate (run=%d)", g.Shadow.RunWindows)
	}
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	var ok bool
	for _, w := range st.Windows {
		for _, r := range w.Reasons {
			if r == "unattributed_judgeable" {
				ok = true
			}
		}
	}
	if !ok {
		t.Fatal("unattributed_judgeable reason missing")
	}
}

// F5: a small absolute tolerance per window does not degrade it.
func TestF5ToleranceAllowsAFewPerWindow(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	done := map[int64]int{}
	h.run(sevenDaysPlus+time.Hour, func(now time.Time) {
		h.goodTraffic(now)
		hr := now.Truncate(time.Hour).Unix()
		if done[hr] < MaxUnattributedJudgeable {
			done[hr]++
			h.svc.ObserveUnitEvent(execEv(now, "/tmp/short-lived"), sysObs(""))
		}
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass {
		t.Fatalf("tolerated unattributed events must not fail: %v", g.Blockers)
	}
}

// F7: a would-block in the still-open window fails the gate.
func TestF7OpenWindowWouldBlockFailsGate(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.goodTraffic)
	if g := mustGate(t, h); g.Result != cagepolicy.GatePass {
		t.Fatalf("setup: %v", g.Blockers)
	}
	h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "203.0.113.5", 80, true), sysObs(tSHA))
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "unexpected would-block") {
		t.Fatalf("open-window would-block ignored: %s %v", g.Result, g.Blockers)
	}
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	if st.Open == nil || st.Open.Unexpected != 1 {
		t.Fatalf("status open window: %+v", st.Open)
	}
}

// suspected: a sensor restart that zeroes counters and regrows them within
// one tick is caught by the per-tick monotonicity check.
func TestSuspectedPerTickCounterRestartDetected(t *testing.T) {
	h := newHarness(t, nil)
	h.loss.with(func(l *Loss) { l.KernelLow = 100 })
	h.start()
	h.run(2*time.Hour, h.goodTraffic)
	h.loss.with(func(l *Loss) { l.KernelLow = 50 })
	h.run(5*time.Minute, h.goodTraffic)              // went down at one tick...
	h.loss.with(func(l *Loss) { l.KernelLow = 400 }) // ...and regrew past the window base before the close
	h.run(2*time.Hour, h.goodTraffic)
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	var ok bool
	for _, w := range st.Windows {
		for _, r := range w.Reasons {
			if r == "loss_counter_reset" {
				ok = true
			}
		}
	}
	if !ok {
		t.Fatalf("%+v", st.Windows)
	}
}

var _ = fmt.Sprint

// F1: a new record cannot reuse the windows of an earlier one: a stop->start
// gap restarts the soak.
func TestF1NewRecordDoesNotReuseEarlierWindows(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(5*24*time.Hour, h.goodTraffic)
	if _, err := h.svc.Stop(tUnit, tSHA, "maintenance"); err != nil {
		t.Fatal(err)
	}
	h.clk.Advance(2 * time.Second)
	h.start()
	h.run(3*24*time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || g.Shadow.RunWindows >= MinRunWindows || g.Shadow.RunWindows > 3*24+1 {
		t.Fatalf("earlier record's windows were reused: %s run=%d %v", g.Result, g.Shadow.RunWindows, g.Blockers)
	}
}

// F5/F4: window classification table for the new reasons.
func TestClassifyWindowNewReasons(t *testing.T) {
	base := Window{Evaluated: map[string]uint64{"egress": 1000}}
	w := base
	w.UnattributedJudgeable = MaxUnattributedJudgeable
	if st, _ := ClassifyWindow(w, nil, false, false); st != StateComplete {
		t.Fatalf("tolerance must not degrade: %s", st)
	}
	w.UnattributedJudgeable = MaxUnattributedJudgeable + 1
	if st, rs := ClassifyWindow(w, nil, false, false); st != StateDegraded || len(rs) != 1 || rs[0] != "unattributed_judgeable" {
		t.Fatalf("%s %v", st, rs)
	}
	w = base
	w.Loss.DropAggregate = 3
	if st, rs := ClassifyWindow(w, nil, false, false); st != StateIncomplete || rs[0] != "drops_not_itemised" {
		t.Fatalf("%s %v", st, rs)
	}
	w.Loss.KernelLow = 3 // itemised: explained, only the low-priority shed degrades
	if st, _ := ClassifyWindow(w, nil, false, false); st != StateDegraded {
		t.Fatalf("itemised drops: %s", st)
	}
}
