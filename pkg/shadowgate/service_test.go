package shadowgate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func hasBlocker(g cagepolicy.GateReport, sub string) bool {
	for _, b := range g.Blockers {
		if strings.Contains(b, sub) {
			return true
		}
	}
	return false
}

func mustGate(t *testing.T, h *harness) cagepolicy.GateReport {
	t.Helper()
	g, err := h.gate()
	if err != nil {
		t.Fatal(err)
	}
	if err := cagepolicy.VerifyGateAttest(g, h.pub, tMachine); err != nil {
		t.Fatalf("report is not validly attested: %v", err)
	}
	return g
}

const sevenDaysPlus = 7*24*time.Hour + 70*time.Minute // first window is partial

func TestSoakPassesAfterSevenCompleteDays(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass || len(g.Blockers) != 0 {
		t.Fatalf("expected pass, got %s %v", g.Result, g.Blockers)
	}
	if g.Days < 7 || !g.ZeroLoss || g.CriticalCount != 0 || g.Shadow == nil || g.Shadow.RunWindows < MinRunWindows || g.Shadow.ActiveDays < MinActiveDays {
		t.Fatalf("report %+v shadow %+v", g, g.Shadow)
	}
	if g.Shadow.UnexpectedBlocks != 0 || g.Shadow.Allowed == 0 || g.MachineID != tMachine {
		t.Fatalf("evidence %+v", g.Shadow)
	}
	// the store's own checker accepts it (the same function activation uses)
	if bad := cagepolicy.CheckGate(g, h.pol, cagepolicy.DiffPolicies(nil, h.pol).Summary(), h.clk.Wall()); len(bad) != 0 {
		t.Fatalf("CheckGate: %v", bad)
	}
}

func TestSoakTooShortFailsWithETA(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(3*24*time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "consecutive complete hourly windows") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	st, err := h.svc.Status(tUnit, tSHA, 1, false)
	if err != nil || st.Needed <= 0 || st.ETA.IsZero() || !st.Active {
		t.Fatalf("status %+v %v", st, err)
	}
}

func TestUnexpectedWouldBlockFailsGateExpectedDoesNot(t *testing.T) {
	// expected (owner-rejected) blocks are recorded and do not fail the gate
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.9", 25, true), sysObs(tSHA)) // rejected item
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass || g.Shadow.ExpectedBlocks == 0 || len(g.Shadow.Expected) != 1 || g.Shadow.Expected[0].Marker != cagepolicy.MarkerExplicitDeny {
		t.Fatalf("expected blocks must not fail: %s %v %+v", g.Result, g.Blockers, g.Shadow)
	}

	// ONE unlisted behaviour on day 2 fails it, listed with canonical key, count and times
	h = newHarness(t, nil)
	h.start()
	var fired bool
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		if !fired && now.After(time.Date(2030, 3, 3, 12, 0, 0, 0, time.UTC)) {
			fired = true
			for i := 0; i < 3; i++ {
				h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), sysObs(tSHA))
			}
		}
	})
	g = mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "unexpected would-block") || len(g.Shadow.Unexpected) != 1 {
		t.Fatalf("%s %v %+v", g.Result, g.Blockers, g.Shadow.Unexpected)
	}
	u := g.Shadow.Unexpected[0]
	if u.Key != "egress:203.0.113.5|80" || u.Count != 3 || u.Proto != "tcp" || u.First.IsZero() || u.Last.Before(u.First) {
		t.Fatalf("row %+v", u)
	}
	// deferred items are NOT explained by the owner's rejection
	h = newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.77", 443, true), sysObs(tSHA))
	})
	g = mustGate(t, h)
	if g.Result != cagepolicy.GateFail || g.Shadow.Unexpected[0].Marker != cagepolicy.MarkerLearnBlock {
		t.Fatalf("deferred: %s %+v", g.Result, g.Shadow.Unexpected)
	}
}

func TestWouldBlockOutsideTheRunStillFailsTheGate(t *testing.T) {
	// an unexpected would-block in a window that no longer counts (before a
	// loss event reset the soak) must still fail the gate
	h := newHarness(t, nil)
	h.start()
	sent := false
	h.run(2*24*time.Hour, func(now time.Time) {
		h.goodTraffic(now)
		if !sent {
			sent = true
			h.svc.ObserveUnitEvent(connectEv(now, "203.0.113.5", 80, true), sysObs(tSHA))
		}
	})
	h.loss.with(func(l *Loss) { l.KernelHigh += 3 }) // loss: soak restarts
	h.run(sevenDaysPlus+24*time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || g.Shadow.RunWindows < MinRunWindows || !hasBlocker(g, "unexpected would-block") {
		t.Fatalf("%s run=%d %v", g.Result, g.Shadow.RunWindows, g.Blockers)
	}
}

func TestLossResetsTheSoak(t *testing.T) {
	cases := []struct {
		name  string
		mut   func(*Loss)
		state State
	}{
		{"kernel high", func(l *Loss) { l.KernelHigh++ }, StateIncomplete},
		{"consumer high", func(l *Loss) { l.ConsumerHigh++ }, StateIncomplete},
		{"high total", func(l *Loss) { l.HighTotal++ }, StateIncomplete},
		{"decode", func(l *Loss) { l.Decode++ }, StateIncomplete},
		{"fork rate limited", func(l *Loss) { l.ForkRateLimited++ }, StateIncomplete},
		{"unexplained ringbuf", func(l *Loss) { l.Ringbuf++ }, StateIncomplete},
		{"attribution loss", func(l *Loss) { l.AttrLoss++ }, StateIncomplete},
		{"unhealthy sensor", func(l *Loss) { l.Unhealthy = 1 }, StateIncomplete},
		{"low shed", func(l *Loss) { l.KernelLow++; l.Ringbuf++ }, StateDegraded},
		{"consumer low shed", func(l *Loss) { l.ConsumerLow += 5 }, StateDegraded},
		{"flood alarm", func(l *Loss) { l.FloodAlarms++ }, StateDegraded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.start()
			h.run(4*24*time.Hour, h.goodTraffic)
			h.loss.with(c.mut)
			h.run(3*time.Hour, h.goodTraffic)
			h.loss.with(func(l *Loss) { l.Unhealthy = 0 })
			h.run(24*time.Hour+3*time.Hour, h.goodTraffic) // total > 7 days but the run is short
			g := mustGate(t, h)
			if g.Result != cagepolicy.GateFail || !hasBlocker(g, "consecutive complete") {
				t.Fatalf("%s: loss must restart the soak: %s %v", c.name, g.Result, g.Blockers)
			}
			st, _ := h.svc.Status(tUnit, tSHA, 1, false)
			var seen State
			for _, w := range st.Windows[1:] { // [0] is the partial first hour
				if w.State != StateComplete && seen == "" {
					seen = w.State
				}
			}
			if seen != c.state {
				t.Fatalf("%s: first non-complete window is %q, want %q", c.name, seen, c.state)
			}
			// ... and a loss only restarts it: 7 more clean days pass
			h.run(sevenDaysPlus, h.goodTraffic)
			if g := mustGate(t, h); g.Result != cagepolicy.GatePass {
				t.Fatalf("after a clean week: %s %v", g.Result, g.Blockers)
			}
		})
	}
}

func TestTooFewActiveDaysFails(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		if d := now.Day(); (d == 2 || d == 4 || d == 7) && now.Hour() > 2 && now.Hour() < 20 { // traffic on three days only
			h.goodTraffic(now)
		}
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "distinct day") || g.Shadow.ActiveDays >= MinActiveDays {
		t.Fatalf("%s %v days=%d", g.Result, g.Blockers, g.Shadow.ActiveDays)
	}
}

func TestPolicyHashChangeFailsAndRefusesRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass {
		t.Fatalf("setup: %v", g.Blockers)
	}
	// "another policy v1" (different hash)
	h.pol = testPolicy(h.pol.CreatedAt, func(p *cagepolicy.Policy) { p.Egress[0].Port = 5433 })
	g = mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "different policy version or hash") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if _, _, err := h.svc.Start(tUnit, tSHA, 1); err == nil || !strings.Contains(err.Error(), "changed") {
		// the active shadow of the OLD hash blocks a second start for the unit+sha
		if err == nil || !strings.Contains(err.Error(), "already active") {
			t.Fatalf("start with a changed policy hash: %v", err)
		}
	}
}

func TestNoShadowAndNoSignerFailClosed(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.gate(); err == nil || err != ErrNoShadow {
		t.Fatalf("no record must be an error: %v", err)
	}
	h.start()
	h.svc.cfg.Signer = nil
	if _, err := h.gate(); err == nil {
		t.Fatal("no signer must be an error")
	}
}

func TestCriticalAndCannotShadowFail(t *testing.T) {
	h := newHarness(t, func(p *cagepolicy.Policy) {
		p.Egress[0].Basis = basis(5) // placeholder replaced below
	})
	_ = h
	for name, mut := range map[string]func(*cagepolicy.Policy){
		"critical": func(p *cagepolicy.Policy) { p.Egress[0].Basis = basis(criticalTier()) },
		"named": func(p *cagepolicy.Policy) {
			p.EgressNamed = []cagepolicy.NamedAllow{{Name: "api.example.com", Port: 443, Proto: "tcp"}}
		},
		"peer": func(p *cagepolicy.Policy) {
			p.Listen = append(p.Listen, cagepolicy.ListenAllow{Proto: "tcp", Port: 9, PeerClass: "loopback"})
		},
		"record": func(p *cagepolicy.Policy) { p.Records = []cagepolicy.RecordAllow{{Key: "db:x"}} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, mut)
			h.start()
			h.run(sevenDaysPlus, h.goodTraffic)
			g := mustGate(t, h)
			if g.Result != cagepolicy.GateFail {
				t.Fatalf("%s must fail the gate", name)
			}
			if name == "critical" && (g.CriticalCount != 1 || !hasBlocker(g, "CRITICAL")) {
				t.Fatalf("%v", g.Blockers)
			}
			if name != "critical" && !hasBlocker(g, "cannot be shadow-evaluated") {
				t.Fatalf("%v", g.Blockers)
			}
		})
	}
}

func TestRestartMarksWindowIncompleteAndResumes(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(3*24*time.Hour+20*time.Minute, h.goodTraffic) // mid-hour
	h.build()                                           // daemon restart
	if got := h.svc.ActiveCount(); got != 1 {
		t.Fatalf("resumed %d", got)
	}
	h.run(2*time.Hour, h.goodTraffic)
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	var restartWin *WindowBrief
	for i := range st.Windows {
		for _, r := range st.Windows[i].Reasons {
			if r == "daemon_restart" {
				restartWin = &st.Windows[i]
			}
		}
	}
	if restartWin == nil || restartWin.State != StateIncomplete {
		t.Fatalf("the window spanning the restart must be incomplete: %+v", st.Windows[len(st.Windows)-4:])
	}
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail {
		t.Fatal("the soak must restart after a daemon restart")
	}
	h.run(sevenDaysPlus, h.goodTraffic)
	if g := mustGate(t, h); g.Result != cagepolicy.GatePass {
		t.Fatalf("after a restart + clean week: %v", g.Blockers)
	}
}

func TestClockJumpAndTickGapMarkWindowIncomplete(t *testing.T) {
	for name, f := range map[string]func(*harness){
		"wall jumps forward by a minute": func(h *harness) { h.clk.Jump(time.Minute) },
		"wall jumps backwards":           func(h *harness) { h.clk.Jump(-30 * time.Minute) },
		"tick gap":                       func(h *harness) { h.clk.Advance(10 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.start()
			h.run(2*time.Hour, h.goodTraffic)
			f(h)
			h.run(3*time.Hour, h.goodTraffic)
			st, _ := h.svc.Status(tUnit, tSHA, 1, false)
			bad := 0
			for _, w := range st.Windows {
				if w.State == StateIncomplete && (hasReason(w, "clock_jump") || hasReason(w, "tick_gap")) {
					bad++
				}
			}
			if bad == 0 {
				t.Fatalf("no window marked incomplete: %+v", st.Windows)
			}
		})
	}
}

func hasReason(w WindowBrief, r string) bool {
	for _, x := range w.Reasons {
		if x == r {
			return true
		}
	}
	return false
}

func TestBinaryReplacementInvalidatesShadow(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.goodTraffic)
	if g := mustGate(t, h); g.Result != cagepolicy.GatePass {
		t.Fatalf("setup %v", g.Blockers)
	}
	// package upgrade: the same path now runs another sha256 in the same unit
	h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "10.0.0.5", 5432, true), sysObs(tOtherSHA))
	h.run(5*time.Minute, nil)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "binary was replaced") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
}

func TestChildExecAndOtherBinariesAreCountedAndJudged(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(30*time.Minute, nil)
	child := sysObs(tOtherSHA)
	child.ExePath = "/bin/sh"
	child.ParentSHA256 = tSHA
	h.svc.ObserveUnitEvent(execEv(h.clk.Wall(), "/bin/sh"), child)
	h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "203.0.113.5", 80, true), child) // F3: the child's egress is judged against the unit's policy
	h.run(40*time.Minute, nil)
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	// /bin/sh of the other sha is an owner-REJECTED exec (expected); the connect is an unexpected would-block
	if st.Report.Shadow.ChildExecs != 1 || st.Report.Shadow.UnexpectedBlocks != 1 || st.Report.Shadow.ExpectedBlocks != 1 {
		t.Fatalf("%+v", st.Report.Shadow)
	}
}

func TestUnattributedNeverAllowedOrBlockedAndDegradesWindow(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(2*time.Hour, nil)
	noSHA := sysObs("")
	var n int
	h.run(3*time.Hour, func(now time.Time) {
		h.goodTraffic(now)
		if n < 40 {
			n++
			h.svc.ObserveUnitEvent(execEv(now, "/tmp/x"), noSHA) // unit known, binary unknown: an exec cannot be judged
		}
	})
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	if st.Report.Shadow.Unattributed < 40 || st.Report.Shadow.UnexpectedBlocks != 0 {
		t.Fatalf("%+v", st.Report.Shadow)
	}
	degraded := false
	for _, w := range st.Windows {
		if w.State == StateDegraded && hasReason(w, "unattributed_judgeable") {
			degraded = true
		}
	}
	if !degraded {
		t.Fatalf("high unattributed ratio must degrade the window: %+v", st.Windows)
	}
	// events of other units, user sessions and containers are not this shadow's business
	before := st.Report.Shadow.Unattributed
	o := sysObs("")
	o.CGroupPath = "/system.slice/other.service"
	h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "10.0.0.5", 5432, true), o)
	o.CGroupClass, o.CGroupPath = "user", "/user.slice/user-0.slice/session-1.scope"
	h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "10.0.0.5", 5432, true), o)
	st, _ = h.svc.Status(tUnit, tSHA, 1, false)
	if st.Report.Shadow.Unattributed != before {
		t.Fatal("foreign events were counted")
	}
}

func TestWouldBlockSpamIsBounded(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(2*time.Hour, nil)
	now := h.clk.Wall()
	for i := 0; i < 20000; i++ {
		ip := "198.18." + itoa(i/250%250) + "." + itoa(i%250+1)
		h.svc.ObserveUnitEvent(connectEv(now, ip, 1000+i%60000, true), sysObs(tSHA))
	}
	h.run(70*time.Minute, nil)
	st, _ := h.svc.Status(tUnit, tSHA, 1, false)
	if st.Report.Shadow.UnexpectedBlocks != 20000 {
		t.Fatalf("counted %d", st.Report.Shadow.UnexpectedBlocks)
	}
	if len(st.Report.Shadow.Unexpected) > MaxReportRows || !st.Report.Shadow.UnexpectedTruncated {
		t.Fatalf("rows %d truncated=%v", len(st.Report.Shadow.Unexpected), st.Report.Shadow.UnexpectedTruncated)
	}
	// on-disk window bounded
	var max int64
	filepath.Walk(h.dir, func(p string, i os.FileInfo, _ error) error {
		if i != nil && !i.IsDir() && i.Size() > max {
			max = i.Size()
		}
		return nil
	})
	if max > maxWindowBytes {
		t.Fatalf("window file %d bytes", max)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestFloodOfLowEventsCannotHideWouldBlocks(t *testing.T) {
	// an attacker floods LOW events so the real would-block (a file write,
	// LOW priority) is shed: the loss counters mark the window, so the soak
	// cannot pass on that data
	h := newHarness(t, nil)
	h.start()
	h.run(4*24*time.Hour, h.goodTraffic)
	h.loss.with(func(l *Loss) { l.KernelLow += 5000; l.Ringbuf += 5000; l.FloodAlarms++ })
	h.run(4*24*time.Hour, h.goodTraffic)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail {
		t.Fatalf("a low-priority flood must reset the soak: %v", g.Blockers)
	}
}

func TestIntegrityTamperIsDetected(t *testing.T) {
	setup := func() (*harness, string) {
		h := newHarness(t, nil)
		r := h.start()
		h.run(sevenDaysPlus, h.goodTraffic)
		if g := mustGate(t, h); g.Result != cagepolicy.GatePass {
			t.Fatalf("setup %v", g.Blockers)
		}
		return h, filepath.Join(h.dir, tUnit, tSHA, r.ID)
	}
	t.Run("delete a window", func(t *testing.T) {
		h, d := setup()
		ents, _ := filepath.Glob(filepath.Join(d, "w-*.json"))
		os.Remove(ents[40])
		g := mustGate(t, h)
		if g.Result != cagepolicy.GateFail || !hasBlocker(g, "failed verification") {
			t.Fatalf("%v", g.Blockers)
		}
	})
	t.Run("edit a window", func(t *testing.T) {
		h, d := setup()
		ents, _ := filepath.Glob(filepath.Join(d, "w-*.json"))
		raw, _ := os.ReadFile(ents[10])
		os.WriteFile(ents[10], []byte(strings.Replace(string(raw), `"unexpected_blocks":0`, `"unexpected_blocks":1`, 1)), 0o600)
		g := mustGate(t, h)
		if g.Result != cagepolicy.GateFail || !hasBlocker(g, "failed verification") {
			t.Fatalf("%v", g.Blockers)
		}
	})
	t.Run("truncate the audit log", func(t *testing.T) {
		h, d := setup()
		raw, _ := os.ReadFile(filepath.Join(d, "audit.jsonl"))
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		os.WriteFile(filepath.Join(d, "audit.jsonl"), []byte(strings.Join(lines[:len(lines)-5], "\n")+"\n"), 0o600)
		g := mustGate(t, h)
		if g.Result != cagepolicy.GateFail || !hasBlocker(g, "failed verification") {
			t.Fatalf("%v", g.Blockers)
		}
	})
}

func TestStopIsAuditedAndStartRefusals(t *testing.T) {
	h := newHarness(t, nil)
	r := h.start()
	if _, created, err := h.svc.Start(tUnit, tSHA, 1); err != nil || created {
		t.Fatalf("second start must attach, not create: %v %v", created, err)
	}
	h.run(2*time.Hour, h.goodTraffic)
	if _, err := h.svc.Stop(tUnit, tSHA, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Stop(tUnit, tSHA, "again"); err == nil {
		t.Fatal("stop of a stopped shadow")
	}
	d := recDir{dir: filepath.Join(h.dir, tUnit, tSHA, r.ID)}
	rec, _ := d.loadRecord()
	es, _, prob := d.loadAudit(rec)
	if prob != "" || es[0].Event != "start" || es[len(es)-1].Event != "stop" || rec.State != StateStopped {
		t.Fatalf("audit %v %+v", prob, es)
	}
	// policy of a different unit/version
	if _, _, err := h.svc.Start(tUnit, tSHA, 9); err == nil {
		t.Fatal("unknown version")
	}
	if _, _, err := h.svc.Start("../x.service", tSHA, 1); err == nil {
		t.Fatal("path traversal unit")
	}
}

func TestFileModesAndNoHostPaths(t *testing.T) {
	h := newHarness(t, nil)
	r := h.start()
	h.run(90*time.Minute, h.goodTraffic)
	filepath.Walk(h.dir, func(p string, i os.FileInfo, _ error) error {
		if i == nil {
			return nil
		}
		if !i.IsDir() && i.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", p, i.Mode())
		}
		if i.IsDir() && p != h.dir && i.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %v", p, i.Mode())
		}
		return nil
	})
	if !strings.HasPrefix(filepath.Join(h.dir, tUnit, tSHA, r.ID), h.dir) {
		t.Fatal("layout")
	}
}

func TestAttestationRoundTripAndTamper(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.goodTraffic)
	g := mustGate(t, h)
	if g.Attest == nil || g.Attestation != cagepolicy.AttestationEd25519 {
		t.Fatal("not attested")
	}
	// wrong key
	_, otherPub := newKeySigner(t)
	if cagepolicy.VerifyGateAttest(g, otherPub, tMachine) == nil {
		t.Fatal("verified under another key")
	}
	// wrong machine
	if cagepolicy.VerifyGateAttest(g, h.pub, "other-machine") == nil {
		t.Fatal("verified for another machine")
	}
	// any content change breaks the hash
	for name, f := range map[string]func(*cagepolicy.GateReport){
		"result":   func(g *cagepolicy.GateReport) { g.Result = cagepolicy.GateFail },
		"days":     func(g *cagepolicy.GateReport) { g.Days = 100 },
		"shadow":   func(g *cagepolicy.GateReport) { g.Shadow.UnexpectedBlocks = 9 },
		"unit":     func(g *cagepolicy.GateReport) { g.Unit = "x.service" },
		"policy":   func(g *cagepolicy.GateReport) { g.PolicyHash = strings.Repeat("0", 64) },
		"machine":  func(g *cagepolicy.GateReport) { g.MachineID = "x" },
		"head":     func(g *cagepolicy.GateReport) { g.Shadow.RecordHead = strings.Repeat("0", 64) },
		"window":   func(g *cagepolicy.GateReport) { g.ShadowStart = g.ShadowStart.Add(-48 * time.Hour) },
		"sigbytes": func(g *cagepolicy.GateReport) { a := *g.Attest; a.Sig = strings.Repeat("0", len(a.Sig)); g.Attest = &a },
		"strip":    func(g *cagepolicy.GateReport) { g.Attest = nil },
	} {
		c := g
		sh := *g.Shadow
		c.Shadow = &sh
		f(&c)
		if cagepolicy.VerifyGateAttest(c, h.pub, tMachine) == nil {
			t.Errorf("%s: tamper not detected", name)
		}
	}
	// a re-sealed (hash recomputed) report without the daemon's key does not verify
	c := g
	sh := *g.Shadow
	c.Shadow = &sh
	c.Shadow.UnexpectedBlocks = 9
	c.Seal()
	if cagepolicy.VerifyGateAttest(c, h.pub, tMachine) == nil {
		t.Fatal("re-sealed forgery verified")
	}
	// the fixture format is never accepted by the verifier
	fx := cagepolicy.GateReport{Format: cagepolicy.GateReportFormat, Unit: tUnit, SHA256: tSHA, PolicyVersion: 1, PolicyHash: h.pol.Hash,
		Days: 8, ZeroLoss: true, Result: cagepolicy.GatePass, Attestation: cagepolicy.AttestationHashOnly}
	fx.Seal()
	if cagepolicy.VerifyGateAttest(fx, h.pub, tMachine) == nil {
		t.Fatal("fixture-format report accepted")
	}
}

func TestObserveAllowedZeroAllocs(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(70*time.Minute, nil)
	ev := connectEv(h.clk.Wall(), "10.0.0.5", 5432, true)
	obs := sysObs(tSHA)
	h.svc.ObserveUnitEvent(ev, obs) // warm the cgroup cache
	if n := testing.AllocsPerRun(1000, func() { h.svc.ObserveUnitEvent(ev, obs) }); n != 0 {
		t.Fatalf("allowed egress event allocates %v", n)
	}
	exec := execEv(h.clk.Wall(), "/usr/bin/worker")
	if n := testing.AllocsPerRun(1000, func() { h.svc.ObserveUnitEvent(exec, obs) }); n != 0 {
		t.Fatalf("allowed exec event allocates %v", n)
	}
	fw := fileWriteEv(h.clk.Wall(), "/var/log/worker.log")
	if n := testing.AllocsPerRun(1000, func() { h.svc.ObserveUnitEvent(fw, obs) }); n != 0 {
		t.Fatalf("allowed file write allocates %v", n)
	}
	// a unit without a shadow costs nothing either
	other := obs
	other.CGroupPath = "/system.slice/none.service"
	h.svc.ObserveUnitEvent(ev, other)
	if n := testing.AllocsPerRun(1000, func() { h.svc.ObserveUnitEvent(ev, other) }); n != 0 {
		t.Fatalf("unshadowed unit allocates %v", n)
	}
}

func BenchmarkObserveAllowed(b *testing.B) {
	h := &harness{t: nil}
	_ = h
	clk := newClock(time.Date(2030, 3, 1, 9, 0, 0, 0, time.UTC))
	sg, _ := newKeySigner(b)
	pol := testPolicy(clk.Wall().Add(-time.Hour), nil)
	svc, err := New(Config{Dir: b.TempDir(), MachineID: tMachine, Clock: clk, Loss: func() (Loss, error) { return Loss{}, nil }, Signer: sg,
		Policy: func(string, string, int) (cagepolicy.Policy, error) { return pol, nil }})
	if err != nil {
		b.Fatal(err)
	}
	if _, _, err := svc.Start(tUnit, tSHA, 1); err != nil {
		b.Fatal(err)
	}
	ev := connectEv(clk.Wall(), "10.0.0.5", 5432, true)
	obs := sysObs(tSHA)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		svc.ObserveUnitEvent(ev, obs)
	}
}

func TestConcurrentObserveAndTickRace(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3000; i++ {
			h.goodTraffic(h.clk.Wall())
			h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "203.0.113.5", 80, true), sysObs(tSHA))
			h.svc.ObserveUnitEvent(connectEv(h.clk.Wall(), "1.1.1.1", 1, true), baseline.UnitObservation{CGroupClass: "system", CGroupPath: tCG})
		}
	}()
	for i := 0; i < 400; i++ {
		h.clk.Advance(10 * time.Minute)
		h.svc.Tick()
		_, _ = h.svc.Status(tUnit, tSHA, 1, true)
	}
	<-done
}
