package shadowgate

import (
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/model"
)

var allEntries = []string{"10.0.0.5|5432|tcp", "192.0.2.10|443|tcp", "198.51.100.7|53|udp", "2001:db8::1|443|tcp"}

// coveredWindow marks every given entry exercised and adds listener traffic.
func coveredWindow(entries []string) func(h int, w *Window) {
	return func(h int, w *Window) {
		w.Evaluated["listen"] = 60
		w.Allowed = 60
		if len(entries) > 0 {
			w.EgressCovered = map[string]uint64{}
			for _, e := range entries {
				w.EgressCovered[e] = 2
			}
			w.Evaluated["egress"] = uint64(2 * len(entries))
			w.Allowed += uint64(2 * len(entries))
		}
	}
}

func TestF1AllRequiredEntriesCoveredPasses(t *testing.T) {
	g := ComputeReport(covInput(7*24+2, coveredWindow(allEntries)))
	if g.Result != cagepolicy.GatePass || len(g.Blockers) != 0 {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if g.GateSchema != cagepolicy.GateSchemaCoverage || g.Coverage == nil || g.Coverage.Uncovered != 0 || len(g.Coverage.Required) != len(allEntries) {
		t.Fatalf("coverage %+v", g.Coverage)
	}
	for _, e := range g.Coverage.Required {
		if e.Status != cagepolicy.CoverageCovered || e.LastObserved == nil || e.Observations == 0 {
			t.Fatalf("entry %+v", e)
		}
	}
}

func TestF1NamesEachUncoveredEntry(t *testing.T) {
	g := ComputeReport(covInput(7*24+2, coveredWindow(allEntries[:2]))) // udp + ipv6 never exercised
	if g.Result != cagepolicy.GateFail {
		t.Fatalf("%s", g.Result)
	}
	if !hasBlocker(g, "198.51.100.7|53/udp") || !hasBlocker(g, "2001:db8::1|443/tcp") || hasBlocker(g, "10.0.0.5|5432/tcp was never") {
		t.Fatalf("blockers %v", g.Blockers)
	}
	// F7: the remaining-evidence list says what is missing and what was seen
	never := 0
	for _, e := range g.Coverage.Required {
		if e.Status == cagepolicy.CoverageNever {
			never++
			if e.LastObserved != nil {
				t.Fatalf("never-observed entry has a last-observed time: %+v", e)
			}
		}
	}
	if never != 2 || g.Coverage.Uncovered != 2 {
		t.Fatalf("remaining evidence %+v", g.Coverage)
	}
}

// Coverage only counts INSIDE the passing run: an entry exercised before a
// degraded window does not count.
func TestF1CoverageBeforeTheRunDoesNotCount(t *testing.T) {
	in := covInput(7*24+30, func(h int, w *Window) {
		coveredWindow(nil)(h, w)
		if h < 10 {
			coveredWindow(allEntries)(h, w)
		}
		if h == 20 {
			w.State = StateDegraded
		}
	})
	g := ComputeReport(in)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "Outbound dependency coverage INSUFFICIENT") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
}

func TestF1PolicyWithoutEgressNeedsNoOutboundCoverage(t *testing.T) {
	in := covInput(7*24+2, coveredWindow(nil))
	in.Policy = testPolicy(covStart.Add(-time.Hour), func(p *cagepolicy.Policy) { p.Egress = nil })
	in.Record.PolicyHash = in.Policy.Hash
	g := ComputeReport(in)
	if g.Result != cagepolicy.GatePass {
		t.Fatalf("zero-egress policy must still pass: %s %v", g.Result, g.Blockers)
	}
	if g.Coverage == nil || len(g.Coverage.Required) != 0 {
		t.Fatalf("coverage %+v", g.Coverage)
	}
}

func TestF2AmbiguousShareTolerance(t *testing.T) {
	mk := func(amb uint64) cagepolicy.GateReport {
		return ComputeReport(covInput(7*24+2, func(h int, w *Window) {
			coveredWindow(allEntries)(h, w)
			w.Evaluated["egress"] = 100
			w.AmbiguousProto = amb
		}))
	}
	if g := mk(4); g.Result != cagepolicy.GatePass { // 4% <= 5%
		t.Fatalf("4%% ambiguity must be tolerated: %v", g.Blockers)
	}
	g := mk(10)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "unresolved protocol") || !g.Coverage.AmbiguousExceeded {
		t.Fatalf("10%% ambiguity must hold: %s %v", g.Result, g.Blockers)
	}
	if g.Shadow.AmbiguousProto == 0 {
		t.Fatalf("ambiguity is still recorded")
	}
}

// F4 at ComputeReport level: UDP byte evidence with a matching decision is
// fine; without one it is a named gap, even if a different UDP tuple is covered.
func TestF4UDPBytesWithoutDecisionIsANamedGap(t *testing.T) {
	g := ComputeReport(covInput(7*24+2, func(h int, w *Window) {
		coveredWindow(allEntries)(h, w)
		w.UDPBytes = map[string]uint64{"198.51.100.7|53": 9, "203.0.113.4|443": 3}
	}))
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "UDP coverage GAP: outbound UDP bytes to 203.0.113.4|443") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if hasBlocker(g, "UDP bytes to 198.51.100.7|53") || len(g.Coverage.UDPGaps) != 1 {
		t.Fatalf("a decision-matched destination is not a gap: %v %v", g.Blockers, g.Coverage.UDPGaps)
	}
}

// ---- service level (the real event path) ----

func udpBytesEv(at time.Time, ip string, port string) model.Event {
	return model.Event{Sensor: "ebpf.net", PID: 10, Time: at, Tags: map[string]string{"kind": "net_bytes", "dst_ip": ip, "dst_port": port, "protocol": "udp", "dir": "out", "bytes": "100"}}
}

func flowObs(inbound bool) baseline.UnitObservation {
	o := sysObs(tSHA)
	o.FlowKnown, o.FlowInbound = true, inbound
	return o
}

// listenerOnly: alive, but never touches its egress dependencies.
func (h *harness) listenerOnly(now time.Time) {
	for i := 0; i < 3; i++ {
		h.svc.ObserveUnitEvent(bindEv(now, 8080), sysObs(tSHA))
		h.svc.ObserveUnitEvent(fileWriteEv(now, "/var/log/worker.log"), sysObs(tSHA))
	}
}

func TestF1ServiceListenerOnlySoakHolds(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.listenerOnly)
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "Outbound dependency coverage INSUFFICIENT") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if g.Shadow.ActiveDays < MinActiveDays || g.Shadow.RunWindows < MinRunWindows {
		t.Fatalf("fixture must otherwise be a passing soak: %+v", g.Shadow)
	}
}

func TestF2ServiceAmbiguousOnlyConnectsHold(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		// a connect record with neither protocol nor source port to a
		// TCP-approved endpoint: judged "tcp or udp"
		h.svc.ObserveUnitEvent(connectEv(now, "10.0.0.5", 5432, false), sysObs(tSHA))
		h.svc.ObserveUnitEvent(bindEv(now, 8080), sysObs(tSHA))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "Outbound dependency coverage INSUFFICIENT") || !hasBlocker(g, "unresolved protocol") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if g.Shadow.AmbiguousProto == 0 || g.Shadow.Allowed != g.Shadow.Evaluated["listen"] {
		t.Fatalf("ambiguity must be recorded but not counted as allowed: %+v", g.Shadow)
	}
}

func TestF4ServiceUDPBytesWithoutConnectDecisionHold(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now)
		// UDPJUDGE: a datagram of a known flow is JUDGED (here: not in the
		// policy, so a would-block, not a gap); only a datagram whose flow
		// direction is unknown stays a named coverage gap
		h.svc.ObserveUnitEvent(udpBytesEv(now, "203.0.113.4", "123"), flowObs(false))
		h.svc.ObserveUnitEvent(udpBytesEv(now, "203.0.113.5", "123"), flowObs(true))
		h.svc.ObserveUnitEvent(udpBytesEv(now, "203.0.113.6", "123"), sysObs(tSHA))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "UDP coverage GAP: outbound UDP bytes to 203.0.113.6|123") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if g.Shadow.UnexpectedBlocks == 0 {
		t.Fatalf("a datagram of a known flow to an unlisted destination must be a would-block")
	}
	if len(g.Coverage.UDPGaps) != 1 || strings.Contains(strings.Join(g.Blockers, " "), "UDP bytes to 203.0.113.4") || strings.Contains(strings.Join(g.Blockers, " "), "UDP bytes to 203.0.113.5") {
		t.Fatalf("gaps %v blockers %v", g.Coverage.UDPGaps, g.Blockers)
	}
}

func TestF4ServiceUDPBytesMatchedByConnectDecisionPass(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, func(now time.Time) {
		h.goodTraffic(now) // includes the UDP connect decision for 198.51.100.7:53
		h.svc.ObserveUnitEvent(udpBytesEv(now, "198.51.100.7", "53"), flowObs(false))
	})
	g := mustGate(t, h)
	if g.Result != cagepolicy.GatePass {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
}

// the window persists and reloads with its coverage (hash chain intact)
func TestCoverageSurvivesWindowRoundTrip(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.run(sevenDaysPlus, h.goodTraffic)
	h.build() // restart from disk
	g := mustGate(t, h)
	if g.Coverage == nil || g.Coverage.Uncovered != 0 || len(g.Coverage.Required) != 4 {
		t.Fatalf("coverage after reload: %+v blockers %v", g.Coverage, g.Blockers)
	}
}
