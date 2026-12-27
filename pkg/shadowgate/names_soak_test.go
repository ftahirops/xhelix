package shadowgate

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// A full simulated 7-day soak of a policy with a hostname entry, the history
// fed the way the daemon's refresher feeds it (one applied answer per tick).

func rebuildWithNames(h *harness, src NameAddrSource) {
	svc, err := New(Config{Dir: h.dir, MachineID: tMachine, Clock: h.clk, Loss: h.loss.get, Signer: h.signer,
		Policy: func(unit, sha string, v int) (cagepolicy.Policy, error) {
			if unit != h.pol.Unit || sha != h.pol.SHA256 || v != h.pol.PolicyVersion {
				return cagepolicy.Policy{}, fmt.Errorf("no such policy")
			}
			return h.pol, nil
		},
		Active: func(string, string) *cagepolicy.Policy { return h.active }, Names: src})
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
	svc.Resume()
}

// namedSoak runs the soak. rotateAfter: after that much run time the name
// answers rotated (nil: never). staleClient: after the rotation the workload
// still connects to the OLD address.
func namedSoak(t *testing.T, wired bool, rotateAfter time.Duration, staleClient bool) (cagepolicy.GateReport, *harness) {
	h := newHarness(t, withNamed)
	hist := &NameHistory{}
	var src NameAddrSource
	if wired {
		src = hist
	}
	rebuildWithNames(h, src)
	h.start()
	oldA, newA := netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("203.0.113.51")
	t0 := h.clk.Wall()
	h.run(sevenDaysPlus, func(now time.Time) {
		cur := oldA
		if rotateAfter > 0 && now.Sub(t0) >= rotateAfter {
			cur = newA
		}
		// the refresher's report: the answer applied now, valid 5 minutes
		_ = hist.RecordApplied("w", "api.example.com", 443, "tcp", []netip.Addr{cur}, now, now.Add(5*time.Minute), nil)
		h.goodTraffic(now)
		dial := cur
		if staleClient {
			dial = oldA
		}
		h.svc.ObserveUnitEvent(connectEv(now, dial.String(), 443, true), sysObs(tSHA))
	})
	g, err := h.gate()
	if err != nil {
		t.Fatal(err)
	}
	return g, h
}

func TestSoakPassesWithNamedEntryCoveredAcrossRotation(t *testing.T) {
	g, _ := namedSoak(t, true, 3*24*time.Hour, false)
	if g.Result != cagepolicy.GatePass || len(g.Blockers) != 0 {
		t.Fatalf("expected pass, got %s %v", g.Result, g.Blockers)
	}
	if g.Shadow.UnexpectedBlocks != 0 || len(g.Shadow.CannotShadow) != 0 {
		t.Fatalf("evidence %+v", g.Shadow)
	}
	covered := false
	if g.Coverage != nil {
		for _, e := range g.Coverage.Required {
			if e.Entry == "name:api.example.com|443" && e.Status == cagepolicy.CoverageCovered {
				covered = true
			}
		}
	}
	if !covered {
		t.Fatalf("the named entry is not reported covered: %+v", g.Coverage)
	}
}

func TestSoakWithoutNameSourceStillHolds(t *testing.T) {
	g, _ := namedSoak(t, false, 0, false)
	if g.Result == cagepolicy.GatePass {
		t.Fatalf("a named entry passed the gate with no name source: %+v", g.Shadow)
	}
	if len(g.Shadow.CannotShadow) == 0 {
		t.Fatalf("the unshadowable named entry is not listed: %+v", g.Shadow)
	}
}

func TestOldAddressAfterRotationFailsTheGate(t *testing.T) {
	g, _ := namedSoak(t, true, 3*24*time.Hour, true)
	if g.Result == cagepolicy.GatePass || g.Shadow.UnexpectedBlocks == 0 {
		t.Fatalf("a connect to the rotated-away address must be a would-block: %s %+v", g.Result, g.Shadow)
	}
}
