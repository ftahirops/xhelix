package shadowgate

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// waivedInput is the standard soak where the udp entry is never exercised;
// mutP shapes the policy before it is sealed.
func waivedInput(mutP func(*cagepolicy.Policy), mutW func(h int, w *Window)) ReportInput {
	in := covInput(7*24+2, func(h int, w *Window) {
		coveredWindow([]string{"10.0.0.5|5432|tcp", "192.0.2.10|443|tcp", "2001:db8::1|443|tcp"})(h, w)
		if mutW != nil {
			mutW(h, w)
		}
	})
	p := testPolicy(covStart.Add(-time.Hour), func(p *cagepolicy.Policy) {
		if mutP != nil {
			mutP(p)
		}
	})
	in.Policy = p
	in.Record.PolicyHash = p.Hash
	return in
}

func waiveUDP(p *cagepolicy.Policy) {
	for i := range p.Egress {
		if p.Egress[i].Proto == "udp" {
			p.Egress[i].Waiver = &cagepolicy.ExerciseWaiver{ItemID: "i1", Reason: "rare failover resolver", DecidedBy: "alice"}
		}
	}
}

func TestWithoutWaiverUnexercisedEntryStillHolds(t *testing.T) {
	g := ComputeReport(waivedInput(nil, nil))
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "198.51.100.7|53/udp") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
}

func TestSignedWaiverClearsOnlyTheExerciseRequirement(t *testing.T) {
	in := waivedInput(waiveUDP, nil)
	g := ComputeReport(in)
	if g.Result != cagepolicy.GatePass || len(g.Blockers) != 0 {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	if g.GateSchema != cagepolicy.GateSchemaWaiver {
		t.Fatalf("a waived entry needs the waiver schema, got %d", g.GateSchema)
	}
	waived := 0
	for _, e := range g.Coverage.Required {
		if e.Status == cagepolicy.CoverageWaived {
			waived++
			if e.Entry != "198.51.100.7|53" || e.WaiverReason != "rare failover resolver" {
				t.Fatalf("%+v", e)
			}
		}
	}
	if waived != 1 || g.Coverage.Uncovered != 0 {
		t.Fatalf("waived=%d %+v", waived, g.Coverage)
	}
	// the report's own coverage check and the store's waiver check accept it
	if bad := cagepolicy.CoverageProblems(g, true); len(bad) != 0 {
		t.Fatalf("%v", bad)
	}
	if bad := cagepolicy.WaiverProblems(g, in.Policy); len(bad) != 0 {
		t.Fatalf("%v", bad)
	}
	// a waiver does not relax anything else: another entry never exercised still holds
	g2 := ComputeReport(waivedInput(waiveUDP, func(h int, w *Window) {
		delete(w.EgressCovered, "192.0.2.10|443|tcp")
	}))
	if g2.Result != cagepolicy.GateFail || !hasBlocker(g2, "192.0.2.10|443/tcp") {
		t.Fatalf("%s %v", g2.Result, g2.Blockers)
	}
	// and a waiver-free report keeps schema 2 (hash stability of legacy reports)
	if g3 := ComputeReport(covInput(7*24+2, coveredWindow(allEntries))); g3.GateSchema != cagepolicy.GateSchemaCoverage {
		t.Fatalf("schema %d", g3.GateSchema)
	}
}

// A waiver is void for an entry whose destination was exercised and denied.
func TestWaiverIsVoidForAnExercisedAndDeniedEntry(t *testing.T) {
	denyRow := cagepolicy.ShadowBlock{Kind: "egress", Key: "egress:198.51.100.7|53", Proto: "udp", Count: 3}
	g := ComputeReport(waivedInput(waiveUDP, func(h int, w *Window) {
		if h == 5 {
			w.UnexpectedRows = []cagepolicy.ShadowBlock{denyRow}
			w.Unexpected = 3
		}
	}))
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "void") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	for _, e := range g.Coverage.Required {
		if e.Entry == "198.51.100.7|53" && e.Status != cagepolicy.CoverageNever {
			t.Fatalf("voided waiver must read never: %+v", e)
		}
	}
}

// A report cannot invent a waiver the signed policy lacks.
func TestReportWaiverMustMatchSignedPolicy(t *testing.T) {
	signed := waivedInput(waiveUDP, nil)
	g := ComputeReport(signed)
	other := waivedInput(nil, nil).Policy // same entries, no waiver
	if bad := cagepolicy.WaiverProblems(g, other); len(bad) == 0 {
		t.Fatal("a waived entry the policy does not carry was accepted")
	}
	// forged justification text
	for i := range g.Coverage.Required {
		if g.Coverage.Required[i].Status == cagepolicy.CoverageWaived {
			g.Coverage.Required[i].WaiverReason = "something else entirely"
		}
	}
	if bad := cagepolicy.WaiverProblems(g, signed.Policy); len(bad) == 0 {
		t.Fatal("altered waiver text accepted")
	}
}

// A named entry is required coverage; a waiver on it works the same way.
func TestNamedEntryIsRequiredCoverageAndWaivable(t *testing.T) {
	named := func(p *cagepolicy.Policy) { withNamed(p) }
	g := ComputeReport(waivedInput(named, nil))
	if g.Result != cagepolicy.GateFail || !hasBlocker(g, "name:api.example.com|443/tcp") {
		t.Fatalf("%s %v", g.Result, g.Blockers)
	}
	waivedNamed := func(p *cagepolicy.Policy) {
		withNamed(p)
		waiveUDP(p)
		p.EgressNamed[0].Waiver = &cagepolicy.ExerciseWaiver{ItemID: "i2", Reason: "only on failover", DecidedBy: "alice"}
	}
	in := waivedInput(waivedNamed, nil)
	ev, err := NewEvaluator(in.Policy) // no source: the name cannot be judged
	if err != nil {
		t.Fatal(err)
	}
	in.CannotShadow = ev.CannotShadow
	g = ComputeReport(in)
	// the named entry is waived; the policy's CannotShadow gap is NOT cleared by a waiver
	if hasBlocker(g, "name:api.example.com") {
		t.Fatalf("%v", g.Blockers)
	}
	if !hasBlocker(g, "cannot be shadow-evaluated") {
		t.Fatalf("a waiver must not clear the CannotShadow hold: %v", g.Blockers)
	}
}
