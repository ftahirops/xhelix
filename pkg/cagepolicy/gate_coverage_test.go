package cagepolicy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func covPolicyAndReport(now time.Time) (Policy, GateReport) {
	p := Policy{Unit: "u.service", SHA256: strings.Repeat("a", 64), PolicyVersion: 1, Hash: strings.Repeat("b", 64), CreatedAt: now.Add(-10 * 24 * time.Hour)}
	end := now.Add(-time.Hour)
	g := GateReport{Format: GateReportFormat, Unit: p.Unit, SHA256: p.SHA256, PolicyVersion: 1, PolicyHash: p.Hash,
		ShadowStart: end.Add(-8 * 24 * time.Hour), ShadowEnd: end, Days: 8, ZeroLoss: true, Result: GatePass, Attestation: AttestationEd25519}
	return p, g
}

func TestCheckGateRejectsDaemonReportWithoutCoverage(t *testing.T) {
	now := time.Date(2030, 3, 10, 0, 0, 0, 0, time.UTC)
	p, g := covPolicyAndReport(now)
	g.Seal()
	bad := CheckGate(g, p, DiffSummary{}, now)
	if len(bad) == 0 || !strings.Contains(strings.Join(bad, ";"), "mandatory coverage") {
		t.Fatalf("a daemon-attested report without coverage must be rejected: %v", bad)
	}
}

func TestCheckGateAcceptsCompleteCoverageAndRejectsIncomplete(t *testing.T) {
	now := time.Date(2030, 3, 10, 0, 0, 0, 0, time.UTC)
	p, g := covPolicyAndReport(now)
	g.GateSchema = GateSchemaCoverage
	g.Coverage = &GateCoverage{Required: []CoverageEntry{{Kind: "egress", Entry: "10.0.0.5|5432", Proto: "tcp", Status: CoverageCovered, Observations: 3}}}
	g.Seal()
	if bad := CheckGate(g, p, DiffSummary{}, now); len(bad) != 0 {
		t.Fatalf("complete coverage: %v", bad)
	}
	for name, mut := range map[string]func(*GateReport){
		"never exercised":   func(g *GateReport) { g.Coverage.Required[0].Status = CoverageNever; g.Coverage.Uncovered = 1 },
		"hidden uncovered":  func(g *GateReport) { g.Coverage.Required[0].Status = CoverageNever },
		"ambiguity":         func(g *GateReport) { g.Coverage.AmbiguousExceeded = true },
		"udp gap":           func(g *GateReport) { g.Coverage.UDPGaps = []string{"203.0.113.4|123"} },
		"schema stripped":   func(g *GateReport) { g.Coverage = nil },
		"schema 1 (unused)": func(g *GateReport) { g.GateSchema = 1 },
	} {
		_, r := covPolicyAndReport(now)
		r.GateSchema = GateSchemaCoverage
		r.Coverage = &GateCoverage{Required: []CoverageEntry{{Kind: "egress", Entry: "10.0.0.5|5432", Proto: "tcp", Status: CoverageCovered, Observations: 3}}}
		mut(&r)
		r.Seal()
		if bad := CheckGate(r, p, DiffSummary{}, now); len(bad) == 0 {
			t.Fatalf("%s: must be rejected", name)
		}
	}
}

// Already-activated receipts (legacy schema 0) keep verifying offline.
func TestGateShapeLegacyReportStillVerifiesOffline(t *testing.T) {
	now := time.Date(2030, 3, 10, 0, 0, 0, 0, time.UTC)
	p, g := covPolicyAndReport(now)
	g.Seal()
	if bad := gateShape(g, p.Unit, p.SHA256, 1, p.Hash, now); len(bad) != 0 {
		t.Fatalf("legacy receipt must keep verifying: %v", bad)
	}
	// ... but a schema-2 report with an uncovered entry fails even offline
	g.GateSchema = GateSchemaCoverage
	g.Coverage = &GateCoverage{Required: []CoverageEntry{{Kind: "egress", Entry: "x|1", Proto: "tcp", Status: CoverageNever}}, Uncovered: 1}
	g.Seal()
	if bad := gateShape(g, p.Unit, p.SHA256, 1, p.Hash, now); len(bad) == 0 {
		t.Fatalf("offline verification must reject uncovered coverage")
	}
}

// A legacy-shaped report serialises without the new fields, so the hash of an
// already-activated receipt is unchanged.
func TestLegacyReportSerialisesWithoutCoverageFields(t *testing.T) {
	now := time.Date(2030, 3, 10, 0, 0, 0, 0, time.UTC)
	_, g := covPolicyAndReport(now)
	raw, _ := json.Marshal(g)
	if strings.Contains(string(raw), "gate_schema") || strings.Contains(string(raw), "coverage") {
		t.Fatalf("legacy report gained fields: %s", raw)
	}
}
