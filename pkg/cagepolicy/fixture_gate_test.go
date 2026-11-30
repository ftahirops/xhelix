package cagepolicy

import (
	"context"
	"time"
)

// TestOnlyFixtureGate is a TEST implementation of GateVerifier that
// fabricates a report from the policy handed to it. It lives in a _test.go
// file on purpose: it must not exist in any production binary. Fail/Mutate
// let a test produce failing or inconsistent reports.
type TestOnlyFixtureGate struct {
	Now    func() time.Time
	Fail   bool
	Mutate func(*GateReport)
}

// Gate fabricates a report: an 8-day soak that ended one hour ago.
func (f TestOnlyFixtureGate) Gate(_ context.Context, unit, sha string, p Policy, active *Policy) (GateReport, error) {
	now := time.Now().UTC()
	if f.Now != nil {
		now = f.Now()
	}
	end := now.Add(-time.Hour)
	g := GateReport{Format: GateReportFormat, Unit: unit, SHA256: sha, PolicyVersion: p.PolicyVersion, PolicyHash: p.Hash,
		ShadowStart: end.Add(-8 * 24 * time.Hour), ShadowEnd: end, Days: 8, ZeroLoss: true,
		DiffVsActive: DiffPolicies(active, p).Summary(), Result: GatePass, Attestation: "daemon-hash-only"}
	if f.Fail {
		g.Result, g.Blockers = GateFail, []string{"fixture: forced failure"}
	}
	if f.Mutate != nil {
		f.Mutate(&g)
	}
	g.Seal()
	return g, nil
}
