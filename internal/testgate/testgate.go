// Package testgate is a TEST-ONLY fixture shadow gate for tests of packages that
// import pkg/cagepolicy. Production code must never import it: a test in
// cmd/xhelix scans the whole module for any non-test import of this package
// and for the symbol in the built daemon binary.
package testgate

import (
	"context"
	"time"

	. "github.com/xhelix/xhelix/pkg/cagepolicy"
)

// Skew is how far in the future tests run their policy service clock: a gate
// window must start after the policy was compiled and be at least 7 days
// long, so a test that compiles "now" needs a clock 8+ days later.
const Skew = 10 * 24 * time.Hour

// Now is the skewed test clock; use it for both the service clock and the
// fixture gate.
func Now() time.Time { return time.Now().UTC().Add(Skew) }

// TestOnlyFixtureGate is a TEST implementation of cagepolicy.GateVerifier that
// fabricates a report from the policy handed to it. Fail/Mutate
// let a test produce failing or inconsistent reports.
type TestOnlyFixtureGate struct {
	Now    func() time.Time
	Fail   bool
	Mutate func(*GateReport)
}

// Gate fabricates a report: an 8-day soak that ended one hour ago.
func (f TestOnlyFixtureGate) Gate(_ context.Context, unit, sha string, p Policy, active *Policy) (GateReport, error) {
	now := Now()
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
