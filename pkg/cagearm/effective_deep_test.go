package cagearm

import (
	"errors"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// rawGuard is a readGuard whose kernel set was tampered with: the receipt no
// longer verifies (set differs), but the raw tuples can still be listed.
type rawGuard struct {
	*readGuard
	verifyErr error
	raw       []egressguard.Endpoint
}

func (g *rawGuard) VerifyWorkloadPolicy(r egressguard.WorkloadPolicyReceipt) error {
	if g.verifyErr != nil {
		return g.verifyErr
	}
	return g.readGuard.VerifyWorkloadPolicy(r)
}

func (g *rawGuard) ReadWorkloadAllowsRaw(egressguard.WorkloadPolicyReceipt) ([]egressguard.Endpoint, error) {
	return g.raw, nil
}

// A cage whose kernel set was changed behind the receipt's back does not verify
// (no entries are claimed), but the deep comparison still names the entries.
func TestBuildEffectiveNamesTamperedEntriesOfAnUnverifiedCage(t *testing.T) {
	e, g := readEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	static := []egressguard.Endpoint{ep("10.1.2.3", 443), ep("10.1.2.3", 5432)} // what newEnv's policy allows
	allowed := func(string) (cagedns.Allowed, error) { return cagedns.Allowed{Static: static}, nil }

	clean := BuildEffective(e.a, "app1", allowed, nil)
	if !clean.Verified || clean.Deep == nil || !clean.Deep.Match || clean.DeepUnverified {
		t.Fatalf("a clean cage must match: %+v", clean)
	}

	rg := &rawGuard{readGuard: g, verifyErr: errors.New("egressguard: active allow tuple set differs from workload receipt"),
		raw: []egressguard.Endpoint{ep("10.1.2.3", 443), ep("203.0.113.66", 4444)}}
	e.a.Guard = rg
	p := BuildEffective(e.a, "app1", allowed, nil)
	if p.Verified || len(p.Entries) != 0 {
		t.Fatalf("a tampered cage must not be verified or list entries: %+v", p)
	}
	if p.Deep == nil || !p.DeepUnverified || p.Deep.Match ||
		len(p.Deep.Missing) != 1 || p.Deep.Missing[0].Port != 5432 ||
		len(p.Deep.Extra) != 1 || p.Deep.Extra[0].IP != "203.0.113.66" {
		t.Fatalf("deep must name the tampered entries: %+v", p.Deep)
	}
	// no raw reader: no verdict, never a match
	e.a.Guard = g
	g.richGuard.fakeGuard.installed = map[uint64]egressguard.WorkloadPolicyReceipt{}
	if p := BuildEffective(e.a, "app1", allowed, nil); p.Deep != nil || p.Verified {
		t.Fatalf("no raw readback must give no deep verdict: %+v", p)
	}
}
