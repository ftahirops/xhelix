package cagearm

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// An armed policy that allows egress to a loopback / docker-bridge tuple
// records a loud local-pivot warning in the receipt, and `cage status` (which
// reads the receipt back) carries it. It never blocks the arm.
func TestArmRecordsLocalPivotWarning(t *testing.T) {
	e := newEnv(t)
	pol := sealed("workload:app1", sha1, 3, 443)
	pol.Egress = append(pol.Egress,
		cagepolicy.EgressAllow{IP: "127.0.0.1", Port: 5432, Proto: "tcp"},
		cagepolicy.EgressAllow{IP: "172.17.0.1", Port: 2375, Proto: "tcp"})
	pol.Hash = pol.ComputeHash()
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": pol}}

	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatalf("a local pivot must warn, never block: %v", err)
	}
	if len(rec.LocalPivotWarnings) != 2 {
		t.Fatalf("want 2 warnings, got %v", rec.LocalPivotWarnings)
	}
	if !strings.Contains(rec.LocalPivotWarnings[0], "127.0.0.1:5432/tcp") {
		t.Fatalf("warning does not name the tuple: %v", rec.LocalPivotWarnings)
	}
	st := e.a.Verify("app1")
	if st.State != StateArmed || st.Record == nil || len(st.Record.LocalPivotWarnings) != 2 {
		t.Fatalf("status must carry the warnings read back from the receipt: %+v", st)
	}
}

// A policy with only public destinations records none.
func TestArmNoWarningForPublicDestinations(t *testing.T) {
	e := newEnv(t)
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.LocalPivotWarnings) != 0 {
		t.Fatalf("unexpected warnings: %v", rec.LocalPivotWarnings)
	}
}
