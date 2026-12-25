package cagearm

import (
	"errors"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// The start gate (`cage verify`) must not vouch for a cage whose policy
// authority no longer holds: the kernel still enforces what was armed, but if
// the activation chain / policy files that justified it no longer verify (or
// now name another policy), the workload must not be started under it.
func TestVerifyFailsClosedWhenThePolicyStoreNoLongerVerifies(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("control: %+v", st)
	}
	good := e.a.Policies
	e.a.Policies = fakePolicies{err: errors.New("activation log does not verify: record hash mismatch")}
	st := e.a.Verify("app1")
	if st.State != StateBroken || !strings.Contains(st.Reason, "policy store") {
		t.Fatalf("tampered policy store still vouched for the cage: %+v", st)
	}
	// the live policy is no longer the armed one (superseded or rolled back)
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": sealed("workload:app1", sha1, 4, 443)}}
	st = e.a.Verify("app1")
	if st.State != StateBroken || !strings.Contains(st.Reason, "re-arm") {
		t.Fatalf("a different active policy was ignored: %+v", st)
	}
	e.a.Policies = good
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("restored: %+v", st)
	}
}
