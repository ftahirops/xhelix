package cagearm

import (
	"os"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

func TestArmRefusesRoot(t *testing.T) {
	for _, c := range []struct {
		name string
		id   UnitIdentity
		err  error
		want string
	}{
		{"no User=", UnitIdentity{}, nil, "no User="},
		{"User=root", UnitIdentity{User: "root"}, nil, "uid 0"},
		{"identity unavailable", UnitIdentity{}, os.ErrPermission, "cannot show"},
	} {
		e := newEnv(t)
		e.a.Resolve = fakeResolver(map[string]uint32{"root": 0})
		c := c
		e.a.Identity = func(cageworkload.Workload) (UnitIdentity, error) { return c.id, c.err }
		_, err := e.a.Arm("app1", "")
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "refusing to arm") {
			t.Errorf("%s: err = %v, want a refusal containing %q", c.name, err, c.want)
		}
		if e.g.installs != 0 {
			t.Errorf("%s: the kernel cage was installed despite the refusal", c.name)
		}
	}
	e := newEnv(t)
	e.a.Identity = nil
	if _, err := e.a.Arm("app1", ""); err == nil {
		t.Error("Arm with no identity source succeeded")
	}
}

func TestVerifyNotArmedWhenUnitBecomesRoot(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	if st := e.a.Verify("app1"); st.State != StateArmed {
		t.Fatalf("baseline: %+v", st)
	}
	e.a.Identity = func(cageworkload.Workload) (UnitIdentity, error) { return UnitIdentity{}, nil } // a drop-in removed User=
	st := e.a.Verify("app1")
	if st.State != StateBroken || !strings.HasPrefix(st.Reason, RootReasonPrefix) {
		t.Errorf("a unit that now runs as root verified as %+v", st)
	}
}
