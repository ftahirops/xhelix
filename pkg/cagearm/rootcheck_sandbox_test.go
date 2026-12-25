package cagearm

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Real `systemctl show` output shape (effective values; empty lists print empty).
const showHardened = "User=app\nUID=[not set]\nDynamicUser=no\nNoNewPrivileges=yes\nRestrictSUIDSGID=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\nDelegate=no\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n"

func TestParseSystemctlShowReadsSandboxProps(t *testing.T) {
	id, err := ParseSystemctlShow(showHardened)
	if err != nil {
		t.Fatal(err)
	}
	if bad := DecideSandbox(id.Props); len(bad) != 0 {
		t.Fatalf("a hardened unit was refused: %v", bad)
	}
	// without the properties in the output: refused, not assumed fine
	id, _ = ParseSystemctlShow("User=app\nUID=1\nDynamicUser=no\n")
	if bad := DecideSandbox(id.Props); len(bad) == 0 {
		t.Fatal("a systemctl answer without sandbox properties was accepted")
	}
}

func TestDecideSandboxNamesTheMissingProperty(t *testing.T) {
	for _, c := range []struct{ key, val, want string }{
		{"NoNewPrivileges", "no", "NoNewPrivileges=no"},
		{"RestrictSUIDSGID", "no", "RestrictSUIDSGID=no"},
		{"CapabilityBoundingSet", "cap_chown cap_sys_admin", "CapabilityBoundingSet=cap_chown cap_sys_admin"},
		{"CapabilityBoundingSet", "~cap_sys_admin", "CapabilityBoundingSet=~cap_sys_admin"},
		{"AmbientCapabilities", "cap_net_admin", "AmbientCapabilities=cap_net_admin"},
		{"Delegate", "yes", "Delegate=yes"},
		{"RestrictAddressFamilies", "", "RestrictAddressFamilies="},
		{"RestrictAddressFamilies", "~AF_INET", "RestrictAddressFamilies=~AF_INET"},
		{"RestrictAddressFamilies", "AF_INET AF_NETLINK", "RestrictAddressFamilies=AF_INET AF_NETLINK"},
		{"RestrictAddressFamilies", "AF_INET AF_PACKET", "AF_PACKET"},
	} {
		p := SafeSandbox()
		p[c.key] = c.val
		bad := DecideSandbox(p)
		if len(bad) != 1 || !strings.Contains(bad[0], c.want) {
			t.Errorf("%s=%q: got %v, want one problem containing %q", c.key, c.val, bad, c.want)
		}
	}
	p := SafeSandbox()
	p["CapabilityBoundingSet"] = "cap_net_bind_service"
	p["RestrictAddressFamilies"] = "AF_INET AF_INET6"
	if bad := DecideSandbox(p); len(bad) != 0 {
		t.Errorf("the documented safe subset was refused: %v", bad)
	}
	delete(p, "Delegate")
	if bad := DecideSandbox(p); len(bad) != 1 || !strings.Contains(bad[0], "Delegate was not reported") {
		t.Errorf("a missing property must be named: %v", bad)
	}
}

func TestArmRefusesAnUnhardenedUnit(t *testing.T) {
	e := newEnv(t)
	e.a.Identity = func(cageworkload.Workload) (UnitIdentity, error) {
		p := SafeSandbox()
		p["NoNewPrivileges"] = "no"
		return UnitIdentity{User: "1001", Props: p}, nil
	}
	_, err := e.a.Arm("app1", "")
	if err == nil || !strings.Contains(err.Error(), SandboxReasonPrefix) || !strings.Contains(err.Error(), "NoNewPrivileges=no") {
		t.Fatalf("Arm = %v, want a refusal naming NoNewPrivileges", err)
	}
	if e.g.installs != 0 {
		t.Fatal("the kernel cage was installed despite the refusal")
	}
}

func TestVerifyNotArmedWhenUnitLosesHardening(t *testing.T) {
	e := newEnv(t)
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	e.a.Identity = func(cageworkload.Workload) (UnitIdentity, error) {
		p := SafeSandbox()
		p["Delegate"] = "yes" // a later drop-in
		return UnitIdentity{User: "1001", Props: p}, nil
	}
	st := e.a.Verify("app1")
	if st.State != StateBroken || !strings.Contains(st.Reason, "Delegate=yes") {
		t.Fatalf("a unit that lost its hardening verified as %+v", st)
	}
}
