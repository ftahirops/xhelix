//go:build linux

package execguard

import (
	"testing"
)

type fixedIntegrity struct {
	allow  bool
	reason string
}

func (f fixedIntegrity) Verify(string, uint32) (bool, string) { return f.allow, f.reason }

func TestEvaluate(t *testing.T) {
	g := New(nil)
	g.SetRules([]Rule{
		{PathHasPrefix: "/tmp/", Decision: Deny, Reason: "tmp"},
		{PathEquals: "/usr/bin/exact", Decision: Deny, Reason: "eq"},
		{PathHasSuffix: ".sh", Decision: Deny, Reason: "sh"},
		{PathContains: "/.cache/", Decision: Deny, Reason: "cache"},
	})

	cases := []struct {
		path        string
		want        Decision
		want_reason string
	}{
		{"/tmp/x", Deny, "tmp"},
		{"/tmp", Allow, ""},
		{"/usr/bin/exact", Deny, "eq"},
		{"/usr/bin/something", Allow, ""},
		{"/home/u/run.sh", Deny, "sh"},
		{"/home/u/.cache/run", Deny, "cache"},
	}
	for _, c := range cases {
		got, gotReason := g.evaluate(c.path)
		if got != c.want {
			t.Errorf("evaluate(%q) = %v want %v", c.path, got, c.want)
		}
		if gotReason != c.want_reason {
			t.Errorf("evaluate(%q) reason = %q want %q", c.path, gotReason, c.want_reason)
		}
	}
}

func TestDefaultRules(t *testing.T) {
	g := New(nil)
	g.SetRules(DefaultRules())
	for _, p := range []string{"/tmp/x", "/var/tmp/y", "/dev/shm/z", "/proc/self/fd/3"} {
		if d, _ := g.evaluate(p); d != Deny {
			t.Errorf("default rules should deny %q", p)
		}
	}
	for _, p := range []string{"/usr/bin/ls", "/bin/cat", "/opt/app/server"} {
		if d, _ := g.evaluate(p); d != Allow {
			t.Errorf("default rules should allow %q", p)
		}
	}
}

// TestEmptyPathDenied — regression for the "empty-path → Allow" bug
// that silently bypassed the memfd-deny rule on Readlink failure.
func TestEmptyPathDenied(t *testing.T) {
	g := New(nil)
	g.SetRules(DefaultRules())
	d, reason := g.evaluate("")
	if d != Deny {
		t.Errorf("empty path = %v, want Deny", d)
	}
	if reason == "" {
		t.Error("empty path should carry a reason")
	}
}

func TestMaintenanceCannotOverrideUnresolvablePath(t *testing.T) {
	g := New(nil)
	g.SetAllowOverride(func(string, int32) bool { return true })
	decision, reason := g.decide("", 123)
	if decision != Deny || reason != "path-unresolvable" {
		t.Fatalf("unresolvable path decision=(%v,%q), want hard deny", decision, reason)
	}
}

func TestMaintenanceCannotOverrideIntegrityEnforceFailure(t *testing.T) {
	g := New(nil)
	g.SetIntegrity(fixedIntegrity{allow: false, reason: "integrity mismatch"}, IntegrityEnforce)
	g.SetAllowOverride(func(string, int32) bool { return true })
	decision, reason := g.decide("/usr/bin/worker", 123)
	if decision != Deny || reason != "integrity mismatch" {
		t.Fatalf("integrity decision=(%v,%q), want non-overridable deny", decision, reason)
	}
}

func TestMaintenanceCanOverrideOnlyExplicitScopedPolicyDenial(t *testing.T) {
	g := New(nil)
	g.SetPolicyHook(func(path string, pid int32) (bool, string) {
		if path == "/opt/app/helper" && pid == 123 {
			return true, "compiled-policy: undeclared child"
		}
		return false, ""
	})
	decision, reason := g.decide("/opt/app/helper", 123)
	if decision != Deny || reason != "compiled-policy: undeclared child" {
		t.Fatalf("policy decision=(%v,%q), want scoped deny", decision, reason)
	}
	g.SetAllowOverride(func(path string, pid int32) bool { return path == "/opt/app/helper" && pid == 123 })
	decision, reason = g.decide("/opt/app/helper", 123)
	if decision != Allow || reason != "maintenance-chain-grant" {
		t.Fatalf("narrow maintenance decision=(%v,%q), want grant override", decision, reason)
	}
}

func TestPolicyHookDeniesBeforeKernelDecision(t *testing.T) {
	g := New(nil)
	called := false
	g.SetPolicyHook(func(_ string, pid int32) (bool, string) {
		called = pid == 321
		return called, "compiled-policy: unknown identity"
	})
	decision, reason := g.decide("/usr/bin/sh", 321)
	if !called || decision != Deny || reason != "compiled-policy: unknown identity" {
		t.Fatalf("hook decision=(called=%v, decision=%v, reason=%q)", called, decision, reason)
	}
}
