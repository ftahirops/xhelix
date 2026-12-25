//go:build xhelix_vm

package main

import (
	"strings"
	"testing"
)

// F16c: a daemon built with xhelix_vm must not enforce by accident.
func TestVMBuildRefusesToArmWithoutExplicitEnv(t *testing.T) {
	t.Setenv("XHELIX_VM_ALLOW_ENFORCE", "")
	_, err := cagePolicySource().ActivePolicy("workload:x", "")
	if err == nil || !strings.Contains(err.Error(), vmEnforceMarker) || !strings.Contains(err.Error(), "XHELIX_VM_ALLOW_ENFORCE") {
		t.Fatalf("an unarmed test build served a policy: %v", err)
	}
	t.Setenv("XHELIX_VM_ALLOW_ENFORCE", "1")
	if _, ok := cagePolicySource().(vmPolicySource); !ok {
		t.Fatalf("with the env the stand-in is used, got %T", cagePolicySource())
	}
	t.Setenv("XHELIX_VM_REAL_POLICY", "1")
	if _, ok := cagePolicySource().(storePolicySource); !ok {
		t.Fatalf("real-policy mode must use the store, got %T", cagePolicySource())
	}
}
