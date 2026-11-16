package main

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func nativeAdmissionRequest(t *testing.T) nativeLaunchAdmissionRequest {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	manifest, err := workloadidentity.Sign(workloadidentity.Manifest{NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "reader"}, Generation: 9007199254740993, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: "reader", Action: "bind", Sequence: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Processes: []workloadidentity.ProcessRef{{PID: 1234, StartBootNS: 9007199254740995, CgroupID: 99}}}, "deployer", key)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest
	return nativeLaunchAdmissionRequest{Manifest: manifest, Binding: secretrelease.SignedConfinementBinding{Approval: secretrelease.ConfinementBindingApproval{Binding: secretrelease.ConfinementBinding{NodeID: m.NodeID, BootID: m.BootID, Scope: m.Scope, Generation: m.Generation, DeploymentDigest: m.DeploymentDigest, ManifestHash: workloadidentity.Hash(manifest), UID: 1001}, Process: m.Processes[0]}}}
}

func TestNativeLaunchRequiresExactManifestProcessAndScope(t *testing.T) {
	// This checks congruence only. Protected registry/provider preflights then
	// validate their independent signatures before native measurement or mutation.
	if err := validateNativeLaunchManifest(nativeAdmissionRequest(t)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*nativeLaunchAdmissionRequest){
		"tenant":     func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.Binding.Scope.Tenant = "other" },
		"role":       func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.Binding.Scope.Role = "admin" },
		"generation": func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.Binding.Generation++ },
		"manifest": func(r *nativeLaunchAdmissionRequest) {
			r.Binding.Approval.Binding.ManifestHash = strings.Repeat("f", 64)
		},
		"process-birth": func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.Process.StartBootNS++ },
		"cgroup":        func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.Process.CgroupID++ },
		"revoke":        func(r *nativeLaunchAdmissionRequest) { r.Manifest.Manifest.Action = "revoke" },
	} {
		t.Run(name, func(t *testing.T) {
			r := nativeAdmissionRequest(t)
			change(&r)
			if validateNativeLaunchManifest(r) == nil {
				t.Fatal("mismatched manifest/binding admitted")
			}
		})
	}
}
