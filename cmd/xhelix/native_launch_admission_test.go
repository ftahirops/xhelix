package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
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

func TestNativeLaunchRequiresExactPrearmedEgressReceipt(t *testing.T) {
	req := nativeAdmissionRequest(t)
	digest := strings.Repeat("b", 64)
	floorDigest := strings.Repeat("c", 64)
	req.Manifest.Manifest.EgressPolicySHA256 = digest
	req.Binding.Approval.Binding.ManifestHash = workloadidentity.Hash(req.Manifest)
	req.Binding.Approval.FloorDigest = floorDigest
	receipt := egressguard.WorkloadPolicyReceipt{Binary: "/usr/sbin/app", PolicySHA256: digest, FloorDigest: floorDigest, CGroupID: 99, Generation: 9, AllowedEntries: 1, ExpectedProgramIDs: [5]uint32{1, 2, 3, 4, 5}, ObservedProgramIDs: [5]uint32{1, 2, 3, 4, 5}}
	req.EgressPolicy = &receipt
	if err := validateNativeLaunchManifest(req); err != nil {
		t.Fatal(err)
	}
	if err := validateNativeLaunchManifest(nativeLaunchAdmissionRequest{Manifest: req.Manifest, Binding: req.Binding}); err == nil {
		t.Fatal("signed policy digest admitted without receipt")
	}

	scope := egresspolicy.WorkloadScope{Organization: "org", Tenant: "tenant", Application: "app", DeploymentDigest: req.Manifest.Manifest.DeploymentDigest, Generation: req.Manifest.Manifest.Generation, Role: "reader"}
	ledgerDir := t.TempDir()
	if err := os.Chmod(ledgerDir, 0700); err != nil {
		t.Fatal(err)
	}
	const bootID = "01234567-89ab-cdef-0123-456789abcdef"
	runtime := &nativeReleaseRuntime{egressAdmissions: map[uint64]nativeEgressAdmission{99: {Receipt: receipt, Scope: scope, BootID: bootID}}, egressAdmissionPath: filepath.Join(ledgerDir, "admissions.json"), egressBootID: bootID}
	if _, err := runtime.verifyNativeEgressAdmissionLocked(req); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*nativeLaunchAdmissionRequest){
		"wrong policy digest": func(r *nativeLaunchAdmissionRequest) {
			r.Manifest.Manifest.EgressPolicySHA256 = strings.Repeat("d", 64)
		},
		"wrong cgroup": func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.Process.CgroupID++ },
		"wrong floor":  func(r *nativeLaunchAdmissionRequest) { r.Binding.Approval.FloorDigest = strings.Repeat("e", 64) },
		"forged receipt": func(r *nativeLaunchAdmissionRequest) {
			copy := *r.EgressPolicy
			copy.Generation++
			r.EgressPolicy = &copy
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := req
			candidate.Binding = req.Binding
			copy := *req.EgressPolicy
			candidate.EgressPolicy = &copy
			mutate(&candidate)
			if _, err := runtime.verifyNativeEgressAdmissionLocked(candidate); err == nil {
				t.Fatal("mismatched egress receipt admitted")
			}
		})
	}
	if err := runtime.commitNativeEgressAdmissionLocked(req); err != nil {
		t.Fatal(err)
	}
	if runtime.egressAdmissions[99].ManifestHash != workloadidentity.Hash(req.Manifest) {
		t.Fatal("egress receipt was not bound to committed manifest")
	}
	reopened := &nativeReleaseRuntime{}
	if err := reopened.openEgressAdmissionLedger(runtime.egressAdmissionPath, bootID); err != nil {
		t.Fatal(err)
	}
	if reopened.egressAdmissions[99] != runtime.egressAdmissions[99] {
		t.Fatal("durable egress receipt did not survive runtime reopen")
	}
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

func TestNativeEgressAdmissionLedgerRejectsCorruptionAndResetsAcrossBoots(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "admissions.json")
	const bootA = "01234567-89ab-cdef-0123-456789abcdef"
	const bootB = "11234567-89ab-cdef-0123-456789abcdef"
	runtime := &nativeReleaseRuntime{egressAdmissionPath: path, egressBootID: bootA, egressAdmissions: map[uint64]nativeEgressAdmission{}}
	if err := runtime.persistEgressAdmissionsLocked(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checksum := strings.Index(string(data), `"sha256":"`)
	if checksum < 0 {
		t.Fatal("ledger checksum field missing")
	}
	checksum += len(`"sha256":"`)
	if data[checksum] == '0' {
		data[checksum] = '1'
	} else {
		data[checksum] = '0'
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&nativeReleaseRuntime{}).openEgressAdmissionLedger(path, bootA); err == nil {
		t.Fatal("corrupt egress admission ledger accepted")
	}
	if err := runtime.persistEgressAdmissionsLocked(); err != nil {
		t.Fatal(err)
	}
	reopened := &nativeReleaseRuntime{}
	if err := reopened.openEgressAdmissionLedger(path, bootB); err != nil {
		t.Fatal(err)
	}
	if len(reopened.egressAdmissions) != 0 || reopened.egressBootID != bootB {
		t.Fatal("stale boot-scoped admission ledger survived reboot")
	}
}
