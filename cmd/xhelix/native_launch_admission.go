package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type nativeLaunchAdmissionRequest struct {
	Manifest     workloadidentity.SignedManifest        `json:"manifest"`
	Binding      secretrelease.SignedConfinementBinding `json:"binding"`
	EgressPolicy *egressguard.WorkloadPolicyReceipt     `json:"egress_policy,omitempty"`
}

type nativeEgressPrepareRequest struct {
	Binary      string `json:"binary"`
	FloorDigest string `json:"floor_digest"`
	CGroupID    uint64 `json:"cgroup_id"`
}

type nativeEgressAdmission struct {
	Receipt      egressguard.WorkloadPolicyReceipt `json:"receipt"`
	Scope        egresspolicy.WorkloadScope        `json:"scope"`
	ManifestHash string                            `json:"manifest_hash,omitempty"`
	Process      workloadidentity.ProcessRef       `json:"process,omitempty"`
	BootID       string                            `json:"boot_id"`
	Releasing    bool                              `json:"releasing,omitempty"`
	Retired      bool                              `json:"retired,omitempty"`
}

type nativeEgressPolicyInstaller interface {
	InstallWorkloadPolicy(binary, policySHA256, floorDigest string, cgroupID uint64, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error)
	VerifyWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error
	RemoveWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error
}

func nativeMeasuredProvider(runtime *nativeReleaseRuntime) (*secretrelease.AppArmorConfinement, error) {
	if runtime == nil {
		return nil, fmt.Errorf("native release disabled")
	}
	provider, ok := runtime.confinement.(*secretrelease.AppArmorConfinement)
	if !ok || provider == nil {
		return nil, fmt.Errorf("measured native confinement unavailable")
	}
	return provider, nil
}

func validateNativeLaunchManifest(req nativeLaunchAdmissionRequest) error {
	a, m := req.Binding.Approval, req.Manifest.Manifest
	if m.Action != "bind" || m.NodeID != a.Binding.NodeID || m.BootID != a.Binding.BootID || m.Scope != a.Binding.Scope || m.Role != a.Binding.Scope.Role || m.Generation != a.Binding.Generation || m.DeploymentDigest != a.Binding.DeploymentDigest || workloadidentity.Hash(req.Manifest) != a.Binding.ManifestHash {
		return fmt.Errorf("launch binding and signed manifest differ")
	}
	found := false
	for _, process := range m.Processes {
		found = found || process == a.Process
	}
	if !found {
		return fmt.Errorf("launch process absent from signed manifest")
	}
	if req.EgressPolicy == nil {
		if req.Manifest.Manifest.EgressPolicySHA256 != "" {
			return fmt.Errorf("signed manifest requires its pre-armed egress policy receipt")
		}
	} else {
		receipt := *req.EgressPolicy
		if !receipt.Verified() || receipt.CGroupID != a.Process.CgroupID || receipt.FloorDigest != a.FloorDigest || receipt.PolicySHA256 != req.Manifest.Manifest.EgressPolicySHA256 {
			return fmt.Errorf("egress policy receipt differs from signed launch identity")
		}
	}
	return nil
}

func nativeWorkloadScope(f secretrelease.ConfinementRoleFloor) egresspolicy.WorkloadScope {
	return egresspolicy.WorkloadScope{Organization: f.Role.Scope.Organization, Tenant: f.Role.Scope.Tenant, Application: f.Role.Scope.Application, DeploymentDigest: f.Role.DeploymentDigest, Generation: f.Role.Generation, Role: f.Role.Scope.Role}
}

func registerNativeEgressAdmissionAPI(server *localapi.Server, runtime *nativeReleaseRuntime, engine *egresspolicy.Engine, guard egressguard.Guard) {
	server.RegisterHandler("native.egress.prepare", func(ctx context.Context, raw json.RawMessage) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		installer, supportsNativePolicy := guard.(nativeEgressPolicyInstaller)
		if runtime == nil || runtime.egressAdmissionPath == "" || engine == nil || engine.Store() == nil || !supportsNativePolicy || ctx.Err() != nil {
			return nil, fmt.Errorf("native egress admission dependencies unavailable")
		}
		var req nativeEgressPrepareRequest
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if req.Binary == "" || strings.TrimSpace(req.Binary) != req.Binary || len(req.Binary) > 4096 || strings.ContainsAny(req.Binary, "\x00\r\n") || req.CGroupID == 0 || len(req.FloorDigest) != 64 {
			return nil, fmt.Errorf("exact native egress policy, role floor and cgroup required")
		}
		provider, err := nativeMeasuredProvider(runtime)
		if err != nil {
			return nil, err
		}
		floor, ok := provider.GetRoleFloor(req.FloorDigest)
		if !ok {
			return nil, fmt.Errorf("independently installed role floor unavailable")
		}
		expectedScope := nativeWorkloadScope(floor)
		compiled, err := engine.Store().CompileNativeDefaultDeny(req.Binary, expectedScope, floor.AppSHA256)
		if err != nil {
			return nil, err
		}
		if compiled.PolicySHA256 == "" || compiled.ExecutableSHA256 != floor.AppSHA256 {
			return nil, fmt.Errorf("signed egress policy does not bind the exact approved executable")
		}
		runtime.egressMu.Lock()
		defer runtime.egressMu.Unlock()
		if runtime.egressAdmissions == nil {
			runtime.egressAdmissions = make(map[uint64]nativeEgressAdmission)
		}
		if existing, exists := runtime.egressAdmissions[req.CGroupID]; exists {
			if existing.Retired || existing.Releasing || existing.Receipt.Binary != req.Binary || existing.Receipt.FloorDigest != req.FloorDigest || existing.Receipt.PolicySHA256 != compiled.PolicySHA256 {
				return nil, fmt.Errorf("cgroup already has a different or retired native egress admission")
			}
			if err := installer.VerifyWorkloadPolicy(existing.Receipt); err != nil {
				return nil, fmt.Errorf("exact pre-armed workload policy readback failed: %w", err)
			}
			if err := runtime.persistEgressAdmissionsLocked(); err != nil {
				return nil, fmt.Errorf("persist exact pre-armed egress receipt: %w", err)
			}
			return existing.Receipt, nil
		}
		receipt, err := installer.InstallWorkloadPolicy(req.Binary, compiled.PolicySHA256, req.FloorDigest, req.CGroupID, compiled.Allowed)
		if err != nil {
			return nil, fmt.Errorf("pre-arm exact workload egress policy: %w", err)
		}
		if !receipt.Verified() || receipt.Binary != req.Binary || receipt.FloorDigest != req.FloorDigest || receipt.PolicySHA256 != compiled.PolicySHA256 || receipt.CGroupID != req.CGroupID {
			return nil, fmt.Errorf("egress backend returned a mismatched or unverified workload policy receipt")
		}
		runtime.egressAdmissions[req.CGroupID] = nativeEgressAdmission{Receipt: receipt, Scope: expectedScope, BootID: runtime.egressBootID}
		if err := runtime.persistEgressAdmissionsLocked(); err != nil {
			return nil, fmt.Errorf("persist pre-armed egress receipt before launch: %w", err)
		}
		return receipt, nil
	})
	server.RegisterHandler("native.egress.release", func(ctx context.Context, raw json.RawMessage) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		installer, supportsNativePolicy := guard.(nativeEgressPolicyInstaller)
		if runtime == nil || runtime.egressAdmissionPath == "" || !supportsNativePolicy {
			return nil, fmt.Errorf("native egress admission dependencies unavailable")
		}
		var receipt egressguard.WorkloadPolicyReceipt
		if err := decodeBehaviorRequest(raw, &receipt); err != nil {
			return nil, err
		}
		if !receipt.Verified() {
			return nil, fmt.Errorf("verified native egress receipt required")
		}
		runtime.egressMu.Lock()
		defer runtime.egressMu.Unlock()
		admission, ok := runtime.egressAdmissions[receipt.CGroupID]
		if !ok || admission.Receipt != receipt {
			return nil, fmt.Errorf("exact native egress admission receipt not found")
		}
		if admission.Retired {
			return map[string]any{"retired": true, "receipt": receipt}, nil
		}
		admission.Releasing = true
		runtime.egressAdmissions[receipt.CGroupID] = admission
		if err := runtime.persistEgressAdmissionsLocked(); err != nil {
			return nil, fmt.Errorf("persist pending egress release before kernel removal: %w", err)
		}
		if err := installer.RemoveWorkloadPolicy(receipt); err != nil {
			return nil, fmt.Errorf("remove empty-cgroup workload egress policy: %w", err)
		}
		admission.Releasing = false
		admission.Retired = true
		runtime.egressAdmissions[receipt.CGroupID] = admission
		if err := runtime.persistEgressAdmissionsLocked(); err != nil {
			return nil, fmt.Errorf("persist completed egress release: %w", err)
		}
		return map[string]any{"retired": true, "receipt": receipt}, nil
	})
}

func (r *nativeReleaseRuntime) verifyNativeEgressAdmissionLocked(req nativeLaunchAdmissionRequest) (nativeEgressAdmission, error) {
	if req.EgressPolicy == nil {
		return nativeEgressAdmission{}, nil
	}
	receipt := *req.EgressPolicy
	if !receipt.Verified() {
		return nativeEgressAdmission{}, fmt.Errorf("verified egress policy receipt required")
	}
	m := req.Manifest.Manifest
	a := req.Binding.Approval
	if receipt.CGroupID != a.Process.CgroupID || receipt.FloorDigest != a.FloorDigest || receipt.PolicySHA256 != m.EgressPolicySHA256 {
		return nativeEgressAdmission{}, fmt.Errorf("egress receipt does not bind manifest, floor and process cgroup")
	}
	want := egresspolicy.WorkloadScope{Organization: m.Scope.Organization, Tenant: m.Scope.Tenant, Application: m.Scope.Application, DeploymentDigest: m.DeploymentDigest, Generation: m.Generation, Role: m.Role}
	admission, ok := r.egressAdmissions[receipt.CGroupID]
	if !ok || admission.Retired || admission.Releasing || admission.Receipt != receipt || admission.Scope != want {
		return nativeEgressAdmission{}, fmt.Errorf("pre-armed egress admission is missing, retired or scoped to another workload")
	}
	manifestHash := workloadidentity.Hash(req.Manifest)
	if admission.ManifestHash != "" && (admission.ManifestHash != manifestHash || admission.Process != a.Process) {
		return nativeEgressAdmission{}, fmt.Errorf("cgroup egress admission already bound to another process lifetime")
	}
	return admission, nil
}

func (r *nativeReleaseRuntime) commitNativeEgressAdmissionLocked(req nativeLaunchAdmissionRequest) error {
	if req.EgressPolicy == nil {
		return nil
	}
	receipt := *req.EgressPolicy
	admission, ok := r.egressAdmissions[receipt.CGroupID]
	if !ok || admission.Receipt != receipt || admission.Retired || admission.Releasing {
		return fmt.Errorf("native egress admission changed before identity commit")
	}
	admission.ManifestHash = workloadidentity.Hash(req.Manifest)
	admission.Process = req.Binding.Approval.Process
	r.egressAdmissions[receipt.CGroupID] = admission
	if err := r.persistEgressAdmissionsLocked(); err != nil {
		return fmt.Errorf("persist workload binding in egress receipt ledger: %w", err)
	}
	return nil
}

// Measurement is produced by this daemon's real task source, not caller JSON.
// A parked helper must continue bounded syscalls while the source is armed.
func (r *nativeReleaseRuntime) observeLaunchBinding(ctx context.Context, a secretrelease.ConfinementBindingApproval) error {
	if r == nil || r.observer == nil || nilNativeDependency(r.probe) || r.workloads == nil {
		return fmt.Errorf("native launch observation dependencies unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pin, err := r.observer.Pin(a.Process.PID, a.Binding.UID)
	if err != nil {
		return err
	}
	defer pin.Close()
	watch, err := r.probe.Arm(ctx, a.Process.PID, pin.Peer().PinnedAtBootNS)
	if err != nil {
		return err
	}
	defer watch.Close()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		measurement, err := watch.Sample(ctx)
		if err != nil && !errors.Is(err, taskprobe.ErrPending) {
			return err
		}
		if err == nil {
			now, clockErr := runtimecontext.BootNS()
			snapshot, pinErr := pin.Snapshot()
			if clockErr != nil || pinErr != nil || r.probe.Check() != nil || r.probe.BootID() != a.Binding.BootID || measurement.PID != a.Process.PID || measurement.UID != a.Binding.UID || measurement.CgroupID != a.Process.CgroupID || measurement.StartBootNS != a.Process.StartBootNS || measurement.StartBootNS == 0 || measurement.StartBootNS > measurement.EventBootNS || measurement.EventBootNS <= pin.Peer().PinnedAtBootNS || measurement.EventBootNS > now || now-measurement.EventBootNS > uint64(5*time.Second) || snapshot.StartTicks != a.StartTicks || snapshot.CgroupID != a.Process.CgroupID {
				return fmt.Errorf("launch approval differs from fresh native process measurement")
			}
			event := model.NewEvent("ebpf.task_probe", model.SeverityInfo)
			event.PID, event.UID, event.CGroupID = measurement.PID, measurement.UID, measurement.CgroupID
			event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: a.Binding.BootID, StartBootNS: measurement.StartBootNS, EventBootNS: measurement.EventBootNS}
			r.workloads.ObserveAndEnrich(&event)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func registerNativeLaunchAdmissionAPI(server *localapi.Server, runtime *nativeReleaseRuntime) {
	if provider, err := nativeMeasuredProvider(runtime); err == nil && runtime.workloads != nil {
		provider.SetNativeAdmissionCommitCheck(runtime.workloads.NativeAdmissionCommitted)
	}
	server.RegisterHandler("native.confinement.bindings", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if err := decodeBehaviorRequest(raw, &struct{}{}); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		provider, err := nativeMeasuredProvider(runtime)
		if err != nil {
			return nil, err
		}
		if runtime.workloads == nil {
			return nil, fmt.Errorf("native workload registry unavailable")
		}
		return provider.BindingStateContext(ctx)
	})
	server.RegisterHandler("native.confinement.admit", func(ctx context.Context, raw json.RawMessage) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		provider, err := nativeMeasuredProvider(runtime)
		if err != nil {
			return nil, err
		}
		if runtime.workloads == nil {
			return nil, fmt.Errorf("native workload registry unavailable")
		}
		var req nativeLaunchAdmissionRequest
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if err := validateNativeLaunchManifest(req); err != nil {
			return nil, err
		}
		if err := runtime.workloads.ValidateIntent(ctx, req.Manifest); err != nil {
			return nil, err
		}
		if err := runtime.observeLaunchBinding(ctx, req.Binding.Approval); err != nil {
			return nil, err
		}
		if req.EgressPolicy != nil {
			runtime.egressMu.Lock()
			defer runtime.egressMu.Unlock()
		}
		if _, err := runtime.verifyNativeEgressAdmissionLocked(req); err != nil {
			return nil, err
		}
		bindingDigest := secretrelease.ConfinementBindingDigest(req.Binding)
		pending, err := runtime.workloads.PrepareNativeAdmission(req.Manifest, bindingDigest)
		if err != nil {
			return nil, err
		}
		applyErr := provider.ApplyBindingForNativeAdmission(ctx, req.Binding, pending.TransactionID)
		if err := provider.VerifyAdmissionBindingContext(ctx, req.Binding, pending.TransactionID); err != nil {
			if applyErr != nil {
				return nil, fmt.Errorf("native binding write failed and exact durable readback is absent: %w", applyErr)
			}
			return nil, err
		}
		if err := runtime.commitNativeEgressAdmissionLocked(req); err != nil {
			return nil, fmt.Errorf("native confinement binding persisted; egress workload binding remains recoverable: %w", err)
		}
		if _, err := runtime.workloads.CommitNativeAdmission(req.Manifest, pending.TransactionID, bindingDigest); err != nil {
			return nil, fmt.Errorf("native binding persisted; workload identity remains hidden pending registry commit: %w", err)
		}
		return provider.BindingStateContext(ctx)
	})
	server.RegisterHandler("native.confinement.retire", func(ctx context.Context, raw json.RawMessage) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		provider, err := nativeMeasuredProvider(runtime)
		if err != nil {
			return nil, err
		}
		var req secretrelease.SignedConfinementRetirement
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if err := provider.RetireBinding(ctx, req); err != nil {
			return nil, err
		}
		return provider.BindingStateContext(ctx)
	})
}
