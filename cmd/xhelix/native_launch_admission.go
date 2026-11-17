package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type nativeLaunchAdmissionRequest struct {
	Manifest workloadidentity.SignedManifest        `json:"manifest"`
	Binding  secretrelease.SignedConfinementBinding `json:"binding"`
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
