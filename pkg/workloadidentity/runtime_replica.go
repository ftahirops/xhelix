package workloadidentity

import (
	"context"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// RevalidateReplicaRuntimeEvent re-joins a receiver-authenticated V2 report to
// current protected replica authority before pipeline learning. The adapter's
// operation/module claims remain reported telemetry and never kernel evidence.
func (r *Registry) RevalidateReplicaRuntimeEvent(e *model.Event) error {
	if e == nil || e.Execution == nil || !e.Execution.Authenticated || e.Workload == nil || !e.Workload.Authenticated || e.Workload.NativeReplica == nil || e.Workload.ReplicaRuntimeReport == nil {
		return fmt.Errorf("native replica runtime report receipt required")
	}
	x, w, proof := e.Execution, e.Workload, e.Workload.ReplicaRuntimeReport
	if proof.Version != 2 || proof.ReportEventBootNS != x.EventBootNS || proof.ReportHash != x.ReportHash || proof.Session != x.Session || proof.ExecutionID != x.ExecutionID || proof.Sequence != x.Sequence || proof.BeginSequence != x.BeginSequence {
		return fmt.Errorf("native replica runtime report receipt mismatch")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	identity := w.NativeReplica
	var refreshed *model.NativeReplicaIdentity
	err := r.WithObservedReplicaRuntimeReport(ctx, x.BootID, e.PID, e.UID, ProcessRef{PID: e.PID, StartBootNS: x.ProcessStartBootNS, CgroupID: e.CGroupID}, x.EventBootNS, func(callbackCtx context.Context, observed ObservedReplicaProcess) error {
		current := nativeReplicaWorkload(observed)
		actual := current.NativeReplica
		if current.Signer != w.Signer || actual.NodeID != identity.NodeID || actual.BootID != identity.BootID || actual.Organization != identity.Organization || actual.Tenant != identity.Tenant || actual.Application != identity.Application || actual.Role != identity.Role || actual.DeploymentDigest != identity.DeploymentDigest || actual.Generation != identity.Generation || actual.RoleEpoch != identity.RoleEpoch || actual.BindingID != identity.BindingID || actual.GenerationApprovalDigest != identity.GenerationApprovalDigest || actual.LifetimeAdmissionDigest != identity.LifetimeAdmissionDigest || actual.MigrationDigest != identity.MigrationDigest || actual.LedgerInstance != identity.LedgerInstance || actual.PID != identity.PID || actual.UID != identity.UID || actual.CGroupID != identity.CGroupID || actual.ProcessStartBootNS != identity.ProcessStartBootNS {
			return fmt.Errorf("native replica runtime lifetime or role epoch changed")
		}
		if proof.BindingID != actual.BindingID || proof.RoleEpoch != actual.RoleEpoch || proof.Generation != actual.Generation || proof.GenerationApprovalDigest != actual.GenerationApprovalDigest || proof.LifetimeAdmissionDigest != actual.LifetimeAdmissionDigest {
			return fmt.Errorf("native replica runtime binding claim mismatch")
		}
		if actual.EventBootNS > x.EventBootNS || actual.ValidatedAtBootNS < x.EventBootNS {
			return fmt.Errorf("native replica report is outside the observed process interval")
		}
		if err := callbackCtx.Err(); err != nil {
			return err
		}
		refreshed = actual
		return nil
	})
	if err != nil {
		e.Execution = nil
		e.Workload = nil
		if e.Tags == nil {
			e.Tags = map[string]string{}
		}
		e.Tags["learning_exclusion"] = "native replica runtime identity revalidation failed"
		return err
	}
	w.NativeReplica = refreshed
	return nil
}
