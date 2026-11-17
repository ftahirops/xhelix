package workloadidentity

import (
	"context"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// ObserveAndEnrichBehavior extends trusted process attribution to authenticated
// native replica lifetimes. It preserves the legacy manifest path and only
// falls back to replica resolution after the legacy registry reports unbound.
// Kernel observation grants process scope; request/job/module context remains
// unsupported here and must come from a separately authenticated runtime join.
func (r *Registry) ObserveAndEnrichBehavior(ctx context.Context, e *model.Event) {
	if e == nil {
		return
	}
	delete(e.Tags, "replica_binding_id")
	delete(e.Tags, "replica_role_epoch")
	priorExclusion, priorLearnable := e.Tags["learning_exclusion"], e.Tags["learnable"]
	r.ObserveAndEnrich(e)
	if e.Workload != nil || e.Tags["workload_identity_status"] != "unbound" {
		return
	}
	if e.Execution != nil && e.Execution.Authenticated {
		e.Tags["workload_identity_status"] = "replica_runtime_context_unsupported"
		e.Tags["learning_exclusion"] = "native replica request/job attribution is not implemented"
		e.Tags["learnable"] = "false"
		return
	}
	if ctx == nil {
		e.Tags["workload_identity_status"] = "replica_identity_unavailable"
		e.Tags["learning_exclusion"] = "workload identity: replica event context unavailable"
		e.Tags["learnable"] = "false"
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	err := r.WithObservedReplicaEvent(lookupCtx, *e, func(callbackCtx context.Context, observed ObservedReplicaProcess) error {
		if err := callbackCtx.Err(); err != nil {
			return err
		}
		workload := nativeReplicaWorkload(observed)
		e.Workload = workload
		if err := model.AssessAttribution(*e).CheckLearning(); err != nil {
			e.Workload = nil
			return err
		}
		applyContext(e)
		e.Tags["app_identity_source"] = "native_replica_intent"
		e.Tags["workload_identity_status"] = "authenticated_replica_process"
		e.Tags["replica_binding_id"] = workload.NativeReplica.BindingID
		e.Tags["replica_role_epoch"] = fmt.Sprint(workload.NativeReplica.RoleEpoch)
		delete(e.Tags, "workload_manifest_hash")
		return callbackCtx.Err()
	})
	if err != nil {
		e.Workload = nil
		e.Tags["workload_identity_status"] = "replica_identity_unavailable"
		e.Tags["learning_exclusion"] = "workload identity: native replica binding unavailable"
		e.Tags["learnable"] = "false"
		delete(e.Tags, "baseline_known")
		return
	}
	if e.Tags["learning_exclusion"] == "workload identity: unbound" {
		if priorExclusion == "" {
			delete(e.Tags, "learning_exclusion")
		} else {
			e.Tags["learning_exclusion"] = priorExclusion
		}
	}
	if e.Tags["learnable"] == "false" {
		if priorLearnable == "" {
			delete(e.Tags, "learnable")
		} else {
			e.Tags["learnable"] = priorLearnable
		}
	}
}

func nativeReplicaWorkload(observed ObservedReplicaProcess) *model.WorkloadContext {
	b := observed.Binding.Payload
	scope := b.Target.Scope
	identity := &model.NativeReplicaIdentity{
		Version: 2, NodeID: observed.NodeID, BootID: observed.BootID,
		Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application,
		Role: scope.Role, DeploymentDigest: b.DeploymentDigest, Generation: b.Generation,
		RoleEpoch: b.RoleEpoch, BindingID: b.BindingID,
		GenerationApprovalDigest: HashGenerationApprovalV2(observed.Generation),
		LifetimeAdmissionDigest:  HashLifetimeBindingV2(observed.Binding),
		LeaseDigest:              HashReplicaAuthorizationLeaseV3(observed.Lease),
		MigrationDigest:          observed.MigrationDigest,
		RoleLeaseDigest:          observed.RoleLeaseDigest,
		LedgerInstance:           observed.LedgerInstance,
		LedgerRevision:           observed.LedgerRevision,
		RegistryRevision:         observed.RegistryRevision,
		PID:                      observed.Observation.PID,
		UID:                      observed.Observation.UID,
		CGroupID:                 observed.Observation.CgroupID,
		ProcessStartBootNS:       observed.Observation.StartBootNS,
		EventBootNS:              observed.Observation.EventBootNS,
		ValidatedAtBootNS:        observed.ValidatedAtBootNS,
	}
	return &model.WorkloadContext{
		Authenticated: true, Organization: scope.Organization, Tenant: scope.Tenant,
		Application: scope.Application, DeploymentDigest: b.DeploymentDigest,
		Generation: b.Generation, Role: scope.Role, BindingRole: scope.Role,
		Signer: observed.Binding.Signer, NativeReplica: identity,
	}
}
