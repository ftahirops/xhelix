package secretrelease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// Invoked only after the actual resolver joins its signed namespace/current
// lease to kernel facts. OriginReference is the signed lease's asserted origin
// digest, not a claim that native confinement verification already succeeded.
func captureReplicaNativeAuditActor(ctx context.Context, id workloadidentity.ObservedReplicaProcess) {
	a := nativeAuditFrom(ctx)
	if a == nil || id.Observation.Ambiguous || id.Observation.UID == 0 || id.Observation.StartBootNS == 0 || id.Observation.EventBootNS == 0 || id.RegistryRevision == 0 || id.MigrationDigest == "" {
		return
	}
	b := id.Binding.Payload
	if id.NodeID != b.Target.NodeID || id.BootID != b.Target.BootID || id.Observation.BootID != id.BootID || id.Observation.ProcessRef != b.Process || id.Observation.UID != b.UID {
		return
	}
	ref, scope := id.Observation.ProcessRef, b.Target.Scope
	a.mu.Lock()
	defer a.mu.Unlock()
	a.record.Actor = NativeAuditActor{PID: ref.PID, UID: id.Observation.UID, Source: "kernel_identity_and_signed_replica_intent_at_request", Process: &ref, KernelEventBootNS: id.Observation.EventBootNS, RegistryRevision: id.RegistryRevision, Scope: &scope, Generation: b.Generation, DeploymentDigest: b.DeploymentDigest, BindingID: b.BindingID, RoleEpoch: b.RoleEpoch, GenerationApprovalDigest: b.GenerationDigest, LifetimeAdmissionDigest: workloadidentity.HashLifetimeBindingV2(id.Binding), OriginReference: id.Lease.Payload.OriginDigest, LedgerInstance: id.LedgerInstance, LedgerRevision: id.LedgerRevision, MigrationDigest: id.MigrationDigest}
	a.event.PID, a.event.UID, a.event.CGroupID = ref.PID, id.Observation.UID, ref.CgroupID
	a.event.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: id.BootID, StartBootNS: ref.StartBootNS, EventBootNS: id.Observation.EventBootNS}
	// Do not fabricate a legacy authenticated WorkloadContext/ManifestHash.
	// The V3 audit actor carries the explicit identity until full model plumbing.
	a.event.Workload = nil
	if a.event.Tags == nil {
		a.event.Tags = map[string]string{}
	}
	a.event.Tags["learnable"] = "false"
	a.event.Tags["learning_exclusion"] = "native replica audit is terminal evidence"
	delete(a.event.Tags, "baseline_known")
}

// requestedReplica records bounded hashes only; the request remains untrusted
// until the engine checks its configured authority and current provider evidence.
func (a *nativeAuditCollector) requestedReplica(s SignedNativeGrantV3) {
	if a == nil {
		return
	}
	g := s.Grant
	a.mu.Lock()
	defer a.mu.Unlock()
	secret := sha256.Sum256([]byte("xhelix.native.requested-secret.v3\x00" + g.SecretID))
	purpose := sha256.Sum256([]byte("xhelix.native.requested-purpose.v3\x00" + g.Purpose))
	a.record.RequestedSecretHash = hex.EncodeToString(secret[:])
	a.record.RequestedPurposeHash = hex.EncodeToString(purpose[:])
	a.record.RequestReference = "untrusted_v3_request_assertion"
	a.candidateAuthorizationID = NativeGrantV3ID(s)
}
