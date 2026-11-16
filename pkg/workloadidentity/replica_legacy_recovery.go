package workloadidentity

import (
	"context"
	"fmt"
	"time"
)

// Recovery never changes the original withdrawal witness or reinterprets the
// original mode's expired CAS. A distinct current signature approves a new head.
func validateLegacyReplicaRecovery(f LegacyReplicaModeFenceV2, policy ReplicaTrustPolicy, at time.Time) error {
	if f.Recovery == nil || f.RecoveryAppliedAt == nil || f.RecoveryAppliedAt.IsZero() || f.RecoveryAppliedAt.Before(f.AppliedAt) || f.RecoveryAppliedAt.After(at) {
		return fmt.Errorf("retained reviewed recovery and acceptance time required")
	}
	digest, err := ReplicaModeTransitionEnvelopeDigestV2(f.Transition)
	if err != nil {
		return err
	}
	p := f.Recovery.Payload
	original := f.Transition.Payload
	if p.Target != original.Target || p.RoleEpoch != original.RoleEpoch || p.PriorTransitionDigest != digest || p.LegacyHash != f.Legacy.Hash || p.WithdrawalDigest != legacyReplicaWithdrawalDigest(f) || p.Fence.StoreInstance != original.Fence.StoreInstance {
		return fmt.Errorf("reviewed recovery differs from original withdrawal lineage")
	}
	if err := VerifyReplicaModeTransitionV2(f.Transition, policy, f.AppliedAt); err != nil {
		return err
	}
	if err := VerifyReplicaModeRecoveryV2(*f.Recovery, policy, *f.RecoveryAppliedAt); err != nil {
		return err
	}
	return VerifyReplicaModeRecoveryV2(*f.Recovery, policy, at)
}

// StageReplicaMigrationRecovery durably retains an independently reviewed new
// ledger head for a withdrawn, never-committed migration. It grants no identity
// or operation permission. CommitReplicaMigration must still join both owners.
func (r *Registry) StageReplicaMigrationRecovery(ctx context.Context, recovery SignedReplicaModeRecoveryV2, ledger *ReplicaStore) (LegacyReplicaModeFenceV2, error) {
	if r == nil || ctx == nil || ledger == nil {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("actual migration owners and context required")
	}
	if err := validateReplicaModeRecoveryV2(recovery.Payload, recovery.Payload.IssuedAt); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if !replicaProtocolText(recovery.Signer, 128) || len(recovery.Signature) != 88 {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("bounded recovery signer/signature required")
	}
	if _, err := replicaProtocolSignature(recovery.Signature); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	raw, err := replicaProtocolMarshalSigned(recovery)
	if err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	recovery, err = DecodeReplicaModeRecoveryV2(raw)
	if err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return LegacyReplicaModeFenceV2{}, err
		}
		if r.mu.TryLock() {
			break
		}
		select {
		case <-ctx.Done():
			return LegacyReplicaModeFenceV2{}, ctx.Err()
		case <-tick.C:
		}
	}
	defer r.mu.Unlock()
	defer r.publishNativeHealthLocked()
	if r.closed || r.nativeStopping.Load() || r.stateErr != nil || r.cfg.ReplicaTrust == nil || r.replicaCustody == nil {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("protected migration owner unavailable")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if err := ledger.lock(ctx); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	defer ledger.mu.Unlock()
	if err := ledger.usable(); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	p := recovery.Payload
	if p.Target.NodeID != r.cfg.NodeID || p.Target.BootID != r.cfg.BootID || p.Target.NodeID != ledger.cfg.NodeID || p.Target.BootID != ledger.cfg.BootID {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("recovery target differs from actual owners")
	}
	key := p.Target.Scope.key()
	f, exists := r.state.ReplicaModes[key]
	if !exists || f.State != "legacy_withdrawn" || f.LedgerCommitDigest != "" {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("only a never-committed pending withdrawal can be recovered")
	}
	if _, exists := replicaMigrationForTarget(ledger.view, p.Target); exists {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("ledger already committed: complete exact original transaction")
	}
	if p.Fence.StoreInstance != ledger.state.Instance || p.Fence.ExpectedRevision != ledger.state.Revision || p.Fence.ExpectedHash != ledger.state.Hash {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("reviewed recovery head differs from actual ledger")
	}
	actual, err := r.legacyRoleSnapshotLocked(ctx, p.Target.Scope)
	if err != nil || actual.Hash != f.Legacy.Hash {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("original withdrawal no longer covers actual legacy ownership")
	}
	at := ledger.observedAt
	candidate := cloneLegacyReplicaFence(f)
	candidate.Recovery = &recovery
	candidate.RecoveryAppliedAt = &at
	if err := validateLegacyReplicaRecovery(candidate, *r.cfg.ReplicaTrust, at); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if err := validateLegacyReplicaRecovery(candidate, ledger.cfg.Policy, at); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if replicaMigrationEqual(f.Recovery, &recovery) {
		return cloneLegacyReplicaFence(f), nil
	}
	if r.state.Revision == ^uint64(0) {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("legacy revision exhausted")
	}
	next := r.state
	next.Revision++
	next.ReplicaModes = cloneLegacyReplicaFences(r.state.ReplicaModes)
	next.ReplicaModes[key] = candidate
	next.Hash = stateHash(next)
	if err := ctx.Err(); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if err := r.save(next); err != nil {
		r.stateErr = err
		return LegacyReplicaModeFenceV2{}, err
	}
	r.state = next
	return cloneLegacyReplicaFence(candidate), ctx.Err()
}
