package workloadidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrLegacyReplicaModeWithdrawn = errors.New("legacy workload authority withdrawn for replica migration")

// Caller holds registry read/write custody. Only the atomic fault latch is
// mutated on a read path; temporary repair cannot silently restore eligibility.
func (r *Registry) checkReplicaCustodyLocked() error {
	if r.replicaCustodyLost.Load() {
		return fmt.Errorf("replica migration custody lost")
	}
	if r.replicaCustody != nil {
		if err := r.replicaCustody.check(); err != nil {
			r.replicaCustodyLost.Store(true)
			return err
		}
	}
	return nil
}

// This is a durable withdrawal/pending record, never a replica activation proof.
// Completing a joined replica/native transaction requires the matching ledger
// commit and real kernel/origin admission, neither supplied by this record.
type LegacyReplicaModeFenceV2 struct {
	Version            int                           `json:"version"`
	State              string                        `json:"state"`
	Transition         SignedReplicaModeTransitionV2 `json:"transition"`
	Legacy             LegacyRoleSnapshotV2          `json:"legacy"`
	AppliedAt          time.Time                     `json:"applied_at"`
	AppliedBootNS      uint64                        `json:"applied_boot_ns"`
	LedgerCommitDigest string                        `json:"ledger_commit_digest,omitempty"`
	Recovery           *SignedReplicaModeRecoveryV2  `json:"recovery,omitempty"`
	RecoveryAppliedAt  *time.Time                    `json:"recovery_applied_at,omitempty"`
}

// Immutable withdrawal witness: phase/commit acknowledgement may change later
// without changing the already durable, independently reviewed withdrawal facts.
func legacyReplicaWithdrawalDigest(f LegacyReplicaModeFenceV2) string {
	raw, _ := json.Marshal(struct {
		Version       int
		Transition    SignedReplicaModeTransitionV2
		Legacy        LegacyRoleSnapshotV2
		AppliedAt     time.Time
		AppliedBootNS uint64
	}{f.Version, f.Transition, f.Legacy, f.AppliedAt, f.AppliedBootNS})
	h := sha256.Sum256(append([]byte("xhelix.workload.legacy-withdrawal-witness.v2\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// The only application minting boundary for a ledger migration proof. Caller
// owns both actual registry/ledger locks in that order; no JSON activation flag
// or supplied legacy owner list is accepted as proof of durable withdrawal.
func (r *Registry) replicaMigrationProofLocked(ctx context.Context, s SignedReplicaModeTransitionV2, ledger *ReplicaStore) (replicaMigrationProof, error) {
	if r == nil || ctx == nil || ledger == nil || r.closed || r.nativeStopping.Load() || r.stateErr != nil || r.state.Version != 2 || r.replicaCustody == nil || r.cfg.ReplicaTrust == nil {
		return replicaMigrationProof{}, fmt.Errorf("actual protected legacy withdrawal required")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return replicaMigrationProof{}, err
	}
	if err := replicaProtocolDecoded(s.Payload, s.Signer, s.Signature); err != nil {
		return replicaMigrationProof{}, err
	}
	f, exists := r.state.ReplicaModes[s.Payload.Target.Scope.key()]
	if !exists || (f.State != "legacy_withdrawn" && f.State != "replica_committed") {
		return replicaMigrationProof{}, fmt.Errorf("retained legacy withdrawal missing")
	}
	a, _ := json.Marshal(s)
	b, _ := json.Marshal(f.Transition)
	if !bytes.Equal(a, b) || s.Payload.Target.NodeID != ledger.cfg.NodeID || s.Payload.Target.BootID != ledger.cfg.BootID || s.Payload.Fence.StoreInstance != ledger.state.Instance {
		return replicaMigrationProof{}, fmt.Errorf("migration proof is not affine to actual ledger/fence")
	}
	actual, err := r.legacyRoleSnapshotLocked(ctx, s.Payload.Target.Scope)
	if err != nil || actual.Hash != f.Legacy.Hash {
		return replicaMigrationProof{}, fmt.Errorf("withdrawal no longer covers actual legacy scope")
	}
	return replicaMigrationProof{registry: r, store: ledger, transition: f.Transition, legacy: actual, withdrawalDigest: legacyReplicaWithdrawalDigest(f)}, nil
}

// CommitReplicaMigration joins an already durable legacy withdrawal to its
// exact ledger record, then persists the matching legacy-side acknowledgement.
// It establishes namespace lineage only. Kernel identity, generation policy,
// origin, current leases, incidents and native resource authority are separate.
func (r *Registry) CommitReplicaMigration(ctx context.Context, s SignedReplicaModeTransitionV2, ledger *ReplicaStore) (LegacyReplicaModeFenceV2, error) {
	if r == nil || ctx == nil || ledger == nil {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("actual migration owners and context required")
	}
	if err := replicaProtocolDecoded(s.Payload, s.Signer, s.Signature); err != nil {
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
	if err := ledger.lock(ctx); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	defer ledger.mu.Unlock()
	proof, err := r.replicaMigrationProofLocked(ctx, s, ledger)
	if err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	digest, err := ledger.applyMigrationLocked(proof)
	if err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	key := s.Payload.Target.Scope.key()
	f := r.state.ReplicaModes[key]
	if f.State == "replica_committed" {
		if f.LedgerCommitDigest != digest {
			return LegacyReplicaModeFenceV2{}, fmt.Errorf("migration commit halves disagree")
		}
		return cloneLegacyReplicaFence(f), nil
	}
	if err := ctx.Err(); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if r.state.Revision == ^uint64(0) {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("legacy revision exhausted")
	}
	f.State = "replica_committed"
	f.LedgerCommitDigest = digest
	next := r.state
	next.Revision++
	next.ReplicaModes = cloneLegacyReplicaFences(r.state.ReplicaModes)
	next.ReplicaModes[key] = f
	next.Hash = stateHash(next)
	if err := r.save(next); err != nil {
		r.stateErr = err
		return LegacyReplicaModeFenceV2{}, err
	}
	r.state = next
	return cloneLegacyReplicaFence(f), ctx.Err()
}

func cloneLegacyReplicaFence(f LegacyReplicaModeFenceV2) LegacyReplicaModeFenceV2 {
	if f.Recovery != nil {
		v := *f.Recovery
		f.Recovery = &v
	}
	if f.RecoveryAppliedAt != nil {
		v := *f.RecoveryAppliedAt
		f.RecoveryAppliedAt = &v
	}
	if f.Legacy.CurrentIntent != nil {
		e := cloneEntry(*f.Legacy.CurrentIntent)
		f.Legacy.CurrentIntent = &e
	}
	f.Legacy.OwnedLifetimes = append([]LegacyOwnedLifetime{}, f.Legacy.OwnedLifetimes...)
	return f
}
func cloneLegacyReplicaFences(src map[string]LegacyReplicaModeFenceV2) map[string]LegacyReplicaModeFenceV2 {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]LegacyReplicaModeFenceV2, len(src))
	for key, f := range src {
		out[key] = cloneLegacyReplicaFence(f)
	}
	return out
}
func (r *Registry) legacyReplicaFencedLocked(scope Scope) bool {
	if _, ok := r.state.ReplicaModes[scope.key()]; ok {
		return true
	}
	if scope.Role != "" {
		return false
	}
	// An unpartitioned alias cannot select a migrated role by changing its
	// reported Role string, generation, boot or action.
	for _, f := range r.state.ReplicaModes {
		s := f.Legacy.Target.Scope
		if s.Organization == scope.Organization && s.Tenant == scope.Tenant && s.Application == scope.Application {
			return true
		}
	}
	return false
}

// StageReplicaMigration withdraws V1 authority under the actual registry's
// lifetime writer custody. It does not publish a usable V2 identity mode.
// No callback/readiness assertion or caller-supplied legacy snapshot is accepted.
func (r *Registry) StageReplicaMigration(ctx context.Context, s SignedReplicaModeTransitionV2, ledger *ReplicaStore) (LegacyReplicaModeFenceV2, error) {
	if r == nil || ctx == nil || ledger == nil || r.cfg.ReplicaTrust == nil || r.replicaCustody == nil {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("protected registry, replica ledger and migration trust required")
	}
	// Bound typed caller data before JSON allocation. Decoding below separately
	// enforces canonical unambiguous envelope syntax.
	if err := replicaProtocolDecoded(s.Payload, s.Signer, s.Signature); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	s, err = DecodeReplicaModeTransitionV2(raw)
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
	if r.closed || r.nativeStopping.Load() || r.stateErr != nil {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("legacy migration registry unavailable")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		r.stateErr = err
		return LegacyReplicaModeFenceV2{}, err
	}
	if err := ledger.lock(ctx); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	defer ledger.mu.Unlock()
	if err := ledger.usable(); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	at := ledger.observedAt
	if err := VerifyReplicaModeTransitionV2(s, *r.cfg.ReplicaTrust, at); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if err := VerifyReplicaModeTransitionV2(s, ledger.cfg.Policy, at); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	p := s.Payload
	if p.Target.NodeID != r.cfg.NodeID || p.Target.BootID != r.cfg.BootID || ledger.cfg.NodeID != r.cfg.NodeID || ledger.cfg.BootID != r.cfg.BootID {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("migration target mismatch")
	}
	if p.Fence.StoreInstance != ledger.state.Instance {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("migration belongs to another actual ledger instance")
	}
	if prior, exists := r.state.ReplicaModes[p.Target.Scope.key()]; exists {
		a, _ := json.Marshal(prior.Transition)
		b, _ := json.Marshal(s)
		if bytes.Equal(a, b) {
			return cloneLegacyReplicaFence(prior), nil
		}
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("pending migration requires exact reviewed recovery")
	}
	if p.Fence.StoreInstance != ledger.state.Instance || p.Fence.ExpectedRevision != ledger.state.Revision || p.Fence.ExpectedHash != ledger.state.Hash {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("replica migration ledger head changed")
	}
	snapshot, err := r.legacyRoleSnapshotLocked(ctx, p.Target.Scope)
	if err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if snapshot.Hash != p.LegacyHash {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("legacy role review no longer matches actual ownership and generation")
	}
	boot, err := r.bootNow()
	if err != nil || boot == 0 {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("legacy migration boot clock unavailable")
	}
	if len(r.state.ReplicaModes) >= maxScopes || r.state.Revision == ^uint64(0) {
		return LegacyReplicaModeFenceV2{}, fmt.Errorf("legacy migration capacity exhausted")
	}
	fence := LegacyReplicaModeFenceV2{Version: 2, State: "legacy_withdrawn", Transition: s, Legacy: snapshot, AppliedAt: at, AppliedBootNS: boot}
	next := r.state
	next.Version = 2
	next.Revision++
	next.ReplicaModes = cloneLegacyReplicaFences(r.state.ReplicaModes)
	if next.ReplicaModes == nil {
		next.ReplicaModes = map[string]LegacyReplicaModeFenceV2{}
	}
	next.ReplicaModes[p.Target.Scope.key()] = fence
	next.Hash = stateHash(next)
	if err := ctx.Err(); err != nil {
		return LegacyReplicaModeFenceV2{}, err
	}
	if err := r.save(next); err != nil {
		r.stateErr = err
		return LegacyReplicaModeFenceV2{}, err
	}
	r.state = next
	return cloneLegacyReplicaFence(fence), ctx.Err()
}

func (r *Registry) validateLegacyReplicaFences(s diskState, raw []byte) error {
	if s.Version == 1 {
		if len(s.ReplicaModes) != 0 || r.replicaCustody != nil && r.replicaCustody.initialized {
			return fmt.Errorf("legacy schema cannot erase replica withdrawal fence")
		}
		return nil
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(raw, canonical) || len(s.ReplicaModes) == 0 || len(s.ReplicaModes) > maxScopes || r.cfg.ReplicaTrust == nil || r.replicaCustody == nil || !r.replicaCustody.initialized {
		return fmt.Errorf("canonical protected replica mode checkpoint and trust required")
	}
	view := &Registry{cfg: r.cfg, state: s}
	for key, f := range s.ReplicaModes {
		if f.Version != 2 || (f.State != "legacy_withdrawn" && f.State != "replica_committed") || (f.State == "replica_committed" && !replicaProtocolHex(f.LedgerCommitDigest)) || (f.State == "legacy_withdrawn" && f.LedgerCommitDigest != "") || key != f.Legacy.Target.Scope.key() || f.AppliedAt.IsZero() || f.AppliedAt.After(r.now().UTC()) || f.AppliedBootNS == 0 || f.Transition.Payload.Target != f.Legacy.Target || f.Legacy.Target.NodeID != r.cfg.NodeID || f.Legacy.Target.BootID != r.cfg.BootID || f.Legacy.Hash != legacyRoleSnapshotHash(f.Legacy) || f.Legacy.Hash != f.Transition.Payload.LegacyHash {
			return fmt.Errorf("invalid retained legacy withdrawal")
		}
		if err := VerifyReplicaModeTransitionV2(f.Transition, *r.cfg.ReplicaTrust, f.AppliedAt); err != nil {
			return err
		}
		if f.Recovery != nil || f.RecoveryAppliedAt != nil {
			if f.RecoveryAppliedAt == nil || f.RecoveryAppliedAt.After(r.now().UTC()) {
				return fmt.Errorf("invalid retained recovery time")
			}
			if err := validateLegacyReplicaRecovery(f, *r.cfg.ReplicaTrust, *f.RecoveryAppliedAt); err != nil {
				return err
			}
		}
		actual, err := view.legacyRoleSnapshotLocked(context.Background(), f.Legacy.Target.Scope)
		if err != nil || actual.Hash != f.Legacy.Hash {
			return fmt.Errorf("legacy withdrawal ownership snapshot mismatch")
		}
	}
	return nil
}
