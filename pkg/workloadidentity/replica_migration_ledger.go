package workloadidentity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// A proof is minted by Registry.replicaMigrationProofLocked only after the
// actual protected legacy writer and this ledger are locked together. It is
// private joined lineage, never an application-supplied activation assertion.
type replicaMigrationProof struct {
	registry         *Registry
	store            *ReplicaStore
	transition       SignedReplicaModeTransitionV2
	legacy           LegacyRoleSnapshotV2
	withdrawalDigest string
}

type replicaMigrationRecord struct {
	Version             int                           `json:"version"`
	Transition          SignedReplicaModeTransitionV2 `json:"transition"`
	Legacy              LegacyRoleSnapshotV2          `json:"legacy"`
	WithdrawalDigest    string                        `json:"withdrawal_digest"`
	WithdrawalAppliedAt time.Time                     `json:"withdrawal_applied_at"`
	WithdrawalBootNS    uint64                        `json:"withdrawal_boot_ns"`
	Recovery            *SignedReplicaModeRecoveryV2  `json:"recovery,omitempty"`
	RecoveryAppliedAt   *time.Time                    `json:"recovery_applied_at,omitempty"`
}
type replicaMigrationEntry struct {
	Record replicaMigrationRecord
	Digest string
}

func replicaMigrationEqual(a, b any) bool {
	left, e := json.Marshal(a)
	if e != nil {
		return false
	}
	right, e := json.Marshal(b)
	return e == nil && bytes.Equal(left, right)
}

// SignedMode authenticates the entire canonical legacy snapshot as reviewed
// migration facts. The preserved V1 envelope is historical evidence, never a
// newly interpreted V2 permission or substitute for a fresh process lifetime.
func validateReplicaMigrationSnapshot(snapshot LegacyRoleSnapshotV2, target ReplicaTarget, at time.Time) error {
	if snapshot.Target != target || snapshot.OwnedLifetimes == nil {
		return fmt.Errorf("replica migration canonical target/owners required")
	}
	if e := validateLegacyMigrationSnapshot(snapshot); e != nil {
		return e
	}
	if snapshot.CurrentIntent != nil {
		accepted := snapshot.CurrentIntent.AppliedAt
		_, zone := accepted.Zone()
		if accepted.IsZero() || zone != 0 || accepted.After(at) {
			return fmt.Errorf("legacy historical intent accepted time invalid")
		}
	}
	return nil
}
func validateReplicaMigrationRecord(record replicaMigrationRecord, policy ReplicaTrustPolicy, at time.Time) error {
	if record.Version != 2 || record.WithdrawalAppliedAt.IsZero() || record.WithdrawalAppliedAt.After(at) || record.WithdrawalBootNS == 0 || !replicaStoreHex(record.WithdrawalDigest) {
		return fmt.Errorf("replica migration withdrawal witness invalid")
	}
	if record.Recovery != nil || record.RecoveryAppliedAt != nil {
		witness := record.withdrawalWitness()
		if e := validateLegacyReplicaRecovery(witness, policy, at); e != nil {
			return e
		}
	} else {
		if e := VerifyReplicaModeTransitionV2(record.Transition, policy, at); e != nil {
			return e
		}
		if e := VerifyReplicaModeTransitionV2(record.Transition, policy, record.WithdrawalAppliedAt); e != nil {
			return e
		}
	}
	if e := validateReplicaMigrationSnapshot(record.Legacy, record.Transition.Payload.Target, record.WithdrawalAppliedAt); e != nil {
		return e
	}
	if record.Legacy.Hash != record.Transition.Payload.LegacyHash {
		return fmt.Errorf("replica migration signed scope snapshot mismatch")
	}
	witness := LegacyReplicaModeFenceV2{Version: 2, Transition: record.Transition, Legacy: record.Legacy, AppliedAt: record.WithdrawalAppliedAt, AppliedBootNS: record.WithdrawalBootNS}
	if legacyReplicaWithdrawalDigest(witness) != record.WithdrawalDigest {
		return fmt.Errorf("replica migration withdrawal digest mismatch")
	}
	return nil
}

func replicaMigrationKey(target ReplicaTarget, epoch uint64) string {
	return fmt.Sprintf("%s/%d", replicaTargetKey(target), epoch)
}
func replicaMigrationForTarget(view replicaStoreView, target ReplicaTarget) (replicaMigrationEntry, bool) {
	for _, entry := range view.migrations {
		if entry.Record.Transition.Payload.Target == target {
			return entry, true
		}
	}
	return replicaMigrationEntry{}, false
}
func replicaMigrationGenerationFloor(view replicaStoreView, target ReplicaTarget, epoch, generation uint64) error {
	entry, ok := replicaMigrationForTarget(view, target)
	if !ok {
		return fmt.Errorf("replica namespace migration not committed in intent ledger")
	}
	if epoch < entry.Record.Transition.Payload.RoleEpoch || generation <= entry.Record.Legacy.GenerationHighWater {
		return fmt.Errorf("replica epoch/generation does not exceed legacy withdrawal floor")
	}
	return nil
}

func (r *ReplicaStore) applyMigrationTransition(view *replicaStoreView, raw []byte, at time.Time) error {
	var record replicaMigrationRecord
	if e := replicaStoreDecode(raw, &record); e != nil {
		return e
	}
	if e := validateReplicaMigrationRecord(record, r.cfg.Policy, at); e != nil {
		return e
	}
	mode := record.Transition.Payload
	if e := r.target(mode.Target); e != nil {
		return e
	}
	if e := r.fence(record.effectiveFence()); e != nil {
		return e
	}
	if _, exists := replicaMigrationForTarget(*view, mode.Target); exists {
		return fmt.Errorf("replica namespace migration already retained")
	}
	if len(view.migrations) >= MaxReplicaStoreRoles {
		return fmt.Errorf("replica namespace mode capacity exhausted")
	}
	if role, exists := view.roles[replicaTargetKey(mode.Target)]; exists {
		if role.InitialEpoch != mode.RoleEpoch || role.Current.Payload.RoleEpoch < mode.RoleEpoch {
			return fmt.Errorf("existing role predates migration epoch")
		}
		for _, ref := range role.Current.Payload.AllowedGenerations {
			if ref.Generation <= record.Legacy.GenerationHighWater {
				return fmt.Errorf("existing role generation does not exceed legacy high-water")
			}
		}
	}
	for _, binding := range view.bindings {
		p := binding.Initial.Payload
		if p.Target == mode.Target && binding.Current.Payload.Action == "bind" && (p.RoleEpoch < mode.RoleEpoch || p.Generation <= record.Legacy.GenerationHighWater) {
			return fmt.Errorf("existing binding cannot cross legacy epoch/generation floor")
		}
	}
	if len(view.owners)+len(record.Legacy.OwnedLifetimes) > MaxReplicaStoreBindings {
		return fmt.Errorf("imported lifetime ownership capacity exhausted")
	}
	for _, owner := range record.Legacy.OwnedLifetimes {
		process := ProcessRef{PID: owner.PID, StartBootNS: owner.StartBootNS}
		if _, exists := view.owners[replicaOwnerKey(mode.Target, process)]; exists {
			return fmt.Errorf("legacy imported lifetime overlaps retained replica ownership")
		}
	}
	for _, owner := range record.Legacy.OwnedLifetimes {
		process := ProcessRef{PID: owner.PID, StartBootNS: owner.StartBootNS}
		view.owners[replicaOwnerKey(mode.Target, process)] = "legacy-migration:" + replicaMigrationKey(mode.Target, mode.RoleEpoch)
	}
	chainRecord := ReplicaStoreRecord{Revision: r.state.Revision + 1, PreviousHash: r.state.Hash, Kind: "migration", Payload: raw, AppliedAt: at}
	digest := replicaRecordHash(r.state.Instance, chainRecord)
	view.migrations[replicaMigrationKey(mode.Target, mode.RoleEpoch)] = replicaMigrationEntry{Record: record, Digest: digest}
	return nil
}

// applyMigrationLocked never publishes native eligibility. The caller holds
// proof.registry.mu and r.mu continuously from actual proof minting through
// the later legacy phase-three acknowledgement. Missing/mismatched halves are
// still pending; the common native/SDK fence must independently join them.
func (r *ReplicaStore) applyMigrationLocked(proof replicaMigrationProof) (string, error) {
	if r == nil || proof.registry == nil || proof.store != r {
		return "", fmt.Errorf("actual joined legacy/ledger proof required")
	}
	legacy := proof.registry
	if legacy.closed || legacy.nativeStopping.Load() || legacy.stateErr != nil || legacy.state.Version != 2 || legacy.cfg.NodeID != r.cfg.NodeID || legacy.cfg.BootID != r.cfg.BootID || legacy.cfg.ReplicaTrust == nil {
		return "", fmt.Errorf("legacy withdrawal lineage unavailable")
	}
	if e := legacy.checkReplicaCustodyLocked(); e != nil {
		return "", e
	}
	if e := r.usable(); e != nil {
		return "", e
	}
	actual, exists := legacy.state.ReplicaModes[proof.transition.Payload.Target.Scope.key()]
	if !exists || actual.Version != 2 || !replicaMigrationEqual(actual.Transition, proof.transition) || !replicaMigrationEqual(actual.Legacy, proof.legacy) || legacyReplicaWithdrawalDigest(actual) != proof.withdrawalDigest {
		return "", fmt.Errorf("migration proof differs from actual durable withdrawal")
	}
	record := replicaMigrationRecord{Version: 2, Transition: actual.Transition, Legacy: proof.legacy, WithdrawalDigest: proof.withdrawalDigest, WithdrawalAppliedAt: actual.AppliedAt, WithdrawalBootNS: actual.AppliedBootNS, Recovery: actual.Recovery, RecoveryAppliedAt: actual.RecoveryAppliedAt}
	raw, e := json.Marshal(record)
	if e != nil || len(raw) > 4<<20 {
		return "", fmt.Errorf("replica migration record exceeds bounded budget")
	}
	if prior, exists := replicaMigrationForTarget(r.view, record.Transition.Payload.Target); exists {
		if replicaMigrationEqual(prior.Record, record) {
			return prior.Digest, nil
		}
		return "", fmt.Errorf("different migration cannot replace retained namespace")
	}
	at := r.observedAt
	if record.Recovery != nil || record.RecoveryAppliedAt != nil {
		if e = validateLegacyReplicaRecovery(actual, *legacy.cfg.ReplicaTrust, at); e != nil {
			return "", e
		}
	} else if e = VerifyReplicaModeTransitionV2(record.Transition, *legacy.cfg.ReplicaTrust, at); e != nil {
		return "", e
	}
	if len(r.state.Records) >= MaxReplicaStoreRecords || r.state.Revision == ^uint64(0) {
		return "", fmt.Errorf("replica migration history capacity exhausted")
	}
	view := r.view.clone()
	if e = r.applyMigrationTransition(&view, raw, at); e != nil {
		return "", e
	}
	chainRecord := ReplicaStoreRecord{Revision: r.state.Revision + 1, PreviousHash: r.state.Hash, Kind: "migration", Payload: raw, AppliedAt: at}
	chainRecord.Hash = replicaRecordHash(r.state.Instance, chainRecord)
	next := r.state
	next.Revision = chainRecord.Revision
	next.Hash = chainRecord.Hash
	next.Records = append(append([]ReplicaStoreRecord(nil), r.state.Records...), chainRecord)
	encoded, e := json.Marshal(next)
	if e != nil || len(encoded) > replicaStoreByteLimit {
		return "", fmt.Errorf("replica migration byte capacity exhausted")
	}
	r.cancelAgainst(view, at)
	if e = r.disk.write(encoded); e != nil {
		r.fail(e)
		return "", e
	}
	r.state = next
	r.view = view
	r.publishReplicaObservation()
	return chainRecord.Hash, nil
}

func (record replicaMigrationRecord) effectiveFence() ReplicaFence {
	if record.Recovery != nil {
		return record.Recovery.Payload.Fence
	}
	return record.Transition.Payload.Fence
}
func (record replicaMigrationRecord) withdrawalWitness() LegacyReplicaModeFenceV2 {
	return LegacyReplicaModeFenceV2{Version: 2, Transition: record.Transition, Legacy: record.Legacy, AppliedAt: record.WithdrawalAppliedAt, AppliedBootNS: record.WithdrawalBootNS, Recovery: record.Recovery, RecoveryAppliedAt: record.RecoveryAppliedAt}
}
