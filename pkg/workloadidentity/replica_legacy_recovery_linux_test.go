//go:build linux

package workloadidentity

import (
	"context"
	"testing"
	"time"
)

func pendingRecoveryFixture(t *testing.T) (*replicaStoreFixture, *Registry, Config, SignedReplicaModeTransitionV2) {
	t.Helper()
	f := newReplicaStoreFixtureState(t, false, true)
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Provision explicit recovery authority before reopening either real owner.
	var err error
	f.cfg.Policy, err = cloneReplicaTrustPolicy(f.cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	grant := f.cfg.Policy.Keys["policy"]
	grant.Purposes = append(grant.Purposes, ReplicaPurposeModeRecovery)
	f.cfg.Policy.Keys["policy"] = grant
	f.store, err = OpenReplicaStore(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.store.now = func() time.Time { return f.now }
	r, cfg, mode := migrationLegacyRegistry(t, f, nil, false)
	return f, r, cfg, mode
}

func signPendingRecovery(t *testing.T, f *replicaStoreFixture, r *Registry, mode SignedReplicaModeTransitionV2, mutate func(*ReplicaModeRecoveryV2)) SignedReplicaModeRecoveryV2 {
	t.Helper()
	retained := r.state.ReplicaModes[mode.Payload.Target.Scope.key()]
	digest, err := ReplicaModeTransitionEnvelopeDigestV2(mode)
	if err != nil {
		t.Fatal(err)
	}
	p := ReplicaModeRecoveryV2{Version: 2, Target: mode.Payload.Target, RoleEpoch: mode.Payload.RoleEpoch, PriorTransitionDigest: digest, LegacyHash: retained.Legacy.Hash, WithdrawalDigest: legacyReplicaWithdrawalDigest(retained), Fence: f.fence(), IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(time.Minute)}
	if mutate != nil {
		mutate(&p)
	}
	s, err := SignReplicaModeRecoveryV2(p, "policy", f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReplicaPendingRecoveryAfterCleanOwnerRestart(t *testing.T) {
	f, r, cfg, mode := pendingRecoveryFixture(t)
	initial := cloneLegacyReplicaFence(r.state.ReplicaModes[mode.Payload.Target.Scope.key()])
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// Advance the fixture's frozen clock to actual elapsed time, forcing the
	// real clean-close checkpoint which caused the pending-head recovery gap.
	f.now = time.Now().UTC()
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var err error
	f.store, err = OpenReplicaStore(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.store.state.Revision <= mode.Payload.Fence.ExpectedRevision || f.store.state.Hash == mode.Payload.Fence.ExpectedHash {
		t.Fatal("clean close did not checkpoint a new ledger head")
	}
	// Adopt actual replayed time rather than moving the test clock backwards.
	f.now = time.Now().UTC()
	f.store.now = func() time.Time { return f.now }
	r, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.now = func() time.Time { return f.now }
	if _, err := r.CommitReplicaMigration(context.Background(), mode, f.store); err == nil {
		t.Fatal("stale original head silently adopted after restart")
	}
	recovery := signPendingRecovery(t, f, r, mode, nil)
	staged, err := r.StageReplicaMigrationRecovery(context.Background(), recovery, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if staged.State != "legacy_withdrawn" || staged.LedgerCommitDigest != "" || legacyReplicaWithdrawalDigest(staged) != legacyReplicaWithdrawalDigest(initial) || !replicaMigrationEqual(staged.Transition, initial.Transition) {
		t.Fatal("recovery changed original withdrawal or activated pending mode")
	}
	if _, ok := replicaMigrationForTarget(f.store.view, mode.Payload.Target); ok {
		t.Fatal("staging recovery activated ledger")
	}
	committed, err := r.CommitReplicaMigration(context.Background(), mode, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if committed.State != "replica_committed" || committed.LedgerCommitDigest == "" {
		t.Fatal("reviewed recovery failed to complete both halves")
	}
	if err := r.AttachReplicaLedger(context.Background(), f.store); err != nil {
		t.Fatal(err)
	}
	if _, err := r.replicaModeJoinedLocked(f.store, mode.Payload.Target); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StageReplicaMigrationRecovery(context.Background(), recovery, f.store); err == nil {
		t.Fatal("recovery replaced committed namespace")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.store, err = OpenReplicaStore(f.cfg)
	if err != nil {
		t.Fatal("replay recovered migration", err)
	}
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal("replay recovered root fence", err)
	}
	defer reopened.Close()
	retained := reopened.state.ReplicaModes[mode.Payload.Target.Scope.key()]
	if !replicaMigrationEqual(retained.Recovery, &recovery) || retained.LedgerCommitDigest != committed.LedgerCommitDigest {
		t.Fatal("restart lost reviewed recovery lineage")
	}
}

func TestReplicaPendingRecoveryRejectsChangedWitnessOrHead(t *testing.T) {
	f, r, _, mode := pendingRecoveryFixture(t)
	for _, name := range []string{"prior-transition", "legacy-snapshot", "withdrawal", "instance", "revision", "hash", "role-epoch"} {
		t.Run(name, func(t *testing.T) {
			recovery := signPendingRecovery(t, f, r, mode, func(p *ReplicaModeRecoveryV2) {
				switch name {
				case "prior-transition":
					p.PriorTransitionDigest = mode.Payload.LegacyHash
				case "legacy-snapshot":
					p.LegacyHash = p.Fence.ExpectedHash
				case "withdrawal":
					p.WithdrawalDigest = p.Fence.ExpectedHash
				case "instance":
					p.Fence.StoreInstance = p.Fence.ExpectedHash
				case "revision":
					p.Fence.ExpectedRevision++
				case "hash":
					p.Fence.ExpectedHash = p.Fence.StoreInstance
				case "role-epoch":
					p.RoleEpoch++
				}
			})
			before := r.state.Hash
			if _, err := r.StageReplicaMigrationRecovery(context.Background(), recovery, f.store); err == nil {
				t.Fatal("unreviewed lineage accepted")
			}
			if r.state.Hash != before {
				t.Fatal("rejected recovery mutated protected checkpoint")
			}
		})
	}
}

func TestReplicaPendingRecoveryMustReviewEveryChangedHead(t *testing.T) {
	f, r, _, mode := pendingRecoveryFixture(t)
	first := signPendingRecovery(t, f, r, mode, nil)
	if _, err := r.StageReplicaMigrationRecovery(context.Background(), first, f.store); err != nil {
		t.Fatal(err)
	}
	// A legitimate independent role transition changes the exact reviewed head.
	payload := f.role.Payload
	payload.Sequence++
	payload.PreviousHash = HashRoleStateV2(f.role)
	nextRole := f.signRole(payload)
	if _, err := f.store.ApplyRole(context.Background(), nextRole); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CommitReplicaMigration(context.Background(), mode, f.store); err == nil {
		t.Fatal("recovery silently adopted a second changed head")
	}
	if _, err := r.StageReplicaMigrationRecovery(context.Background(), first, f.store); err == nil {
		t.Fatal("old recovery replay adopted changed head")
	}
	second := signPendingRecovery(t, f, r, mode, nil)
	if _, err := r.StageReplicaMigrationRecovery(context.Background(), second, f.store); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CommitReplicaMigration(context.Background(), mode, f.store); err != nil {
		t.Fatal("fresh independent head review could not recover", err)
	}
}

func TestReplicaPendingRecoveryCanReviewExpiredOriginalMode(t *testing.T) {
	f, r, _, mode := pendingRecoveryFixture(t)
	// Original withdrawal was accepted while valid; current independent recovery
	// can review that retained evidence, without pretending its old CAS is fresh.
	f.now = mode.Payload.ExpiresAt.Add(time.Second)
	recovery := signPendingRecovery(t, f, r, mode, nil)
	if _, err := r.StageReplicaMigrationRecovery(context.Background(), recovery, f.store); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CommitReplicaMigration(context.Background(), mode, f.store); err != nil {
		t.Fatal("current recovery could not join historical accepted withdrawal", err)
	}
}
