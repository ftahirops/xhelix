//go:build linux

package workloadidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual root-owned Stage/Commit bridge using protected temporary
// resources. No caller-provided snapshot, synthetic ready flag or native grant.
func migrationLegacyRegistry(t *testing.T, f *replicaStoreFixture, intents []SignedManifest, commit bool) (*Registry, Config, SignedReplicaModeTransitionV2) {
	return migrationLegacyRegistrySigned(t, f, intents, commit, "policy", f.policyKey)
}
func migrationLegacyRegistrySigned(t *testing.T, f *replicaStoreFixture, intents []SignedManifest, commit bool, modeSigner string, modeKey ed25519.PrivateKey) (*Registry, Config, SignedReplicaModeTransitionV2) {
	return migrationLegacyRegistrySignedEpoch(t, f, intents, commit, modeSigner, modeKey, 1)
}
func migrationLegacyRegistrySignedEpoch(t *testing.T, f *replicaStoreFixture, intents []SignedManifest, commit bool, modeSigner string, modeKey ed25519.PrivateKey, initialEpoch uint64) (*Registry, Config, SignedReplicaModeTransitionV2) {
	t.Helper()
	target := f.generations[0].Payload.Target
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	cfg := Config{Path: filepath.Join(dir, "legacy.json"), NodeID: target.NodeID, BootID: target.BootID, Policy: Policy{Version: 1, Signers: map[string]TrustGrant{"legacy": {PublicKey: f.policyKey.Public().(ed25519.PublicKey), Floors: []Floor{{Scope: target.Scope, BootID: target.BootID, CgroupIDs: []uint64{101, 102, 103}}}}}}, ReplicaTrust: &f.cfg.Policy}
	legacy, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	legacy.now = func() time.Time { return f.now }
	boot := uint64(100 * time.Second)
	legacy.bootNow = func() (uint64, error) { return boot, nil }
	t.Cleanup(func() { _ = legacy.Close() })
	for _, signed := range intents {
		boot++
		for _, p := range signed.Manifest.Processes {
			event := event(p.PID, p.StartBootNS, p.CgroupID, boot)
			event.KernelIdentity.BootID = target.BootID
			legacy.ObserveAndEnrich(&event)
		}
		if _, e = legacy.Apply(signed); e != nil {
			t.Fatal(e)
		}
	}
	snapshot, e := legacy.LegacyRoleSnapshot(context.Background(), target.Scope)
	if e != nil {
		t.Fatal(e)
	}
	head, e := f.store.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	mode, e := SignReplicaModeTransitionV2(ReplicaModeTransitionV2{Version: 2, Target: target, RoleEpoch: initialEpoch, From: "legacy_v1", To: "replica_v2", LegacyHash: snapshot.Hash, Fence: ReplicaFence{StoreInstance: head.Instance, ExpectedRevision: head.Revision, ExpectedHash: head.Hash}, IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(10 * time.Minute)}, modeSigner, modeKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = legacy.StageReplicaMigration(context.Background(), mode, f.store); e != nil {
		t.Fatal(e)
	}
	if commit {
		if _, e = legacy.CommitReplicaMigration(context.Background(), mode, f.store); e != nil {
			t.Fatal(e)
		}
	}
	return legacy, cfg, mode
}

func legacyMigrationIntent(t *testing.T, f *replicaStoreFixture, previous *SignedManifest, pid uint32, birth, cgroup uint64) SignedManifest {
	t.Helper()
	target := f.generations[0].Payload.Target
	payload := Manifest{Version: 1, NodeID: target.NodeID, BootID: target.BootID, Scope: target.Scope, Role: target.Scope.Role, Generation: 1, DeploymentDigest: f.generations[0].Payload.DeploymentDigest, Sequence: 1, Action: "bind", Processes: []ProcessRef{{PID: pid, StartBootNS: birth, CgroupID: cgroup}}, IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(time.Hour)}
	if previous != nil {
		payload.Sequence = previous.Manifest.Sequence + 1
		payload.PreviousHash = Hash(*previous)
	}
	signed, e := Sign(payload, "legacy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	return signed
}
func migrationRole(t *testing.T, f *replicaStoreFixture, generation SignedGenerationApprovalV2, epoch uint64, previous *SignedRoleStateV2) SignedRoleStateV2 {
	t.Helper()
	g := generation.Payload
	payload := RoleStateV2{Version: 2, Target: g.Target, RoleEpoch: epoch, Sequence: 1, Action: "allow", GenerationHighWater: g.Generation, AllowedGenerations: []ReplicaGenerationRef{{Generation: g.Generation, Digest: HashGenerationApprovalV2(generation)}}, IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(time.Hour)}
	if previous != nil {
		payload.Sequence = previous.Payload.Sequence + 1
		payload.PreviousHash = HashRoleStateV2(*previous)
	}
	return f.signRole(payload)
}
func migrationBinding(t *testing.T, f *replicaStoreFixture, generation SignedGenerationApprovalV2, pid uint32, birth, cgroup uint64, id string) SignedLifetimeBindingV2 {
	t.Helper()
	g := generation.Payload
	payload := LifetimeBindingV2{Version: 2, Target: g.Target, RoleEpoch: g.RoleEpoch, BindingID: strings.Repeat(id, 64), Generation: g.Generation, GenerationDigest: HashGenerationApprovalV2(generation), DeploymentDigest: g.DeploymentDigest, Process: ProcessRef{PID: pid, StartBootNS: birth, CgroupID: cgroup}, StartTicks: 88, UID: g.UID, GID: g.GID, SessionNonce: strings.Repeat(id, 64), Sequence: 1, Action: "bind", Fence: f.fence(), IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(20 * time.Minute)}
	signed, e := SignLifetimeBindingV2(payload, "binding", f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	return signed
}
func TestReplicaMigrationLedgerImportsAllOwnersAndStrictGenerationFloor(t *testing.T) {
	f := newReplicaStoreFixtureState(t, false, false)
	old := legacyMigrationIntent(t, f, nil, 900, 101, 101)
	current := legacyMigrationIntent(t, f, &old, 901, 102, 102)
	legacy, _, mode := migrationLegacyRegistry(t, f, []SignedManifest{old, current}, true)
	entry, ok := replicaMigrationForTarget(f.store.view, mode.Payload.Target)
	if !ok || entry.Record.Legacy.GenerationHighWater != 1 || len(entry.Record.Legacy.OwnedLifetimes) != 2 {
		t.Fatal("migration lost old generation or retained lifetime tombstones")
	}
	for _, intent := range []SignedManifest{old, current} {
		p := intent.Manifest.Processes[0]
		if !f.store.observesReplicaPID(p.PID) {
			t.Fatal("imported legacy PID absent from observation high-water projection")
		}
		if f.store.view.owners[replicaOwnerKey(mode.Payload.Target, p)] == "" {
			t.Fatal("migration omitted historic process ownership")
		}
	}
	// Same-number replacement is forbidden even though generation approval has
	// a fresh independently signed digest and no current legacy grant is used.
	if _, e := f.store.ApplyRole(context.Background(), migrationRole(t, f, f.generations[0], 1, nil)); e == nil {
		t.Fatal("legacy generation number reused after namespace transition")
	}
	role := migrationRole(t, f, f.generations[1], 1, nil)
	if _, e := f.store.ApplyRole(context.Background(), role); e != nil {
		t.Fatal(e)
	}
	for index, previous := range []SignedManifest{old, current} {
		p := previous.Manifest.Processes[0]
		candidate := migrationBinding(t, f, f.generations[1], p.PID, p.StartBootNS, 103, string(rune('a'+index)))
		if _, e := f.store.ApplyBinding(context.Background(), candidate); e == nil {
			t.Fatal("legacy process birth reassigned after changing cgroup and generation")
		}
	}
	fresh := migrationBinding(t, f, f.generations[1], 902, 103, 103, "c")
	if _, e := f.store.ApplyBinding(context.Background(), fresh); e != nil {
		t.Fatal(e)
	}
	f.lease(fresh, nil, f.now.Add(10*time.Minute))
	intent, release, e := f.store.trackIntent(context.Background(), fresh.Payload.Target, fresh.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	intentAlive(t, intent)
	// Namespace witness is immutable despite later role/binding transitions.
	digest := entry.Digest
	again, e := legacy.CommitReplicaMigration(context.Background(), mode, f.store)
	if e != nil || again.LedgerCommitDigest != digest {
		t.Fatalf("exact migration retry changed immutable witness: %v", e)
	}
	if e = f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	opened, e := OpenReplicaStore(f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	f.store = opened
	replayed, ok := replicaMigrationForTarget(opened.view, mode.Payload.Target)
	if !ok || replayed.Digest != digest || len(replayed.Record.Legacy.OwnedLifetimes) != 2 {
		t.Fatal("clean replay lost migration witness or ownership")
	}
}
func TestReplicaMigrationLedgerPendingAndStaleHeadRemainIneligible(t *testing.T) {
	f := newReplicaStoreFixtureState(t, false, true)
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	if _, _, e := f.store.trackIntent(context.Background(), binding.Payload.Target, binding.Payload.BindingID); e == nil {
		t.Fatal("intent without namespace migration was eligible")
	}
	legacy, _, mode := migrationLegacyRegistry(t, f, nil, false)
	if _, _, e := f.store.trackIntent(context.Background(), binding.Payload.Target, binding.Payload.BindingID); e == nil {
		t.Fatal("legacy withdrawal alone activated replica intent")
	}
	// A separately valid mutation after reviewer CAS makes the original Mode
	// stale; it cannot opportunistically adopt a different ledger head.
	next := f.role.Payload
	next.Sequence++
	next.PreviousHash = HashRoleStateV2(f.role)
	nextRole := f.signRole(next)
	if _, e := f.store.ApplyRole(context.Background(), nextRole); e != nil {
		t.Fatal(e)
	}
	if _, e := legacy.CommitReplicaMigration(context.Background(), mode, f.store); e == nil {
		t.Fatal("migration accepted changed independently reviewed ledger head")
	}
	if _, ok := replicaMigrationForTarget(f.store.view, mode.Payload.Target); ok {
		t.Fatal("stale pending migration left a mode record")
	}
	if _, _, e := f.store.trackIntent(context.Background(), binding.Payload.Target, binding.Payload.BindingID); e == nil {
		t.Fatal("failed migration activated pending binding")
	}
}
func TestReplicaMigrationLedgerRejectsOverlappingExistingReplicaOwnership(t *testing.T) {
	f := newReplicaStoreFixtureState(t, false, false)
	role := migrationRole(t, f, f.generations[1], 1, nil)
	if _, e := f.store.ApplyRole(context.Background(), role); e != nil {
		t.Fatal(e)
	}
	overlapping := migrationBinding(t, f, f.generations[1], 900, 101, 101, "a")
	if _, e := f.store.ApplyBinding(context.Background(), overlapping); e != nil {
		t.Fatal(e)
	}
	old := legacyMigrationIntent(t, f, nil, 900, 101, 101)
	legacy, _, mode := migrationLegacyRegistry(t, f, []SignedManifest{old}, false)
	before := f.store.state.Hash
	if _, e := legacy.CommitReplicaMigration(context.Background(), mode, f.store); e == nil {
		t.Fatal("migration reassigned imported process birth to retained replica")
	}
	if f.store.state.Hash != before || len(f.store.view.migrations) != 0 {
		t.Fatal("rejected import partially published")
	}
}
func TestReplicaMigrationLedgerHistoricalModeKeyAndIdempotence(t *testing.T) {
	f := newReplicaStoreFixtureState(t, false, false)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	grant := f.cfg.Policy.Keys["policy"]
	grant.PublicKey = pub
	grant.Purposes = []ReplicaPurpose{ReplicaPurposeMode}
	grant.RetiredAt = f.now.Add(time.Nanosecond)
	f.cfg.Policy.Keys["migration-only"] = grant
	f.store.cfg.Policy.Keys["migration-only"] = grant
	legacy, _, mode := migrationLegacyRegistrySigned(t, f, nil, true, "migration-only", key)
	digest := f.store.state.Hash
	if e = f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	opened, e := OpenReplicaStore(f.cfg)
	if e != nil {
		t.Fatalf("retired namespace authority erased verified history: %v", e)
	}
	f.store = opened
	f.now = time.Now().UTC()
	opened.now = func() time.Time { return f.now }
	role := migrationRole(t, f, f.generations[0], 1, nil)
	if _, e = opened.ApplyRole(context.Background(), role); e != nil {
		t.Fatal(e)
	}
	binding := f.bind(1)
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	intent, release, e := opened.trackIntent(context.Background(), binding.Payload.Target, binding.Payload.BindingID)
	if e != nil {
		t.Fatalf("historical namespace key treated as current release authority: %v", e)
	}
	defer release()
	intentAlive(t, intent)
	f.now = f.now.Add(11 * time.Minute)
	before := opened.state.Hash
	fence, e := legacy.CommitReplicaMigration(context.Background(), mode, opened)
	if e != nil || fence.LedgerCommitDigest != digest || opened.state.Hash != before {
		t.Fatalf("byte-exact retained migration retry required current expired Mode authority: %v", e)
	}
}
func TestReplicaMigrationLedgerCorruptWitnessReplayDenied(t *testing.T) {
	for _, kind := range []string{"witness", "snapshot"} {
		t.Run(kind, func(t *testing.T) {
			f := newReplicaStoreFixture(t)
			if e := f.store.Close(context.Background()); e != nil {
				t.Fatal(e)
			}
			state := f.store.snapshot()
			previous := replicaStoreHash(state)
			for index := range state.Records {
				record := &state.Records[index]
				if record.Kind == "migration" {
					var migration replicaMigrationRecord
					if e := json.Unmarshal(record.Payload, &migration); e != nil {
						t.Fatal(e)
					}
					if kind == "witness" {
						migration.WithdrawalDigest = strings.Repeat("9", 64)
					} else {
						migration.Legacy.GenerationHighWater = 1
						migration.Legacy.Hash = legacyRoleSnapshotHash(migration.Legacy)
					}
					record.Payload, _ = json.Marshal(migration)
				}
				record.PreviousHash = previous
				record.Hash = replicaRecordHash(state.Instance, *record)
				previous = record.Hash
			}
			state.Hash = previous
			raw, e := json.Marshal(state)
			if e != nil {
				t.Fatal(e)
			}
			if bytes.Equal(raw, func() []byte { original, _ := json.Marshal(f.store.state); return original }()) {
				t.Fatal("corruption fixture did not change record")
			}
			if e = os.WriteFile(filepath.Join(f.cfg.Directory, replicaStoreFile), raw, 0600); e != nil {
				t.Fatal(e)
			}
			if opened, e := OpenReplicaStore(f.cfg); e == nil {
				_ = opened.Close(context.Background())
				t.Fatal("self-consistent local hash erased authenticated migration witness")
			}
		})
	}
}

func TestReplicaMigrationLedgerInitialEpochAndLaterReopening(t *testing.T) {
	f := newReplicaStoreFixtureState(t, false, false)
	// Independently provision a fresh generation under the later epoch before
	// opening that role. Retained earlier delegations remain for replay only.
	payload := f.generations[0].Payload
	payload.RoleEpoch = 3
	payload.Generation = 4
	payload.DeploymentDigest = "sha256:" + strings.Repeat("f", 64)
	generation, e := SignGenerationApprovalV2(payload, "policy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	floor := ReplicaGenerationFloor{Generation: 4, GenerationDigest: HashGenerationApprovalV2(generation), DeploymentDigest: payload.DeploymentDigest, UID: payload.UID, GID: payload.GID, ConfinementFloorDigest: payload.ConfinementFloorDigest, HelperSHA256: payload.HelperSHA256, AppSHA256: payload.AppSHA256, CgroupIDs: payload.CgroupIDs}
	if e = f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	provisioned, e := cloneReplicaTrustPolicy(f.cfg.Policy)
	if e != nil {
		t.Fatal(e)
	}
	f.cfg.Policy = provisioned
	for _, name := range []string{"policy", "binding"} {
		grant := f.cfg.Policy.Keys[name]
		for i := range grant.Floors {
			if grant.Floors[i].RoleEpoch == 3 {
				grant.Floors[i].Generations = append(grant.Floors[i].Generations, floor)
			}
		}
		f.cfg.Policy.Keys[name] = grant
	}
	reopened, e := OpenReplicaStore(f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	f.store = reopened
	reopened.now = func() time.Time { return f.now }
	if _, e = reopened.ApplyGeneration(context.Background(), generation); e != nil {
		t.Fatal(e)
	}
	old := legacyMigrationIntent(t, f, nil, 900, 101, 101)
	_, _, mode := migrationLegacyRegistry(t, f, []SignedManifest{old}, true)
	entry, _ := replicaMigrationForTarget(reopened.view, mode.Payload.Target)
	if _, e = reopened.ApplyRole(context.Background(), migrationRole(t, f, generation, 3, nil)); e == nil {
		t.Fatal("first role skipped independently approved initial mode epoch")
	}
	initial := migrationRole(t, f, f.generations[1], 1, nil)
	if _, e = reopened.ApplyRole(context.Background(), initial); e != nil {
		t.Fatal(e)
	}
	revoke := initial.Payload
	revoke.Sequence++
	revoke.PreviousHash = HashRoleStateV2(initial)
	revoke.RoleEpoch = 2
	revoke.Action = "revoke"
	revoke.AllowedGenerations = []ReplicaGenerationRef{}
	signedRevoke := f.signRole(revoke)
	if _, e = reopened.ApplyRole(context.Background(), signedRevoke); e != nil {
		t.Fatal(e)
	}
	later := migrationRole(t, f, generation, 3, &signedRevoke)
	if _, e = reopened.ApplyRole(context.Background(), later); e != nil {
		t.Fatal(e)
	}
	binding := migrationBinding(t, f, generation, 901, 102, 102, "a")
	if _, e = reopened.ApplyBinding(context.Background(), binding); e != nil {
		t.Fatal(e)
	}
	f.lease(binding, nil, f.now.Add(10*time.Minute))
	intent, release, e := reopened.trackIntent(context.Background(), binding.Payload.Target, binding.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	intentAlive(t, intent)
	retained, ok := replicaMigrationForTarget(reopened.view, mode.Payload.Target)
	if !ok || retained.Digest != entry.Digest || retained.Record.Transition.Payload.RoleEpoch != 1 || retained.Record.Legacy.GenerationHighWater != 1 {
		t.Fatal("higher role epoch reset namespace or legacy high-water")
	}
}

func TestReplicaMigrationLedgerRejectsDifferentHistoricalFirstEpoch(t *testing.T) {
	f := newReplicaStoreFixtureState(t, false, true)
	payload := f.role.Payload
	payload.Sequence++
	payload.PreviousHash = HashRoleStateV2(f.role)
	payload.RoleEpoch = 2
	payload.Action = "revoke"
	payload.AllowedGenerations = []ReplicaGenerationRef{}
	revoke := f.signRole(payload)
	if _, e := f.store.ApplyRole(context.Background(), revoke); e != nil {
		t.Fatal(e)
	}
	legacy, _, mode := migrationLegacyRegistrySignedEpoch(t, f, nil, false, "policy", f.policyKey, 2)
	if _, e := legacy.CommitReplicaMigration(context.Background(), mode, f.store); e == nil {
		t.Fatal("current higher epoch erased independently approved first-role epoch")
	}
	if len(f.store.view.migrations) != 0 {
		t.Fatal("invalid historical initial epoch left mode committed")
	}
}
