//go:build linux

package workloadidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type replicaStoreFixture struct {
	t                     *testing.T
	cfg                   ReplicaStoreConfig
	store                 *ReplicaStore
	now                   time.Time
	policyKey, bindingKey ed25519.PrivateKey
	generations           []SignedGenerationApprovalV2
	role                  SignedRoleStateV2
}

func newReplicaStoreFixture(t *testing.T) *replicaStoreFixture {
	return newReplicaStoreFixtureState(t, true, true)
}
func newReplicaStoreFixtureState(t *testing.T, migrate, initializeRole bool) *replicaStoreFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected replica store requires root; no host changes")
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, pk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	_, bk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	target := ReplicaTarget{NodeID: "replica-test-node", BootID: "11111111-1111-4111-8111-111111111111", Scope: Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "worker"}}
	fixture := &replicaStoreFixture{t: t, now: now, policyKey: pk, bindingKey: bk}
	var floors []ReplicaTrustFloor
	for epoch := uint64(1); epoch <= 3; epoch++ {
		var gf []ReplicaGenerationFloor
		for generation := uint64(1); generation <= 3; generation++ {
			p := GenerationApprovalV2{Version: 2, Target: target, RoleEpoch: epoch, Generation: generation, DeploymentDigest: "sha256:" + strings.Repeat(string(rune('a'+generation)), 64), UID: 10001, GID: 10001, ConfinementFloorDigest: strings.Repeat("c", 64), HelperSHA256: strings.Repeat("d", 64), AppSHA256: strings.Repeat("e", 64), CgroupIDs: []uint64{101, 102, 103}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
			signed, e := SignGenerationApprovalV2(p, "policy", pk)
			if e != nil {
				t.Fatal(e)
			}
			gf = append(gf, ReplicaGenerationFloor{Generation: generation, GenerationDigest: HashGenerationApprovalV2(signed), DeploymentDigest: p.DeploymentDigest, UID: p.UID, GID: p.GID, ConfinementFloorDigest: p.ConfinementFloorDigest, HelperSHA256: p.HelperSHA256, AppSHA256: p.AppSHA256, CgroupIDs: p.CgroupIDs})
			if epoch == 1 {
				fixture.generations = append(fixture.generations, signed)
			}
		}
		floors = append(floors, ReplicaTrustFloor{Target: target, RoleEpoch: epoch, Generations: gf})
	}
	policy := ReplicaTrustPolicy{Version: 2, Keys: map[string]ReplicaTrustGrant{
		"policy":  {PublicKey: pk.Public().(ed25519.PublicKey), Purposes: []ReplicaPurpose{ReplicaPurposeGeneration, ReplicaPurposeRole, ReplicaPurposeRoleLease, ReplicaPurposeMode}, Floors: floors, MaxValidity: 24 * time.Hour, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
		"binding": {PublicKey: bk.Public().(ed25519.PublicKey), Purposes: []ReplicaPurpose{ReplicaPurposeBinding, ReplicaPurposeLease}, Floors: floors, MaxValidity: 24 * time.Hour, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
	}}
	fixture.cfg = ReplicaStoreConfig{Directory: t.TempDir(), NodeID: target.NodeID, BootID: target.BootID, Policy: policy}
	if e = os.Chmod(fixture.cfg.Directory, 0700); e != nil {
		t.Fatal(e)
	}
	fixture.store, e = OpenReplicaStore(fixture.cfg)
	if e != nil {
		t.Fatal(e)
	}
	fixture.store.now = func() time.Time { return fixture.now }
	t.Cleanup(func() {
		if !fixture.store.closed {
			_ = fixture.store.Close(context.Background())
		}
	})
	for _, g := range fixture.generations {
		fixture.applyGen(g)
	}
	if migrate {
		migrationLegacyRegistry(t, fixture, nil, true)
	}
	fixture.role = fixture.signRole(RoleStateV2{Version: 2, Target: target, RoleEpoch: 1, Sequence: 1, Action: "allow", GenerationHighWater: 1, AllowedGenerations: []ReplicaGenerationRef{{Generation: 1, Digest: HashGenerationApprovalV2(fixture.generations[0])}}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)})
	if initializeRole {
		if _, e = fixture.store.ApplyRole(context.Background(), fixture.role); e != nil {
			t.Fatal(e)
		}
	}
	return fixture
}
func (f *replicaStoreFixture) fence() ReplicaFence {
	return ReplicaFence{StoreInstance: f.store.state.Instance, ExpectedRevision: f.store.state.Revision, ExpectedHash: f.store.state.Hash}
}
func (f *replicaStoreFixture) applyGen(g SignedGenerationApprovalV2) {
	f.t.Helper()
	if _, e := f.store.ApplyGeneration(context.Background(), g); e != nil {
		f.t.Fatal(e)
	}
}
func (f *replicaStoreFixture) signRole(p RoleStateV2) SignedRoleStateV2 {
	f.t.Helper()
	p.Fence = f.fence()
	s, e := SignRoleStateV2(p, "policy", f.policyKey)
	if e != nil {
		f.t.Fatal(e)
	}
	return s
}
func (f *replicaStoreFixture) bind(index int) SignedLifetimeBindingV2 {
	f.t.Helper()
	g := f.generations[0]
	p := LifetimeBindingV2{Version: 2, Target: g.Payload.Target, RoleEpoch: 1, BindingID: strings.Repeat(string(rune('a'+index)), 64), Generation: 1, GenerationDigest: HashGenerationApprovalV2(g), DeploymentDigest: g.Payload.DeploymentDigest, Process: ProcessRef{PID: uint32(200 + index), StartBootNS: uint64(1000 + index), CgroupID: uint64(100 + index)}, StartTicks: uint64(10 + index), UID: 10001, GID: 10001, SessionNonce: strings.Repeat(string(rune('d'+index)), 64), Sequence: 1, Action: "bind", Fence: f.fence(), IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(20 * time.Minute)}
	s, e := SignLifetimeBindingV2(p, "binding", f.bindingKey)
	if e != nil {
		f.t.Fatal(e)
	}
	if _, e = f.store.ApplyBinding(context.Background(), s); e != nil {
		f.t.Fatal(e)
	}
	return s
}
func (f *replicaStoreFixture) lease(binding SignedLifetimeBindingV2, previous *SignedReplicaAuthorizationLeaseV3, deadline time.Time) SignedReplicaAuthorizationLeaseV3 {
	f.t.Helper()
	b := binding.Payload
	p := ReplicaAuthorizationLeaseV3{Version: 3, Target: b.Target, RoleEpoch: b.RoleEpoch, BindingID: b.BindingID, Generation: b.Generation, GenerationDigest: b.GenerationDigest, LifetimeDigest: HashLifetimeBindingV2(binding), OriginDigest: strings.Repeat("f", 64), Process: b.Process, SessionNonce: b.SessionNonce, LeaseSequence: 1, Fence: f.fence(), IssuedAt: f.now.Add(-time.Second), NotBefore: f.now.Add(-time.Second), ExpiresAt: deadline}
	if previous != nil {
		p.LeaseSequence = previous.Payload.LeaseSequence + 1
		p.PreviousLeaseHash = HashReplicaAuthorizationLeaseV3(*previous)
		p.OriginDigest = previous.Payload.OriginDigest
	}
	s, e := SignReplicaAuthorizationLeaseV3(p, "binding", f.bindingKey)
	if e != nil {
		f.t.Fatal(e)
	}
	if _, e = f.store.ApplyReplicaLease(context.Background(), s); e != nil {
		f.t.Fatal(e)
	}
	return s
}
func (f *replicaStoreFixture) revoke(binding SignedLifetimeBindingV2) SignedLifetimeBindingV2 {
	f.t.Helper()
	p := binding.Payload
	p.Action = "revoke"
	p.Sequence = 2
	p.PreviousHash = HashLifetimeBindingV2(binding)
	p.InitialDigest = p.PreviousHash
	p.Fence = f.fence()
	p.IssuedAt = f.now.Add(-time.Second)
	p.ExpiresAt = f.now.Add(time.Minute)
	s, e := SignLifetimeBindingV2(p, "binding", f.bindingKey)
	if e != nil {
		f.t.Fatal(e)
	}
	return s
}
func intentAlive(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
		t.Fatal("unrelated intent canceled")
	default:
	}
}
func intentCanceled(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
	default:
		t.Fatal("withdrawn intent not canceled before acknowledgement")
	}
}
func TestReplicaStoreSiblingIndependenceAndRetirement(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	ca, releaseA, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer releaseA()
	immutableA := HashLifetimeBindingV2(f.store.view.bindings[a.Payload.BindingID].Initial)
	b := f.bind(2)
	f.lease(b, nil, f.now.Add(10*time.Minute))
	cb, releaseB, e := f.store.trackIntent(context.Background(), b.Payload.Target, b.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer releaseB()
	intentAlive(t, ca)
	before := f.store.state.Revision
	revoke := f.revoke(b)
	if _, e = f.store.ApplyBinding(context.Background(), revoke); e != nil {
		t.Fatal(e)
	}
	intentCanceled(t, cb)
	intentAlive(t, ca)
	if HashLifetimeBindingV2(f.store.view.bindings[a.Payload.BindingID].Initial) != immutableA || f.store.state.Revision != before+1 {
		t.Fatal("sibling changed immutable origin or wrong commit count")
	}
	if _, _, e = f.store.trackIntent(context.Background(), b.Payload.Target, b.Payload.BindingID); e == nil {
		t.Fatal("retired binding tracked")
	}
	// Exact retry does not append, undo revocation, or change the original A.
	current := f.store.state.Hash
	if _, e = f.store.ApplyBinding(context.Background(), revoke); e != nil || f.store.state.Hash != current {
		t.Fatalf("exact revoke retry mutated history: %v", e)
	}
	initial := b
	initial.Payload.Fence = f.fence()
	initial, e = SignLifetimeBindingV2(initial.Payload, "binding", f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyBinding(context.Background(), initial); e == nil {
		t.Fatal("binding ID reused after revoke")
	}
}
func TestReplicaStoreLifetimeOwnershipNeverReassigned(t *testing.T) {
	for _, field := range []string{"process", "session", "cgroup", "binding_identity"} {
		t.Run(field, func(t *testing.T) {
			f := newReplicaStoreFixture(t)
			a := f.bind(1)
			revoke := f.revoke(a)
			if _, e := f.store.ApplyBinding(context.Background(), revoke); e != nil {
				t.Fatal(e)
			}
			p := a.Payload
			p.BindingID = strings.Repeat("a", 64)
			p.SessionNonce = strings.Repeat("f", 64)
			p.Process.PID++
			p.Process.StartBootNS++
			p.Process.CgroupID = 102
			p.Fence = f.fence()
			switch field {
			case "process":
				p.Process = a.Payload.Process
			case "session":
				p.SessionNonce = a.Payload.SessionNonce
			case "cgroup": // Reuse is valid after terminal retirement with a new birth/session.
				p.Process.CgroupID = a.Payload.Process.CgroupID
			case "binding_identity":
				p.BindingID = a.Payload.BindingID
			}
			s, e := SignLifetimeBindingV2(p, "binding", f.bindingKey)
			if e != nil {
				t.Fatal(e)
			}
			_, e = f.store.ApplyBinding(context.Background(), s)
			if field == "cgroup" {
				if e != nil {
					t.Fatalf("fresh independently approved cgroup reuse denied: %v", e)
				}
			} else if e == nil {
				t.Fatal("retired identity reassigned")
			}
		})
	}
}
func TestReplicaStoreRoleWithdrawalAndRemovedGeneration(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	b := f.bind(2)
	f.lease(b, nil, f.now.Add(10*time.Minute))
	ca, ra, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer ra()
	cb, rb, e := f.store.trackIntent(context.Background(), b.Payload.Target, b.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer rb()
	p := f.role.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(f.role)
	p.GenerationHighWater = 2
	p.AllowedGenerations = append(p.AllowedGenerations, ReplicaGenerationRef{Generation: 2, Digest: HashGenerationApprovalV2(f.generations[1])})
	p.OverlapExpiresAt = f.now.Add(time.Minute)
	rolling := f.signRole(p)
	if _, e = f.store.ApplyRole(context.Background(), rolling); e != nil {
		t.Fatal(e)
	}
	// Current role authority changed, so existing callback snapshots are withdrawn;
	// each immutable binding remains valid under the new explicitly allowed set.
	intentCanceled(t, ca)
	intentCanceled(t, cb)
	ca, ra2, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer ra2()
	cb, rb2, e := f.store.trackIntent(context.Background(), b.Payload.Target, b.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer rb2()
	p = rolling.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(rolling)
	p.AllowedGenerations = []ReplicaGenerationRef{{Generation: 2, Digest: HashGenerationApprovalV2(f.generations[1])}}
	p.OverlapExpiresAt = time.Time{}
	removed := f.signRole(p)
	if _, e = f.store.ApplyRole(context.Background(), removed); e != nil {
		t.Fatal(e)
	}
	intentCanceled(t, ca)
	intentCanceled(t, cb)
	p = removed.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(removed)
	p.AllowedGenerations = rolling.Payload.AllowedGenerations
	p.OverlapExpiresAt = f.now.Add(time.Minute)
	if _, e = f.store.ApplyRole(context.Background(), f.signRole(p)); e == nil {
		t.Fatal("removed generation re-added")
	}
	p = removed.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(removed)
	p.Action = "revoke"
	p.RoleEpoch = 2
	p.AllowedGenerations = []ReplicaGenerationRef{}
	revoke := f.signRole(p)
	if _, e = f.store.ApplyRole(context.Background(), revoke); e != nil {
		t.Fatal(e)
	}
	p = revoke.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(revoke)
	p.Action = "allow"
	p.AllowedGenerations = removed.Payload.AllowedGenerations
	if _, e = f.store.ApplyRole(context.Background(), f.signRole(p)); e == nil {
		t.Fatal("revoked epoch reopened")
	}
}
func TestReplicaStoreLeaseRenewalFencesOldContextAndCannotResurrect(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	first := f.lease(a, nil, f.now.Add(10*time.Minute))
	ctx, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	next := f.lease(a, &first, f.now.Add(15*time.Minute))
	intentCanceled(t, ctx)
	bad := next.Payload
	bad.LeaseSequence++
	bad.PreviousLeaseHash = HashReplicaAuthorizationLeaseV3(next)
	bad.Fence = f.fence()
	bad.ExpiresAt = f.now.Add(16 * time.Minute)
	bad.Process.StartBootNS++
	s, e := SignReplicaAuthorizationLeaseV3(bad, "binding", f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyReplicaLease(context.Background(), s); e == nil {
		t.Fatal("lease replaced immutable birth")
	}
	f.now = next.Payload.ExpiresAt
	bad = next.Payload
	bad.LeaseSequence++
	bad.PreviousLeaseHash = HashReplicaAuthorizationLeaseV3(next)
	bad.Fence = f.fence()
	bad.IssuedAt = f.now.Add(-time.Second)
	bad.NotBefore = bad.IssuedAt
	bad.ExpiresAt = f.now.Add(time.Minute)
	s, e = SignReplicaAuthorizationLeaseV3(bad, "binding", f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyReplicaLease(context.Background(), s); e == nil {
		t.Fatal("expired lease resurrected")
	}
}
func TestReplicaStoreCleanRestartVerifiedRebuildAndDetachedSnapshot(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	b := f.bind(2)
	revoke := f.revoke(b)
	if _, e := f.store.ApplyBinding(context.Background(), revoke); e != nil {
		t.Fatal(e)
	}
	before := f.store.snapshot()
	if e := f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenReplicaStore(f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	f.store = reopened
	after, e := reopened.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	x, _ := json.Marshal(before)
	y, _ := json.Marshal(after)
	if !bytes.Equal(x, y) {
		t.Fatal("clean replay changed signed history or head")
	}
	if reopened.view.bindings[b.Payload.BindingID].Current.Payload.Action != "revoke" || reopened.view.owners[replicaOwnerKey(a.Payload.Target, a.Payload.Process)] != a.Payload.BindingID {
		t.Fatal("tombstone/ownership rebuild lost")
	}
	after.Records[0].Payload[0] = '!'
	if bytes.Equal(after.Records[0].Payload, reopened.state.Records[0].Payload) {
		t.Fatal("snapshot aliases internal history")
	}
}
func TestReplicaStoreUncleanAndCorruptRestartDeny(t *testing.T) {
	for _, kind := range []string{"unclean", "tamper", "missing", "duplicate_json", "future_time", "wrong_boot"} {
		t.Run(kind, func(t *testing.T) {
			f := newReplicaStoreFixture(t)
			cfg := f.cfg
			if kind == "unclean" {
				f.store.disk.release()
				f.store.closed = true
			} else {
				if e := f.store.Close(context.Background()); e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(cfg.Directory, replicaStoreFile)
				raw, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				switch kind {
				case "tamper":
					raw = bytes.Replace(raw, []byte(`"generation":1`), []byte(`"generation":9`), 1)
				case "missing":
					if e = os.Remove(path); e != nil {
						t.Fatal(e)
					}
				case "duplicate_json":
					raw = append([]byte(`{"version":2,`), raw[1:]...)
				case "future_time":
					var state ReplicaStoreSnapshot
					if e = json.Unmarshal(raw, &state); e != nil {
						t.Fatal(e)
					}
					state.Records[0].AppliedAt = time.Now().Add(time.Hour).UTC()
					state.Records[0].Hash = replicaRecordHash(state.Instance, state.Records[0])
					raw, _ = json.Marshal(state)
				case "wrong_boot":
					cfg.BootID = "22222222-2222-4222-8222-222222222222"
				}
				if kind != "missing" {
					if e = os.WriteFile(path, raw, 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			if opened, e := OpenReplicaStore(cfg); e == nil {
				_ = opened.Close(context.Background())
				t.Fatal("unclean/corrupt checkpoint accepted")
			}
		})
	}
}
func TestReplicaStoreDirectoryAndLockCustody(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private fixtures only")
	}
	for _, kind := range []string{"symlink", "world_write", "group_write", "foreign_owner", "unsafe_ancestor", "lock_symlink", "lock_hardlink", "state_symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "ledger")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "symlink":
				target := filepath.Join(root, "target")
				if e := os.Mkdir(target, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.Remove(dir); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(target, dir); e != nil {
					t.Fatal(e)
				}
			case "world_write":
				if e := os.Chmod(dir, 0702); e != nil {
					t.Fatal(e)
				}
			case "group_write":
				if e := os.Chmod(dir, 0720); e != nil {
					t.Fatal(e)
				}
			case "foreign_owner":
				if e := os.Chown(dir, 65534, 65534); e != nil {
					t.Fatal(e)
				}
			case "unsafe_ancestor":
				if e := os.Chmod(root, 0777); e != nil {
					t.Fatal(e)
				}
			case "lock_symlink":
				if e := os.Symlink("other", filepath.Join(dir, ".replica-v2.lock")); e != nil {
					t.Fatal(e)
				}
			case "lock_hardlink":
				original := filepath.Join(root, "other")
				if e := os.WriteFile(original, nil, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Link(original, filepath.Join(dir, ".replica-v2.lock")); e != nil {
					t.Fatal(e)
				}
			case "state_symlink":
				if e := os.Symlink("other", filepath.Join(dir, replicaStoreFile)); e != nil {
					t.Fatal(e)
				}
			}
			if d, _, e := openReplicaDisk(dir); e == nil {
				d.failed = true
				d.release()
				t.Fatal("unsafe directory/file accepted")
			}
		})
	}
	f := newReplicaStoreFixture(t)
	if duplicate, _, e := openReplicaDisk(f.cfg.Directory); e == nil {
		duplicate.failed = true
		duplicate.release()
		t.Fatal("two writers acquired custody")
	}
}
func TestReplicaStoreClockContextAndExternalMutationFailClosed(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	intent, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = f.store.Snapshot(canceled); e != context.Canceled {
		t.Fatalf("canceled snapshot=%v", e)
	}
	intentAlive(t, intent)
	f.store.mu.Lock()
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, e := f.store.Snapshot(ctx)
		done <- e
	}()
	select {
	case e := <-done:
		if e != context.DeadlineExceeded {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("queued context blocked")
	}
	f.store.mu.Unlock()
	// Real same-owner out-of-band inode mutation invalidates the retained stamp,
	// cancels intent and permanently keeps the unclean session marker.
	fd, e := unix.Open(filepath.Join(f.cfg.Directory, replicaStoreFile), unix.O_WRONLY|unix.O_APPEND, 0)
	if e != nil {
		t.Fatal(e)
	}
	_, e = unix.Write(fd, []byte(" "))
	unix.Close(fd)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Snapshot(context.Background()); e == nil {
		t.Fatal("external mutation accepted")
	}
	intentCanceled(t, intent)
	if e = f.store.Close(context.Background()); e == nil {
		t.Fatal("faulted close claimed clean")
	}
	if _, e = os.Stat(filepath.Join(f.cfg.Directory, ".replica-v2.active")); e != nil {
		t.Fatal("unclean marker missing")
	}
}

func TestReplicaStoreFencedReplayAndClockHighWater(t *testing.T) {
	f := newReplicaStoreFixture(t)
	p := f.role.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(f.role)
	for _, kind := range []string{"instance", "revision", "hash", "previous"} {
		candidate := p
		candidate.Fence = f.fence()
		switch kind {
		case "instance":
			candidate.Fence.StoreInstance = strings.Repeat("9", 64)
		case "revision":
			candidate.Fence.ExpectedRevision--
		case "hash":
			candidate.Fence.ExpectedHash = strings.Repeat("8", 64)
		case "previous":
			candidate.PreviousHash = strings.Repeat("7", 64)
		}
		signed, e := SignRoleStateV2(candidate, "policy", f.policyKey)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.ApplyRole(context.Background(), signed); e == nil {
			t.Fatalf("%s stale replay accepted", kind)
		}
	}
	before := f.store.state.Hash
	f.now = f.now.Add(-time.Second)
	if _, e := f.store.Snapshot(context.Background()); e == nil {
		t.Fatal("wall clock regression accepted")
	}
	if f.store.state.Hash != before || f.store.failed == nil {
		t.Fatal("clock error changed history or did not latch")
	}
}
func TestReplicaStoreHistoryAndFileBudgets(t *testing.T) {
	f := newReplicaStoreFixture(t)
	// A signed, otherwise valid fresh transition cannot overflow the bounded
	// record index. Simulating a full index avoids thousands of disk/crypto ops.
	original := f.store.state.Records
	f.store.state.Records = make([]ReplicaStoreRecord, MaxReplicaStoreRecords)
	for i := range f.store.state.Records {
		f.store.state.Records[i] = original[0]
	}
	p := f.role.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(f.role)
	signed := f.signRole(p)
	before := f.store.state.Hash
	if _, e := f.store.ApplyRole(context.Background(), signed); e == nil {
		t.Fatal("full retained history accepted new transition")
	}
	if f.store.state.Hash != before || f.store.failed != nil {
		t.Fatal("capacity denial faulted or changed ledger")
	}
	f.store.state.Records = original
	if e := f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	// Real on-disk oversized state is rejected before an unbounded allocation or
	// replay, even though its directory and ownership are otherwise acceptable.
	if e := os.Truncate(filepath.Join(f.cfg.Directory, replicaStoreFile), replicaStoreByteLimit+1); e != nil {
		t.Fatal(e)
	}
	if opened, e := OpenReplicaStore(f.cfg); e == nil {
		_ = opened.Close(context.Background())
		t.Fatal("oversized checkpoint accepted")
	}
}
func TestReplicaStoreHistoricalKeyRetirementPreservesAuditNotAuthority(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	key := f.cfg.Policy.Keys["binding"]
	key.RetiredAt = f.now.Add(time.Nanosecond)
	f.cfg.Policy.Keys["binding"] = key
	if e := f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	opened, e := OpenReplicaStore(f.cfg)
	if e != nil {
		t.Fatalf("valid accepted historical signature lost: %v", e)
	}
	f.store = opened
	if _, _, e = opened.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID); e == nil {
		t.Fatal("retired required origin key restored current authority")
	}
	if len(opened.state.Records) == 0 || opened.view.bindings[a.Payload.BindingID].Initial.Signature != a.Signature {
		t.Fatal("historical origin mutated during retirement replay")
	}
}
func TestReplicaStoreIntentDeadlineDoesNotRequireAnEvent(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.now = time.Now().UTC()
	f.lease(a, nil, f.now.Add(250*time.Millisecond))
	intent, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	select {
	case <-intent.Done():
		if intent.Err() != context.DeadlineExceeded {
			t.Fatal(intent.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lease expiry did not cancel without a new event")
	}
}
func TestReplicaStoreRoleLeaseCannotMutateSetOrExtendGeneration(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	intent, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	role := f.role.Payload
	p := RoleAuthorizationLeaseV2{Version: 2, Target: role.Target, RoleEpoch: role.RoleEpoch, RoleStateHash: HashRoleStateV2(f.role), RoleStateSequence: role.Sequence, GenerationHighWater: role.GenerationHighWater, AllowedGenerations: role.AllowedGenerations, LeaseSequence: 1, Fence: f.fence(), IssuedAt: f.now.Add(-time.Second), NotBefore: f.now.Add(-time.Second), ExpiresAt: f.now.Add(45 * time.Minute)}
	first, e := SignRoleAuthorizationLeaseV2(p, "policy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyRoleLease(context.Background(), first); e != nil {
		t.Fatal(e)
	}
	intentCanceled(t, intent)
	p.LeaseSequence = 2
	p.PreviousLeaseHash = HashRoleAuthorizationLeaseV2(first)
	p.Fence = f.fence()
	p.ExpiresAt = f.now.Add(50 * time.Minute)
	second, e := SignRoleAuthorizationLeaseV2(p, "policy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyRoleLease(context.Background(), second); e != nil {
		t.Fatal(e)
	}
	p.LeaseSequence = 3
	p.PreviousLeaseHash = HashRoleAuthorizationLeaseV2(second)
	p.Fence = f.fence()
	p.ExpiresAt = f.now.Add(2 * time.Hour)
	bad, e := SignRoleAuthorizationLeaseV2(p, "policy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyRoleLease(context.Background(), bad); e == nil {
		t.Fatal("role lease extended independent generation approval")
	}
	p.ExpiresAt = f.now.Add(55 * time.Minute)
	p.AllowedGenerations = []ReplicaGenerationRef{{Generation: 2, Digest: HashGenerationApprovalV2(f.generations[1])}}
	p.GenerationHighWater = 2
	bad, e = SignRoleAuthorizationLeaseV2(p, "policy", f.policyKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyRoleLease(context.Background(), bad); e == nil {
		t.Fatal("role lease silently changed allowed generations")
	}
}

func TestReplicaStoreWriteUncertaintyCancelsBeforeErrorAndRetainsCustody(t *testing.T) {
	if os.Getenv("XHELIX_REPLICA_FSIZE_CHILD") != "1" {
		if os.Geteuid() != 0 {
			t.Skip("root protected subprocess fixtures only")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplicaStoreWriteUncertaintyCancelsBeforeErrorAndRetainsCustody$", "-test.count=1")
		command.Env = append(os.Environ(), "XHELIX_REPLICA_FSIZE_CHILD=1")
		output, e := command.CombinedOutput()
		if e != nil {
			t.Fatalf("owned file-limit subprocess: %v: %s", e, output)
		}
		return
	}
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	intent, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	revoke := f.revoke(a)
	before := f.store.snapshot()
	var limits unix.Rlimit
	if e = unix.Getrlimit(unix.RLIMIT_FSIZE, &limits); e != nil {
		t.Fatal(e)
	}
	signal.Ignore(syscall.SIGXFSZ)
	if e = unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 16, Max: limits.Max}); e != nil {
		t.Fatal(e)
	}
	_, writeErr := f.store.ApplyBinding(context.Background(), revoke)
	if e = unix.Setrlimit(unix.RLIMIT_FSIZE, &limits); e != nil {
		t.Fatal(e)
	}
	if writeErr == nil {
		t.Fatal("actual bounded-file write failure claimed success")
	}
	intentCanceled(t, intent)
	if f.store.failed == nil || !f.store.disk.failed || f.store.state.Hash != before.Hash {
		t.Fatal("uncertain persistence did not latch or published new intent")
	}
	if e = f.store.Close(context.Background()); e == nil {
		t.Fatal("faulted write closed cleanly")
	}
	if _, e = os.Stat(filepath.Join(f.cfg.Directory, ".replica-v2.active")); e != nil {
		t.Fatal("write failure discarded unclean marker")
	}
	if opened, e := OpenReplicaStore(f.cfg); e == nil {
		_ = opened.Close(context.Background())
		t.Fatal("uncertain write reopened automatically")
	}
}
func TestReplicaStoreConcurrentFencedWritersOneWins(t *testing.T) {
	f := newReplicaStoreFixture(t)
	fence := f.fence()
	g := f.generations[0]
	var candidates []SignedLifetimeBindingV2
	for index := 1; index <= 2; index++ {
		p := LifetimeBindingV2{Version: 2, Target: g.Payload.Target, RoleEpoch: 1, BindingID: strings.Repeat(string(rune('a'+index)), 64), Generation: 1, GenerationDigest: HashGenerationApprovalV2(g), DeploymentDigest: g.Payload.DeploymentDigest, Process: ProcessRef{PID: uint32(300 + index), StartBootNS: uint64(2000 + index), CgroupID: uint64(100 + index)}, StartTicks: 22, UID: 10001, GID: 10001, SessionNonce: strings.Repeat(string(rune('d'+index)), 64), Sequence: 1, Action: "bind", Fence: fence, IssuedAt: f.now.Add(-time.Second), ExpiresAt: f.now.Add(time.Minute)}
		s, e := SignLifetimeBindingV2(p, "binding", f.bindingKey)
		if e != nil {
			t.Fatal(e)
		}
		candidates = append(candidates, s)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, candidate := range candidates {
		go func(s SignedLifetimeBindingV2) {
			<-start
			_, e := f.store.ApplyBinding(context.Background(), s)
			results <- e
		}(candidate)
	}
	close(start)
	wins := 0
	for range candidates {
		if e := <-results; e == nil {
			wins++
		}
	}
	if wins != 1 || len(f.store.view.bindings) != 1 || f.store.state.Revision != fence.ExpectedRevision+1 {
		t.Fatal("concurrent stale fence permitted multiple commits")
	}
}

func TestReplicaStoreObservedExpiryCannotBeRolledBack(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	lease := f.lease(a, nil, f.now.Add(10*time.Minute))
	f.now = lease.Payload.ExpiresAt
	if _, e := f.store.Snapshot(context.Background()); e != nil {
		t.Fatal(e)
	}
	f.now = f.now.Add(-time.Minute)
	p := lease.Payload
	p.LeaseSequence++
	p.PreviousLeaseHash = HashReplicaAuthorizationLeaseV3(lease)
	p.Fence = f.fence()
	p.IssuedAt = f.now.Add(-time.Second)
	p.NotBefore = p.IssuedAt
	p.ExpiresAt = f.now.Add(2 * time.Minute)
	signed, e := SignReplicaAuthorizationLeaseV3(p, "binding", f.bindingKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyReplicaLease(context.Background(), signed); e == nil || f.store.failed == nil {
		t.Fatal("observed terminal expiry renewed after wall clock rollback")
	}
}
func TestReplicaStoreCleanClosePersistsObservedTimeHighWater(t *testing.T) {
	f := newReplicaStoreFixture(t)
	before := f.store.state.Revision
	f.now = f.now.Add(time.Minute)
	if _, e := f.store.Snapshot(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := f.store.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if f.store.state.Revision != before+1 || f.store.state.Records[len(f.store.state.Records)-1].Kind != "clock" {
		t.Fatal("clean close omitted observed time checkpoint")
	}
	// The real wall clock is deliberately earlier than this controlled observed
	// time. The clean marker alone must not reset the retained time high-water.
	if opened, e := OpenReplicaStore(f.cfg); e == nil {
		_ = opened.Close(context.Background())
		t.Fatal("restart forgot cleanly retained observed time")
	}
}

func TestReplicaStoreExpiredOverlapCannotReviveOldGeneration(t *testing.T) {
	f := newReplicaStoreFixture(t)
	p := f.role.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(f.role)
	p.GenerationHighWater = 2
	p.AllowedGenerations = append(p.AllowedGenerations, ReplicaGenerationRef{Generation: 2, Digest: HashGenerationApprovalV2(f.generations[1])})
	p.OverlapExpiresAt = f.now.Add(time.Minute)
	rolling := f.signRole(p)
	if _, e := f.store.ApplyRole(context.Background(), rolling); e != nil {
		t.Fatal(e)
	}
	f.now = p.OverlapExpiresAt
	p = rolling.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(rolling)
	p.OverlapExpiresAt = f.now.Add(time.Minute)
	if _, e := f.store.ApplyRole(context.Background(), f.signRole(p)); e == nil {
		t.Fatal("expired old generation resurrected by extending overlap")
	}
}

func TestReplicaStoreReplacementRoleKeyCannotWashRetiredOrigin(t *testing.T) {
	f := newReplicaStoreFixture(t)
	_, oldKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	grant := f.store.cfg.Policy.Keys["policy"]
	grant.PublicKey = oldKey.Public().(ed25519.PublicKey)
	grant.Purposes = []ReplicaPurpose{ReplicaPurposeRole}
	grant.RetiredAt = f.now.Add(time.Minute)
	f.store.cfg.Policy.Keys["old-role"] = grant
	p := f.role.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(f.role)
	p.Fence = f.fence()
	oldRole, e := SignRoleStateV2(p, "old-role", oldKey)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.ApplyRole(context.Background(), oldRole); e != nil {
		t.Fatal(e)
	}
	a := f.bind(1)
	f.lease(a, nil, f.now.Add(10*time.Minute))
	if f.store.view.bindings[a.Payload.BindingID].OriginRole.Signer != "old-role" {
		t.Fatal("initial binding did not derive origin role from authenticated current state")
	}
	p = oldRole.Payload
	p.Sequence++
	p.PreviousHash = HashRoleStateV2(oldRole)
	replacement := f.signRole(p)
	if _, e = f.store.ApplyRole(context.Background(), replacement); e != nil {
		t.Fatal(e)
	}
	intent, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	f.now = grant.RetiredAt
	if _, e = f.store.Snapshot(context.Background()); e != nil {
		t.Fatal(e)
	}
	intentCanceled(t, intent)
	if _, _, e = f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID); e == nil {
		t.Fatal("replacement current role washed retired initial role authority")
	}
}
func TestReplicaStoreReleasedDeadlineObservationCannotBeForgotten(t *testing.T) {
	f := newReplicaStoreFixture(t)
	a := f.bind(1)
	f.now = time.Now().UTC()
	f.lease(a, nil, f.now.Add(200*time.Millisecond))
	intent, release, e := f.store.trackIntent(context.Background(), a.Payload.Target, a.Payload.BindingID)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-intent.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("intent did not expire")
	}
	release()
	// f.now still precedes the observed monotonic deadline. Releasing the handle
	// must not discard that observation and permit a rollback renewal.
	if _, e = f.store.Snapshot(context.Background()); e == nil || f.store.failed == nil {
		t.Fatal("released expired intent lost observed high-water")
	}
}
