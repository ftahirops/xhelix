package secretrelease

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// These fixtures test exact semantic joins and private-proof lifecycle only.
// They deliberately make no real kernel/provider admission or readiness claim.
func replicaProviderIdentityFixture(t *testing.T) (workloadidentity.ObservedReplicaProcess, NativeGrantV3, SignedReplicaConfinementAdmissionV3, SignedReplicaLaunchOriginV3, ConfinementRoleFloor) {
	t.Helper()
	f := newReplicaOriginV3Fixture(t)
	i := f.origin.Origin.Identity
	e := f.origin.Origin.Evidence
	floor := ConfinementRoleFloor{Version: 2, Role: ConfinementRole{NodeID: i.Target.NodeID, BootID: i.Target.BootID, Scope: i.Target.Scope, Generation: i.Generation, DeploymentDigest: i.DeploymentDigest, UID: i.UID, GID: i.GID}, Profile: "worker", ProfileDirectory: "worker", KernelSHA256: strings.Repeat("a", 64), Contract: AppArmorInheritanceContract, HelperSHA256: e.HelperSHA256, AppSHA256: e.AppSHA256, LauncherSigner: f.origin.Signer, IssuedAt: f.at.Add(-time.Minute), ExpiresAt: f.at.Add(time.Hour)}
	i.ConfinementFloorDigest = ConfinementRoleFloorDigest(floor)
	generation, err := workloadidentity.SignGenerationApprovalV2(workloadidentity.GenerationApprovalV2{Version: 2, Target: i.Target, RoleEpoch: i.RoleEpoch, Generation: i.Generation, DeploymentDigest: i.DeploymentDigest, UID: i.UID, GID: i.GID, ConfinementFloorDigest: i.ConfinementFloorDigest, HelperSHA256: e.HelperSHA256, AppSHA256: e.AppSHA256, CgroupIDs: []uint64{i.Process.CgroupID}, IssuedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}, "generation", f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	i.GenerationApprovalDigest = workloadidentity.HashGenerationApprovalV2(generation)
	fence := workloadidentity.ReplicaFence{StoreInstance: strings.Repeat("3", 64), ExpectedRevision: 1, ExpectedHash: strings.Repeat("4", 64)}
	binding, err := workloadidentity.SignLifetimeBindingV2(workloadidentity.LifetimeBindingV2{Version: 2, Target: i.Target, RoleEpoch: i.RoleEpoch, BindingID: i.BindingID, Generation: i.Generation, GenerationDigest: i.GenerationApprovalDigest, DeploymentDigest: i.DeploymentDigest, Process: i.Process, StartTicks: i.StartTicks, UID: i.UID, GID: i.GID, SessionNonce: i.SessionNonce, Sequence: 1, Action: "bind", Fence: fence, IssuedAt: f.at, ExpiresAt: f.at.Add(time.Hour)}, "binding", f.launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	i.LifetimeAdmissionDigest = workloadidentity.HashLifetimeBindingV2(binding)
	admission := f.admission.Admission
	admission.Identity = i
	a, err := SignReplicaConfinementAdmissionV3(admission, f.admission.Signer, f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	origin := f.origin.Origin
	origin.Identity = i
	origin.AdmissionDigest = HashReplicaConfinementAdmissionV3(a)
	o, err := SignReplicaLaunchOriginV3(origin, f.origin.Signer, f.launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := workloadidentity.SignReplicaAuthorizationLeaseV3(workloadidentity.ReplicaAuthorizationLeaseV3{Version: 3, Target: i.Target, RoleEpoch: i.RoleEpoch, BindingID: i.BindingID, Generation: i.Generation, GenerationDigest: i.GenerationApprovalDigest, LifetimeDigest: i.LifetimeAdmissionDigest, OriginDigest: HashReplicaLaunchOriginV3(o), Process: i.Process, SessionNonce: i.SessionNonce, LeaseSequence: 1, Fence: fence, IssuedAt: f.at, NotBefore: f.at, ExpiresAt: f.at.Add(time.Hour)}, "binding", f.launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	signed, _, _ := nativeGrantV3Fixture(t)
	g := signed.Grant
	g.GenerationApprovalDigest = i.GenerationApprovalDigest
	g.LifetimeAdmissionDigest = i.LifetimeAdmissionDigest
	g.VerifiedOriginDigest = lease.Payload.OriginDigest
	id := workloadidentity.ObservedReplicaProcess{NodeID: i.Target.NodeID, BootID: i.Target.BootID, RegistryRevision: 1, LedgerInstance: fence.StoreInstance, LedgerRevision: 2, MigrationDigest: strings.Repeat("7", 64), Binding: binding, Generation: generation, Lease: lease, RoleLeaseDigest: strings.Repeat("8", 64), Observation: workloadidentity.Observation{UID: i.UID, BootID: i.Target.BootID, ProcessRef: i.Process, EventBootNS: i.Process.StartBootNS + 1}}
	return id, g, a, o, floor
}

func TestReplicaProviderIdentityJoinsExactGrantOriginAndFloor(t *testing.T) {
	id, g, a, o, floor := replicaProviderIdentityFixture(t)
	if err := matchReplicaGrantIdentity(id, g); err != nil {
		t.Fatal(err)
	}
	if err := matchReplicaOriginIdentity(id, g, a, o); err != nil {
		t.Fatal(err)
	}
	if err := matchReplicaRoleFloor(id, o.Origin, floor); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*NativeGrantV3){
		"tenant": func(g *NativeGrantV3) { g.Target.Scope.Tenant = "other" }, "role": func(g *NativeGrantV3) { g.Target.Scope.Role = "other" }, "epoch": func(g *NativeGrantV3) { g.RoleEpoch++ }, "generation": func(g *NativeGrantV3) { g.Generation++ }, "approval": func(g *NativeGrantV3) { g.GenerationApprovalDigest = strings.Repeat("9", 64) }, "binding": func(g *NativeGrantV3) { g.BindingID = strings.Repeat("9", 64) }, "lifetime": func(g *NativeGrantV3) { g.LifetimeAdmissionDigest = strings.Repeat("9", 64) }, "origin": func(g *NativeGrantV3) { g.VerifiedOriginDigest = strings.Repeat("9", 64) }, "process-birth": func(g *NativeGrantV3) { g.Process.StartBootNS++ }, "cgroup": func(g *NativeGrantV3) { g.Process.CgroupID++ }, "uid": func(g *NativeGrantV3) { g.UID++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := g
			change(&changed)
			if matchReplicaGrantIdentity(id, changed) == nil {
				t.Fatal("different actual identity accepted")
			}
		})
	}
	other := a
	other.Signature = o.Signature
	if matchReplicaOriginIdentity(id, g, other, o) == nil {
		t.Fatal("origin accepted another signed admission envelope")
	}
	changed := floor
	changed.Role.GID++
	if matchReplicaRoleFloor(id, o.Origin, changed) == nil {
		t.Fatal("different independent confinement floor accepted")
	}
}

func TestReplicaAdmissionMarkerRejectsEscapeReuseSubstitutionAndWithdrawal(t *testing.T) {
	id, g, _, _, _ := replicaProviderIdentityFixture(t)
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &NativeReplicaProvider{ctx: lifetime, cancel: cancel, active: make(map[uint64]*replicaAdmissionToken)}
	pin := &PinnedPeer{}
	var escaped context.Context
	err := p.withReplicaAdmission(context.Background(), pin, id, g, func(ctx context.Context, actual workloadidentity.ObservedReplicaProcess) error {
		escaped = ctx
		changed := g
		changed.ObjectHash = strings.Repeat("0", 64)
		if p.takeReplicaAdmission(ctx, actual, changed) == nil {
			t.Fatal("different resource consumed admission")
		}
		changedID := actual
		changedID.Binding.Payload.BindingID = strings.Repeat("0", 64)
		if p.takeReplicaAdmission(ctx, changedID, g) == nil {
			t.Fatal("different replica consumed admission")
		}
		derived, stop := context.WithCancel(context.Background())
		stop()
		if p.takeReplicaAdmission(propagateReplicaAdmission(derived, ctx), actual, g) == nil {
			t.Fatal("canceled caller consumed admission")
		}
		if err := p.takeReplicaAdmission(ctx, actual, g); err != nil {
			return err
		}
		if p.takeReplicaAdmission(ctx, actual, g) == nil {
			t.Fatal("reused admission consumed twice")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.takeReplicaAdmission(escaped, id, g) == nil {
		t.Fatal("escaped callback retained admission")
	}
	if len(p.active) != 0 {
		t.Fatal("callback admission did not join")
	}
	physical, withdraw := context.WithCancel(context.Background())
	err = p.withReplicaAdmission(physical, pin, id, g, func(ctx context.Context, actual workloadidentity.ObservedReplicaProcess) error {
		withdraw()
		if p.takeReplicaAdmission(propagateReplicaAdmission(context.Background(), ctx), actual, g) == nil {
			t.Fatal("replacement background context erased physical withdrawal")
		}
		return ctx.Err()
	})
	if err == nil {
		t.Fatal("withdrawn callback returned clean")
	}
}

func TestReplicaProviderCloseCancelsBeforeJoiningBorrow(t *testing.T) {
	lifetime, cancel := context.WithCancel(context.Background())
	p := &NativeReplicaProvider{ctx: lifetime, cancel: cancel, active: make(map[uint64]*replicaAdmissionToken)}
	unlock, err := p.lockRead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	retained, stop := intersectAdmission(context.Background(), p.ctx)
	defer stop()
	short, done := context.WithTimeout(context.Background(), 10*time.Millisecond)
	err = p.Close(short)
	done()
	if err == nil {
		unlock()
		t.Fatal("close abandoned an active provider borrow")
	}
	if retained.Err() != context.Canceled {
		unlock()
		t.Fatal("close waited for join without canceling callback")
	}
	if _, err := p.lockRead(context.Background()); err == nil {
		unlock()
		t.Fatal("closing provider admitted a new callback")
	}
	unlock()
	if err := p.Close(context.Background()); err != nil {
		t.Fatal("retry failed to join retained provider borrow", err)
	}
}

func TestReplicaProviderOriginOwnerRejectsSameLabelDifferentLauncherKey(t *testing.T) {
	_, _, _, origin, floor := replicaProviderIdentityFixture(t)
	f := newReplicaOriginV3Fixture(t)
	key := f.launcherKey.Public().(ed25519.PublicKey)
	c := &AppArmorConfinement{cfg: AppArmorConfinementConfig{RoleFloors: []SignedConfinementRoleFloor{{Floor: floor}}, LauncherKeys: map[string]ed25519.PublicKey{origin.Signer: append(ed25519.PublicKey(nil), key...)}, HostNamespaces: origin.Origin.Evidence.HostNamespaces}}
	i := origin.Origin.Identity
	origins := &ReplicaOriginStore{cfg: ReplicaOriginStoreConfig{LauncherKeys: map[string]ReplicaOriginKey{origin.Signer: {PublicKey: append(ed25519.PublicKey(nil), key...)}}, Floors: []ReplicaOriginFloor{{Target: i.Target, RoleEpoch: i.RoleEpoch, Generation: i.Generation, GenerationApprovalDigest: i.GenerationApprovalDigest, DeploymentDigest: i.DeploymentDigest, ConfinementFloorDigest: i.ConfinementFloorDigest, UID: i.UID, GID: i.GID, CgroupIDs: []uint64{i.Process.CgroupID}, HelperSHA256: origin.Origin.Evidence.HelperSHA256, AppSHA256: origin.Origin.Evidence.AppSHA256, HostNamespaces: origin.Origin.Evidence.HostNamespaces, LauncherSigner: origin.Signer}}}}
	if err := validateReplicaOriginOwner(c, origins); err != nil {
		t.Fatal(err)
	}
	changed := origins.cfg.LauncherKeys[origin.Signer]
	changed.PublicKey[0] ^= 1
	origins.cfg.LauncherKeys[origin.Signer] = changed
	if validateReplicaOriginOwner(c, origins) == nil {
		t.Fatal("signer label substituted another launcher key")
	}
	changed.PublicKey = append(ed25519.PublicKey(nil), key...)
	origins.cfg.LauncherKeys[origin.Signer] = changed
	origins.cfg.Floors[0].HostNamespaces.User++
	if validateReplicaOriginOwner(c, origins) == nil {
		t.Fatal("origin store silently changed independently approved namespace")
	}
}

type replicaProviderExpiredNoTimer struct{ context.Context }

func (replicaProviderExpiredNoTimer) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestReplicaProviderContendedLocksRespectDeadlineWithoutTimerWakeup(t *testing.T) {
	for _, mode := range []string{"admission", "close"} {
		t.Run(mode, func(t *testing.T) {
			lifetime, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &NativeReplicaProvider{ctx: lifetime, cancel: cancel}
			p.mu.Lock()
			result := make(chan error, 1)
			go func() {
				ctx := replicaProviderExpiredNoTimer{context.Background()}
				if mode == "close" {
					result <- p.Close(ctx)
					return
				}
				unlock, err := p.lockRead(ctx)
				if unlock != nil {
					unlock()
				}
				result <- err
			}()
			select {
			case err := <-result:
				p.mu.Unlock()
				if err != context.DeadlineExceeded {
					t.Fatal("absolute deadline was ignored", err)
				}
			case <-time.After(time.Second):
				p.mu.Unlock()
				<-result
				t.Fatal("contended lock waited for absent timer wakeup")
			}
		})
	}
}
