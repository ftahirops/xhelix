//go:build linux

package secretrelease

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func replicaPhysicalFixture(t *testing.T) (workloadidentity.ObservedReplicaProcess, ReplicaLaunchOriginV3, ConfinementRoleFloor, PeerSnapshot) {
	t.Helper()
	f := newReplicaOriginV3Fixture(t)
	n := f.origin.Origin.Identity
	floor := ConfinementRoleFloor{Version: 2, Role: ConfinementRole{NodeID: n.Target.NodeID, BootID: n.Target.BootID, Scope: n.Target.Scope, Generation: n.Generation, DeploymentDigest: n.DeploymentDigest, UID: n.UID, GID: n.GID}, Profile: "replica-reader", ProfileDirectory: "replica-reader.1", KernelSHA256: strings.Repeat("a", 64), Contract: AppArmorInheritanceContract, HelperSHA256: f.origin.Origin.Evidence.HelperSHA256, AppSHA256: f.origin.Origin.Evidence.AppSHA256, LauncherSigner: "launcher", IssuedAt: f.admission.Admission.IssuedAt, ExpiresAt: f.admission.Admission.ExpiresAt}
	n.ConfinementFloorDigest = ConfinementRoleFloorDigest(floor)
	g, err := workloadidentity.SignGenerationApprovalV2(workloadidentity.GenerationApprovalV2{Version: 2, Target: n.Target, RoleEpoch: n.RoleEpoch, Generation: n.Generation, DeploymentDigest: n.DeploymentDigest, UID: n.UID, GID: n.GID, ConfinementFloorDigest: n.ConfinementFloorDigest, HelperSHA256: floor.HelperSHA256, AppSHA256: floor.AppSHA256, CgroupIDs: []uint64{n.Process.CgroupID}, IssuedAt: floor.IssuedAt, ExpiresAt: floor.ExpiresAt}, "policy", f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	n.GenerationApprovalDigest = workloadidentity.HashGenerationApprovalV2(g)
	fence := f.admission.Admission.Fence
	b, err := workloadidentity.SignLifetimeBindingV2(workloadidentity.LifetimeBindingV2{Version: 2, Target: n.Target, RoleEpoch: n.RoleEpoch, BindingID: n.BindingID, Generation: n.Generation, GenerationDigest: n.GenerationApprovalDigest, DeploymentDigest: n.DeploymentDigest, Process: n.Process, StartTicks: n.StartTicks, UID: n.UID, GID: n.GID, SessionNonce: n.SessionNonce, Sequence: 1, Action: "bind", Fence: fence, IssuedAt: floor.IssuedAt, ExpiresAt: floor.ExpiresAt}, "binding", f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	n.LifetimeAdmissionDigest = workloadidentity.HashLifetimeBindingV2(b)
	a := f.admission.Admission
	a.Identity = n
	admission, err := SignReplicaConfinementAdmissionV3(a, f.admission.Signer, f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	o := f.origin.Origin
	o.Identity = n
	o.AdmissionDigest = HashReplicaConfinementAdmissionV3(admission)
	origin, err := SignReplicaLaunchOriginV3(o, f.origin.Signer, f.launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := workloadidentity.SignReplicaAuthorizationLeaseV3(workloadidentity.ReplicaAuthorizationLeaseV3{Version: 3, Target: n.Target, RoleEpoch: n.RoleEpoch, BindingID: n.BindingID, Generation: n.Generation, GenerationDigest: n.GenerationApprovalDigest, LifetimeDigest: n.LifetimeAdmissionDigest, OriginDigest: HashReplicaLaunchOriginV3(origin), Process: n.Process, SessionNonce: n.SessionNonce, LeaseSequence: 1, Fence: fence, IssuedAt: o.IssuedAt, NotBefore: o.IssuedAt, ExpiresAt: o.ExpiresAt}, "binding", f.admissionKey)
	if err != nil {
		t.Fatal(err)
	}
	id := workloadidentity.ObservedReplicaProcess{NodeID: n.Target.NodeID, BootID: n.Target.BootID, RegistryRevision: 1, LedgerInstance: fence.StoreInstance, LedgerRevision: 2, MigrationDigest: strings.Repeat("b", 64), RoleLeaseDigest: strings.Repeat("c", 64), Observation: workloadidentity.Observation{UID: n.UID, ProcessRef: n.Process, BootID: n.Target.BootID, EventBootNS: n.Process.StartBootNS + 100}, Binding: b, Generation: g, Lease: lease}
	snapshot := PeerSnapshot{Peer: Peer{PID: n.Process.PID, UID: n.UID, PinnedAtBootNS: n.Process.StartBootNS + 10}, BootID: n.Target.BootID, StartTicks: n.StartTicks, CgroupID: n.Process.CgroupID}
	return id, origin.Origin, floor, snapshot
}

func TestReplicaPhysicalTupleBindsExactLineageAndFloorFacts(t *testing.T) {
	id, origin, floor, _ := replicaPhysicalFixture(t)
	if err := replicaPhysicalTuple(id, origin, floor); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tenant", "epoch", "generation", "approval", "lifetime", "session", "uid", "gid", "cgroup", "birth", "floor", "helper", "app", "contract", "profile", "migration", "lease", "legacyversion"} {
		t.Run(name, func(t *testing.T) {
			view := id
			o := origin
			f := floor
			switch name {
			case "tenant":
				view.Binding.Payload.Target.Scope.Tenant = "victim"
			case "epoch":
				view.Lease.Payload.RoleEpoch++
			case "generation":
				view.Generation.Payload.Generation++
			case "approval":
				o.Identity.GenerationApprovalDigest = strings.Repeat("f", 64)
			case "lifetime":
				o.Identity.LifetimeAdmissionDigest = strings.Repeat("f", 64)
			case "session":
				view.Binding.Payload.SessionNonce = strings.Repeat("f", 64)
			case "uid":
				view.Observation.UID++
			case "gid":
				view.Binding.Payload.GID++
			case "cgroup":
				view.Observation.CgroupID++
			case "birth":
				view.Observation.StartBootNS++
			case "floor":
				f.KernelSHA256 = strings.Repeat("f", 64)
			case "helper":
				o.Evidence.HelperSHA256 = strings.Repeat("f", 64)
			case "app":
				view.Generation.Payload.AppSHA256 = strings.Repeat("f", 64)
			case "contract":
				f.Contract = "permissive"
			case "profile":
				f.Profile = "unconfined"
			case "migration":
				view.MigrationDigest = ""
			case "lease":
				view.Lease.Payload.LifetimeDigest = strings.Repeat("f", 64)
			case "legacyversion":
				view.Binding.Payload.Version = 1
			}
			if replicaPhysicalTuple(view, o, f) == nil {
				t.Fatal("mismatched physical lineage accepted")
			}
		})
	}
	facts := replicaPhysicalFacts(origin.Evidence)
	if facts.FloorDigest != "" || facts.BindingDigest != "" || facts.SessionNonce != "" {
		t.Fatal("fact adapter created legacy authority")
	}
	if facts.AppSHA256 != floor.AppSHA256 || facts.HelperSHA256 != floor.HelperSHA256 || facts.ParentProcess != origin.Evidence.ParentProcess {
		t.Fatal("physical facts lost in helper adapter")
	}
}

func TestReplicaPhysicalSnapshotRequiresOriginalPostPinExactLifetime(t *testing.T) {
	id, origin, _, snapshot := replicaPhysicalFixture(t)
	now := id.Observation.EventBootNS + 100
	if err := replicaPhysicalSnapshot(snapshot, id, origin, now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"prepin", "stale", "future", "wrongticks", "wronguid", "wrongcgroup", "wrongpid", "wrongboot", "ambiguous", "wrongbirth"} {
		t.Run(name, func(t *testing.T) {
			s := snapshot
			o := id
			clock := now
			switch name {
			case "prepin":
				s.Peer.PinnedAtBootNS = o.Observation.EventBootNS
			case "stale":
				clock = o.Observation.EventBootNS + uint64(30*time.Second)
			case "future":
				clock = o.Observation.EventBootNS - 1
			case "wrongticks":
				s.StartTicks++
			case "wronguid":
				s.Peer.UID++
			case "wrongcgroup":
				s.CgroupID++
			case "wrongpid":
				s.Peer.PID++
			case "wrongboot":
				s.BootID = "11111111-1111-1111-1111-111111111111"
			case "ambiguous":
				o.Observation.Ambiguous = true
			case "wrongbirth":
				o.Observation.StartBootNS++
			}
			if replicaPhysicalSnapshot(s, o, origin, clock) == nil {
				t.Fatal("unqualified original sender accepted")
			}
		})
	}
}

func TestReplicaPhysicalContextDirectChecksAndEscapes(t *testing.T) {
	var calls atomic.Int32
	dead := atomic.Bool{}
	ctx := newReplicaPhysicalContext(context.Background(), func() error {
		calls.Add(1)
		if dead.Load() {
			return errors.New("kernel boundary gone")
		}
		return nil
	})
	if ctx.Err() != nil || calls.Load() != 1 {
		t.Fatal("live physical predicate not checked")
	}
	dead.Store(true)
	if ctx.Err() == nil {
		t.Fatal("dead physical boundary waited for poll scheduling")
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("physical failure did not synchronously withdraw Done")
	}
	ctx.close()
	before := calls.Load()
	if ctx.Err() == nil || calls.Load() != before {
		t.Fatal("escaped context reused a closed physical predicate")
	}
	// A policy source can expose Err without delivering its Done wakeup yet.
	policy := &replicaPhysicalErrContext{Context: context.Background()}
	direct := newReplicaPhysicalContext(policy, func() error { t.Fatal("withdrawn policy reached physical check"); return nil })
	defer direct.close()
	policy.revoked.Store(true)
	if direct.Err() != context.Canceled {
		t.Fatal("policy withdrawal depended on Done scheduling")
	}
	// A caller's absolute deadline must hold even when no timer has delivered
	// its Done wakeup. This fixture never schedules a timer at all.
	deadline := &replicaPhysicalDeadlineContext{Context: context.Background(), deadline: time.Now().Add(-time.Second)}
	expired := newReplicaPhysicalContext(deadline, func() error { t.Fatal("expired authority reached kernel reads"); return nil })
	defer expired.close()
	if expired.Err() != context.DeadlineExceeded {
		t.Fatal("physical deadline depended on timer scheduling")
	}
	if err := replicaPhysicalLock(deadline, func() bool { t.Fatal("expired authority entered lock admission"); return true }); err != context.DeadlineExceeded {
		t.Fatal("lock admission ignored absolute deadline", err)
	}
}

func TestReplicaPhysicalContextCloseJoinsConcurrentChecks(t *testing.T) {
	entered, release, checked, closed := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	ctx := newReplicaPhysicalContext(context.Background(), func() error { close(entered); <-release; return nil })
	go func() { _ = ctx.Err(); close(checked) }()
	<-entered
	go func() { ctx.close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("physical context close abandoned concurrent kernel check")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	select {
	case <-checked:
	case <-time.After(time.Second):
		t.Fatal("kernel check did not join")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("context close did not join")
	}
	if ctx.Err() != context.Canceled {
		t.Fatal("escaped context survived boundary close")
	}
}

func TestReplicaPhysicalBoundaryLockAdmissionHonorsCancellation(t *testing.T) {
	for _, which := range []string{"pin", "observer"} {
		t.Run(which, func(t *testing.T) {
			o := &PeerObserver{}
			o.nativeReady.Store(true)
			p := &PinnedPeer{observer: o}
			if which == "pin" {
				p.mu.Lock()
				defer p.mu.Unlock()
			} else {
				o.mu.Lock()
				defer o.mu.Unlock()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer cancel()
			if err := withReplicaPinnedBoundary(ctx, p, func() error { t.Fatal("canceled lock waiter entered boundary"); return nil }); err == nil {
				t.Fatal("lock wait ignored deadline")
			}
		})
	}
	// The original boundary holds the actual pin, so final Err/check routines do
	// not take p.mu recursively. A regular cooperative callback can run while
	// both retained locks remain held, and cancellation does not abandon them.
	o := &PeerObserver{}
	o.nativeReady.Store(true)
	p := &PinnedPeer{observer: o}
	if err := withReplicaPinnedBoundary(context.Background(), p, func() error {
		if p.mu.TryLock() {
			p.mu.Unlock()
			t.Fatal("pin lock not retained")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !p.mu.TryLock() {
		t.Fatal("pin lock leaked")
	}
	p.mu.Unlock()
}

func TestReplicaPhysicalPublicPathRejectsFakeKernelAndObserver(t *testing.T) {
	id, origin, floor, _ := replicaPhysicalFixture(t)
	if withReplicaPhysicalPeer(context.Background(), &confinementFixtureKernel{}, nil, id, origin, floor, func(context.Context) error { t.Fatal("fake kernel entered action"); return nil }) == nil {
		t.Fatal("fixture backend credited as production kernel")
	}
	if _, err := actualReplicaObserver(&confinementFixtureKernel{}, nil); err == nil {
		t.Fatal("fixture backend supplied actual observer")
	}
	k := &appArmorKernel{observer: &PeerObserver{}}
	other := &PinnedPeer{observer: &PeerObserver{}}
	if k.withReplicaPeer(context.Background(), other, id, origin, floor, func(context.Context) error { t.Fatal("foreign original pin entered action"); return nil }) == nil {
		t.Fatal("original pin observer affinity ignored")
	}
	// Temp files cannot establish proc/securityfs/AAFS kernel provenance, even
	// when a same-package negative fixture sets all metadata availability flags.
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	k.observer = &PeerObserver{proc: fd, cgroup: fd, bootID: origin.Identity.Target.BootID}
	k.observer.nativeReady.Store(true)
	k.probe = &socketTestProbe{boot: k.observer.bootID}
	k.security = fd
	k.sys = fd
	k.profiles = fd
	if err := k.replicaPhysicalRoots(); err == nil || !strings.Contains(err.Error(), "genuine protected") {
		t.Fatalf("ordinary filesystem impersonated kernel roots: %v", err)
	}
}

func TestReplicaPhysicalSharedHealthRequiresActualOwnerAndCancellation(t *testing.T) {
	if err := checkReplicaPhysicalHealth(context.Background(), &confinementFixtureKernel{}); err == nil {
		t.Fatal("fixture supplied shared kernel health")
	}
	if err := checkReplicaPhysicalHealth(nil, &appArmorKernel{}); err == nil {
		t.Fatal("nil shared health context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := checkReplicaPhysicalHealth(ctx, &appArmorKernel{}); err != context.Canceled {
		t.Fatal("canceled shared health entered kernel reads", err)
	}
	// A closing observer may have its writer lock queued or held. Shared health
	// must honor its bound while waiting rather than delaying owner shutdown.
	o := &PeerObserver{}
	o.mu.Lock()
	defer o.mu.Unlock()
	bound, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	if err := checkReplicaPhysicalHealth(bound, &appArmorKernel{observer: o}); err != context.DeadlineExceeded {
		t.Fatal("shared health ignored observer custody wait deadline", err)
	}
}

type replicaPhysicalErrContext struct {
	context.Context
	revoked atomic.Bool
}

type replicaPhysicalDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c *replicaPhysicalDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }

func (c *replicaPhysicalErrContext) Err() error {
	if c.revoked.Load() {
		return context.Canceled
	}
	return c.Context.Err()
}
