//go:build linux

package secretrelease

// The physical V3 path is deliberately private. Its coordinator must first
// authenticate the actual registry/ledger borrow, current protected authorities,
// independently admitted origin and exact resource grant. These checks cannot
// be replaced by constructing an ObservedReplicaProcess from JSON.

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

// The owner retains confinement lifecycle custody while obtaining this handle.
// It is affinity/physical availability only, not replica/native readiness.
func actualReplicaObserver(kernel confinementKernel, probe taskprobe.Source) (*PeerObserver, error) {
	k, ok := kernel.(*appArmorKernel)
	if !ok || k == nil || k.observer == nil || !sameProbe(k.probe, probe) {
		return nil, fmt.Errorf("actual V3 kernel observer/task source affinity required")
	}
	k.observer.mu.RLock()
	defer k.observer.mu.RUnlock()
	if err := k.replicaPhysicalRoots(); err != nil {
		return nil, err
	}
	return k.observer, nil
}

// No public backend or caller-supplied success predicate is accepted here.
func withReplicaPhysicalPeer(ctx context.Context, kernel confinementKernel, pin *PinnedPeer, id workloadidentity.ObservedReplicaProcess, origin ReplicaLaunchOriginV3, floor ConfinementRoleFloor, action func(context.Context) error) error {
	k, ok := kernel.(*appArmorKernel)
	if !ok || k == nil {
		return fmt.Errorf("actual Linux AppArmor kernel provider required")
	}
	return k.withReplicaPeer(ctx, pin, id, origin, floor, action)
}

// Shared health is limited to the actual common kernel/source custody and
// locked AppArmor controls. An individual role floor's expiry, current lease or
// loaded profile is checked by that role's admission, not latched as a fault
// affecting every other replica. The caller retains confinement owner custody.
func checkReplicaPhysicalHealth(ctx context.Context, kernel confinementKernel) error {
	if ctx == nil {
		return fmt.Errorf("bounded V3 shared health context required")
	}
	if err := replicaPhysicalContextError(ctx); err != nil {
		return err
	}
	k, ok := kernel.(*appArmorKernel)
	if !ok || k == nil || k.observer == nil {
		return fmt.Errorf("actual Linux AppArmor V3 shared health required")
	}
	if err := replicaPhysicalLock(ctx, k.observer.mu.TryRLock); err != nil {
		return err
	}
	defer k.observer.mu.RUnlock()
	if err := k.replicaPhysicalRoots(); err != nil {
		return err
	}
	if err := k.checkPolicy(nil); err != nil {
		return err
	}
	return replicaPhysicalContextError(ctx)
}

// A deadline is a bound even before a timer/AfterFunc delivers its Done wakeup.
func replicaPhysicalContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func replicaPhysicalTuple(id workloadidentity.ObservedReplicaProcess, origin ReplicaLaunchOriginV3, floor ConfinementRoleFloor) error {
	n := origin.Identity
	b := id.Binding.Payload
	g := id.Generation.Payload
	l := id.Lease.Payload
	f := floor.Role
	if origin.validate(origin.IssuedAt) != nil || !hexValue(id.LedgerInstance, 64) || id.LedgerRevision == 0 || id.RegistryRevision == 0 || !hexValue(id.MigrationDigest, 64) || !hexValue(id.RoleLeaseDigest, 64) || id.NodeID != n.Target.NodeID || id.BootID != n.Target.BootID || b.Version != 2 || b.Action != "bind" || b.Sequence != 1 || b.PreviousHash != "" || b.InitialDigest != "" || g.Version != 2 || l.Version != 3 || b.Target != n.Target || g.Target != n.Target || l.Target != n.Target || b.RoleEpoch != n.RoleEpoch || g.RoleEpoch != n.RoleEpoch || l.RoleEpoch != n.RoleEpoch || b.BindingID != n.BindingID || l.BindingID != n.BindingID || b.Generation != n.Generation || g.Generation != n.Generation || l.Generation != n.Generation || b.GenerationDigest != n.GenerationApprovalDigest || l.GenerationDigest != n.GenerationApprovalDigest || workloadidentity.HashGenerationApprovalV2(id.Generation) != n.GenerationApprovalDigest || b.DeploymentDigest != n.DeploymentDigest || g.DeploymentDigest != n.DeploymentDigest || b.Process != n.Process || l.Process != n.Process || id.Observation.ProcessRef != n.Process || id.Observation.BootID != n.Target.BootID || id.Observation.UID != n.UID || id.Observation.Ambiguous || b.StartTicks != n.StartTicks || b.UID != n.UID || b.GID != n.GID || g.UID != n.UID || g.GID != n.GID || b.SessionNonce != n.SessionNonce || l.SessionNonce != n.SessionNonce || workloadidentity.HashLifetimeBindingV2(id.Binding) != n.LifetimeAdmissionDigest || l.LifetimeDigest != n.LifetimeAdmissionDigest || !hexValue(l.OriginDigest, 64) {
		return fmt.Errorf("V3 physical identity differs from authenticated replica lineage")
	}
	if floor.Version != 2 || f.NodeID != n.Target.NodeID || f.BootID != n.Target.BootID || f.Scope != n.Target.Scope || f.Generation != n.Generation || f.DeploymentDigest != n.DeploymentDigest || f.UID != n.UID || f.GID != n.GID || ConfinementRoleFloorDigest(floor) != n.ConfinementFloorDigest || g.ConfinementFloorDigest != n.ConfinementFloorDigest || floor.Contract != AppArmorInheritanceContract || floor.Profile == "unconfined" || !confinementComponent(floor.Profile) || !confinementComponent(floor.ProfileDirectory) || !hexValue(floor.KernelSHA256, 64) || floor.HelperSHA256 != g.HelperSHA256 || floor.AppSHA256 != g.AppSHA256 || origin.Evidence.HelperSHA256 != floor.HelperSHA256 || origin.Evidence.AppSHA256 != floor.AppSHA256 {
		return fmt.Errorf("V3 origin differs from independently approved generation and confinement floor")
	}
	if len(g.CgroupIDs) == 0 || len(g.CgroupIDs) > workloadidentity.MaxReplicaCgroups {
		return fmt.Errorf("bounded approved replica cgroups required")
	}
	for _, cg := range g.CgroupIDs {
		if cg == n.Process.CgroupID {
			return nil
		}
	}
	return fmt.Errorf("V3 process cgroup is outside exact generation approval")
}

func replicaPhysicalSnapshot(snapshot PeerSnapshot, id workloadidentity.ObservedReplicaProcess, origin ReplicaLaunchOriginV3, now uint64) error {
	n, o := origin.Identity, id.Observation
	if snapshot.BootID != n.Target.BootID || snapshot.Peer.PID != n.Process.PID || snapshot.Peer.UID != n.UID || snapshot.StartTicks != n.StartTicks || snapshot.CgroupID != n.Process.CgroupID || o.ProcessRef != n.Process || o.BootID != snapshot.BootID || o.UID != snapshot.Peer.UID || o.Ambiguous || o.StartBootNS == 0 || o.EventBootNS < o.StartBootNS || o.EventBootNS <= snapshot.Peer.PinnedAtBootNS || now < o.EventBootNS || now-o.EventBootNS >= uint64(30*time.Second) {
		return fmt.Errorf("original live V3 sender differs from fresh post-pin kernel observation")
	}
	return nil
}

// Facts only: these existing helpers verify physical credentials/images and
// supervisor lifetimes. No V2 binding, signature, receipt or ManifestHash enters.
func replicaPhysicalFacts(e ReplicaLaunchEvidenceV3) *ConfinementLaunchEvidenceV2 {
	return &ConfinementLaunchEvidenceV2{ParentProcess: e.ParentProcess, ParentStartTicks: e.ParentStartTicks, WatchdogProcess: e.WatchdogProcess, WatchdogStartTicks: e.WatchdogStartTicks, WatchdogExeDevice: e.WatchdogExeDevice, WatchdogExeInode: e.WatchdogExeInode, HelperSHA256: e.HelperSHA256, AppSHA256: e.AppSHA256, ExeDevice: e.ExeDevice, ExeInode: e.ExeInode, RealUID: e.RealUID, EffectiveUID: e.EffectiveUID, SavedUID: e.SavedUID, FilesystemUID: e.FilesystemUID, RealGID: e.RealGID, EffectiveGID: e.EffectiveGID, SavedGID: e.SavedGID, FilesystemGID: e.FilesystemGID, NoNewPrivileges: e.NoNewPrivileges, CapEffective: e.CapEffective, CapPermitted: e.CapPermitted, CapInheritable: e.CapInheritable, CapAmbient: e.CapAmbient, CapBounding: e.CapBounding, ExecMethod: e.ExecMethod}
}

func (k *appArmorKernel) replicaPhysicalRoots() error {
	if k == nil || k.observer == nil || !sameProbe(k.probe, k.probe) || !k.observer.nativeReady.Load() || k.observer.closed || k.probe.BootID() != k.observer.bootID || k.probe.Check() != nil {
		return fmt.Errorf("actual healthy boot-bound V3 physical provider required")
	}
	for _, root := range []struct {
		fd   int
		kind int64
	}{{k.observer.proc, unix.PROC_SUPER_MAGIC}, {k.observer.cgroup, unix.CGROUP2_SUPER_MAGIC}, {k.security, unix.SECURITYFS_MAGIC}, {k.sys, unix.SYSFS_MAGIC}, {k.profiles, confinementAAFSMagic}} {
		var fs unix.Statfs_t
		var st unix.Stat_t
		if unix.Fstatfs(root.fd, &fs) != nil || int64(fs.Type) != root.kind || unix.Fstat(root.fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return fmt.Errorf("pinned genuine protected V3 kernel roots required")
		}
	}
	return k.observer.checkNamespaces()
}

func (k *appArmorKernel) pinReplicaSupervisors(ctx context.Context, origin ReplicaLaunchOriginV3) (*rootSupervisorPin, *rootSupervisorPin, error) {
	e := replicaPhysicalFacts(origin.Evidence)
	if err := validateConfinementSupervisors(e, origin.Identity.Process); err != nil {
		return nil, nil, err
	}
	stageConfinementAudit(ctx, "replica_parent_pin")
	parent, err := openRootSupervisorPin(k.observer, e.ParentProcess, e.ParentStartTicks, nil)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*rootSupervisorPin, *rootSupervisorPin, error) { parent.close(); return nil, nil, err }
	if err = parent.check(ctx); err != nil {
		return fail(err)
	}
	stageConfinementAudit(ctx, "replica_parent_kernel_measurement")
	if err = k.measureSupervisor(ctx, parent); err != nil {
		return fail(err)
	}
	stageConfinementAudit(ctx, "replica_watchdog_pin")
	watchdog, err := openRootSupervisorPin(k.observer, e.WatchdogProcess, e.WatchdogStartTicks, e)
	if err != nil {
		return fail(err)
	}
	if err = watchdog.check(ctx); err == nil {
		stageConfinementAudit(ctx, "replica_watchdog_kernel_measurement")
		err = k.measureSupervisor(ctx, watchdog)
	}
	if err != nil {
		watchdog.close()
		return fail(err)
	}
	return parent, watchdog, nil
}

// withReplicaPeer owns the ORIGINAL sender pin boundary. Its caller must not
// already hold pin.withBoundary (the old Engine.Release path is incompatible).
// Re-arming a second app probe after it blocks waiting for a secret is avoided;
// the original pin and genuine post-pin sample remain joined instead.
func (k *appArmorKernel) withReplicaPeer(ctx context.Context, pin *PinnedPeer, id workloadidentity.ObservedReplicaProcess, origin ReplicaLaunchOriginV3, floor ConfinementRoleFloor, action func(context.Context) error) error {
	if ctx == nil || action == nil || k == nil || k.observer == nil || pin == nil || !pin.ownedBy(k.observer) {
		return fmt.Errorf("actual original V3 provider sender boundary required")
	}
	if err := replicaPhysicalContextError(ctx); err != nil {
		return err
	}
	if err := replicaPhysicalTuple(id, origin, floor); err != nil {
		return err
	}
	id.Generation.Payload.CgroupIDs = append([]uint64(nil), id.Generation.Payload.CgroupIDs...)
	return withReplicaPinnedBoundary(ctx, pin, func() error {
		if err := k.replicaPhysicalRoots(); err != nil {
			return err
		}
		if origin.Evidence.HostNamespaces != k.observer.expected {
			return fmt.Errorf("V3 origin namespaces differ from protected host authority")
		}
		parent, watchdog, err := k.pinReplicaSupervisors(ctx, origin)
		if err != nil {
			return err
		}
		defer parent.close()
		defer watchdog.close()
		supervised, join, err := watchRootSupervisors(ctx, parent, watchdog)
		if err != nil {
			return err
		}
		defer join()
		base, cancelBase := intersectAdmission(ctx, supervised)
		defer cancelBase()
		facts := replicaPhysicalFacts(origin.Evidence)
		check := func() error {
			if err := base.Err(); err != nil {
				return err
			}
			stageConfinementAudit(base, "replica_kernel_roots")
			if err := k.replicaPhysicalRoots(); err != nil {
				return err
			}
			now := time.Now().UTC()
			g, l := id.Generation.Payload, id.Lease.Payload
			if now.Before(floor.IssuedAt) || !now.Before(floor.ExpiresAt) || now.Before(g.IssuedAt) || !now.Before(g.ExpiresAt) || now.Before(l.NotBefore) || !now.Before(l.ExpiresAt) {
				return fmt.Errorf("V3 physical floor/generation/lease authority expired")
			}
			stageConfinementAudit(base, "replica_kernel_profile")
			// checkPolicy uses only the profile descriptor/global kernel controls;
			// this is not a legacy policy approval or identity conversion.
			if err := k.checkPolicy([]SignedConfinementPolicy{{Policy: ConfinementPolicy{Profile: floor.Profile, ProfileDirectory: floor.ProfileDirectory, KernelSHA256: floor.KernelSHA256}}}); err != nil {
				return err
			}
			stageConfinementAudit(base, "replica_sender_readback")
			snapshot, err := pin.snapshotLocked()
			if err != nil {
				return err
			}
			boot, err := runtimecontext.BootNS()
			if err != nil {
				return err
			}
			if err = replicaPhysicalSnapshot(snapshot, id, origin, boot); err != nil {
				return err
			}
			path := strconv.FormatUint(uint64(snapshot.Peer.PID), 10) + "/"
			status, err := readPeerAt(k.observer.proc, path+"status", 32<<10)
			if err != nil {
				return err
			}
			stageConfinementAudit(base, "replica_sender_credentials")
			if err = verifyConfinementV2Credentials(status, facts); err != nil {
				return err
			}
			stageConfinementAudit(base, "replica_sender_executable")
			// Pass base, NOT the full physical context: this hash loop calls Err.
			if err = verifyConfinementV2Executable(base, k.observer.proc, snapshot.Peer.PID, facts); err != nil {
				return err
			}
			stageConfinementAudit(base, "replica_sender_profile")
			label, err := confinementProcLabel(k.observer.proc, snapshot.Peer.PID)
			if err != nil || label != floor.Profile+" (enforce)" {
				return fmt.Errorf("V3 sender lacks exact approved enforce profile")
			}
			if err = checkSupervisorNamespaces(k.observer, snapshot.Peer.PID); err != nil {
				return err
			}
			if err = parent.check(base); err != nil {
				return err
			}
			if err = watchdog.check(base); err != nil {
				return err
			}
			return base.Err()
		}
		physical := newReplicaPhysicalContext(base, check)
		defer physical.close()
		if err := physical.Err(); err != nil {
			return err
		}
		stageConfinementAudit(base, "replica_physical_callback")
		if err := action(physical); err != nil {
			return err
		}
		return physical.Err()
	})
}

// Same retained pin/observer boundary as withBoundary, with cancellation-aware
// lock admission and no legacy ObservedProcess callback adapter. Once inside a
// filesystem operation, custody is retained until that operation really ends.
func withReplicaPinnedBoundary(ctx context.Context, pin *PinnedPeer, fn func() error) error {
	if ctx == nil || pin == nil || pin.observer == nil || fn == nil {
		return fmt.Errorf("actual original replica pin required")
	}
	if err := replicaPhysicalLock(ctx, pin.mu.TryLock); err != nil {
		return err
	}
	defer pin.mu.Unlock()
	o := pin.observer
	if err := replicaPhysicalLock(ctx, o.mu.TryRLock); err != nil {
		return err
	}
	defer o.mu.RUnlock()
	if pin.closed || o.closed || !o.nativeReady.Load() {
		return fmt.Errorf("original replica pin boundary closed")
	}
	if err := replicaPhysicalContextError(ctx); err != nil {
		return err
	}
	return fn()
}
func replicaPhysicalLock(ctx context.Context, try func() bool) error {
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := replicaPhysicalContextError(ctx); err != nil {
			return err
		}
		if try() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// Err directly rechecks retained kernel/supervisor facts before effect, rather
// than relying on a polling/wakeup scheduling window. Close invalidates escapes
// and waits for concurrent checks before any retained descriptors are closed.
type replicaPhysicalContext struct {
	context.Context
	base   context.Context
	mu     sync.RWMutex
	active bool
	check  func() error
	cancel context.CancelCauseFunc
}

func newReplicaPhysicalContext(base context.Context, check func() error) *replicaPhysicalContext {
	child, cancel := context.WithCancelCause(base)
	return &replicaPhysicalContext{Context: child, base: base, active: true, check: check, cancel: cancel}
}
func (c *replicaPhysicalContext) Err() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.active {
		return context.Canceled
	}
	if err := replicaPhysicalContextError(c.base); err != nil {
		return err
	}
	if err := c.Context.Err(); err != nil {
		return err
	}
	if err := c.check(); err != nil {
		c.cancel(err)
		return c.Context.Err()
	}
	return replicaPhysicalContextError(c.base)
}
func (c *replicaPhysicalContext) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = false
	c.cancel(context.Canceled)
}
