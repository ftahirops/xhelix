package secretrelease

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// NativeReplicaProvider borrows actual protected owners. It derives workload
// identity itself; a caller-supplied ObservedReplicaProcess is never admission.
// Close joins its uses before the caller closes confinement, registry or stores.
// Resource signature/delegation, incident/ownership, health and durable single
// use remain separate mandatory gates at the actual release boundary.
type NativeReplicaProvider struct {
	mu          sync.RWMutex
	closing     atomic.Bool
	ctx         context.Context
	cancel      context.CancelFunc
	confinement *AppArmorConfinement
	workloads   *workloadidentity.Registry
	ledger      *workloadidentity.ReplicaStore
	origins     *ReplicaOriginStore
	observer    *PeerObserver
	activeMu    sync.Mutex
	active      map[uint64]*replicaAdmissionToken
	serial      uint64
}

func NewNativeReplicaProvider(ctx context.Context, confinement *AppArmorConfinement, workloads *workloadidentity.Registry, ledger *workloadidentity.ReplicaStore, origins *ReplicaOriginStore) (*NativeReplicaProvider, error) {
	if ctx == nil || confinement == nil || workloads == nil || ledger == nil || origins == nil {
		return nil, fmt.Errorf("actual replica identity, origin and confinement owners required")
	}
	unlock, err := confinement.lockReadContext(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if confinement.closed || confinement.closing.Load() || confinement.ctx == nil || len(confinement.cfg.RoleFloors) == 0 {
		return nil, fmt.Errorf("measured confinement owner unavailable")
	}
	observer, err := actualReplicaObserver(confinement.kernel, confinement.cfg.TaskProbe)
	if err != nil {
		return nil, err
	}
	node, boot := origins.Identity()
	if node != confinement.cfg.NodeID || boot != confinement.cfg.BootID {
		return nil, fmt.Errorf("replica origin owner target differs")
	}
	if err := validateReplicaOriginOwner(confinement, origins); err != nil {
		return nil, err
	}
	if err := origins.CheckContext(ctx); err != nil {
		return nil, err
	}
	if err := workloads.AttachReplicaLedger(ctx, ledger); err != nil {
		return nil, err
	}
	h := workloads.NativeHealth()
	if h.NodeID != node || h.BootID != boot || !h.Ready {
		return nil, fmt.Errorf("actual replica registry target/custody unavailable")
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &NativeReplicaProvider{ctx: lifetime, cancel: cancel, confinement: confinement, workloads: workloads, ledger: ledger, origins: origins, observer: observer, active: make(map[uint64]*replicaAdmissionToken)}, nil
}

func (p *NativeReplicaProvider) validateAffinity(workloads *workloadidentity.Registry, observer *PeerObserver, probe taskprobe.Source, confinement *AppArmorConfinement, node, boot string) error {
	if p == nil || p.ctx == nil || p.closing.Load() || p.ctx.Err() != nil || p.workloads != workloads || p.observer != observer || p.confinement != confinement || confinement == nil || p.origins == nil || p.ledger == nil || !sameProbe(probe, confinement.cfg.TaskProbe) || node != confinement.cfg.NodeID || boot != confinement.cfg.BootID {
		return fmt.Errorf("actual replica provider dependency affinity required")
	}
	actualNode, actualBoot := p.origins.Identity()
	if actualNode != node || actualBoot != boot {
		return fmt.Errorf("actual replica origin owner affinity differs")
	}
	return nil
}

func (p *NativeReplicaProvider) lockRead(ctx context.Context) (func(), error) {
	if p == nil || ctx == nil || p.ctx == nil {
		return nil, fmt.Errorf("replica provider unavailable")
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := replicaProviderContextError(ctx); err != nil {
			return nil, err
		}
		if p.closing.Load() || p.ctx.Err() != nil {
			return nil, fmt.Errorf("replica provider closing")
		}
		if p.mu.TryRLock() {
			if p.closing.Load() || p.ctx.Err() != nil {
				p.mu.RUnlock()
				return nil, fmt.Errorf("replica provider closing")
			}
			if err := replicaProviderContextError(ctx); err != nil {
				p.mu.RUnlock()
				return nil, err
			}
			return p.mu.RUnlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.ctx.Done():
			return nil, p.ctx.Err()
		case <-tick.C:
		}
	}
}

// Check reports shared dependency custody only. Scoped lease/floor expiry denies
// that scope on admission and must not be misreported as a global sensor fault.
func (p *NativeReplicaProvider) Check(ctx context.Context) error {
	unlock, err := p.lockRead(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	combined, cancel := intersectAdmission(ctx, p.ctx)
	defer cancel()
	if err := p.origins.CheckContext(combined); err != nil {
		return err
	}
	h := p.workloads.NativeHealth()
	if !h.Ready || h.NodeID != p.confinement.cfg.NodeID || h.BootID != p.confinement.cfg.BootID {
		return fmt.Errorf("replica registry dependency unavailable")
	}
	unlockConfinement, err := p.confinement.lockReadContext(combined)
	if err != nil {
		return err
	}
	defer unlockConfinement()
	if p.confinement.closed || p.confinement.closing.Load() {
		return fmt.Errorf("confinement owner unavailable")
	}
	return checkReplicaPhysicalHealth(combined, p.confinement.kernel)
}

func (p *NativeReplicaProvider) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("shutdown context required")
	}
	p.closing.Store(true)
	if p.cancel != nil {
		p.cancel()
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := replicaProviderContextError(ctx); err != nil {
			return err
		}
		if p.mu.TryLock() {
			p.mu.Unlock()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// The original socket pin is retained; this path must not be nested inside the
// legacy Engine.Release pin boundary or arm a second app probe after recv blocks.
func (p *NativeReplicaProvider) WithAllowedReplicaRelease(ctx context.Context, pin *PinnedPeer, g NativeGrantV3, action func(context.Context, workloadidentity.ObservedReplicaProcess) error) error {
	if ctx == nil || pin == nil || action == nil {
		return fmt.Errorf("actual replica peer and callback required")
	}
	if err := g.validate(time.Now().UTC()); err != nil {
		return err
	}
	unlock, err := p.lockRead(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if !pin.ownedBy(p.observer) {
		return fmt.Errorf("replica peer observer affinity differs")
	}
	combined, cancel := intersectAdmission(ctx, p.ctx)
	defer cancel()
	unlockConfinement, err := p.confinement.lockReadContext(combined)
	if err != nil {
		return err
	}
	defer unlockConfinement()
	if p.confinement.closed || p.confinement.closing.Load() {
		return fmt.Errorf("confinement owner unavailable")
	}
	combinedConfinement, cancelConfinement := intersectAdmission(combined, p.confinement.ctx)
	defer cancelConfinement()
	// Peer coordinates are immutable after the actual socket pin is created.
	// The physical verifier later retains/checks that same handle; acquiring its
	// mutex here would let another callback consume this operation's whole budget.
	peer := pin.Peer()
	return p.workloads.WithObservedReplica(combinedConfinement, p.confinement.cfg.BootID, peer.PID, peer.UID, peer.PinnedAtBootNS, func(observed context.Context, id workloadidentity.ObservedReplicaProcess) error {
		// Only the actual resolver reaches this point. A subsequent origin/kernel
		// denial must retain the independently authenticated actor in terminal audit.
		captureReplicaNativeAuditActor(observed, id)
		if err := matchReplicaGrantIdentity(id, g); err != nil {
			return err
		}
		return p.origins.withOrigin(observed, id.Binding.Payload.BindingID, id.Lease.Payload.OriginDigest, func(originCtx context.Context, record ReplicaOriginRecord) error {
			origin := record.Origin.Origin
			if err := matchReplicaOriginIdentity(id, g, record.Admission, record.Origin); err != nil {
				return err
			}
			floor, ok := p.confinement.roleFloorLocked(origin.Identity.ConfinementFloorDigest)
			if !ok {
				return fmt.Errorf("independently approved replica role floor missing")
			}
			if err := matchReplicaRoleFloor(id, origin, floor); err != nil {
				return err
			}
			now := time.Now().UTC()
			verified := false
			for _, signed := range p.confinement.cfg.RoleFloors {
				if ConfinementRoleFloorDigest(signed.Floor) == origin.Identity.ConfinementFloorDigest {
					if err := VerifyConfinementRoleFloor(signed, p.confinement.cfg.PolicyKeys, now); err != nil {
						return err
					}
					verified = true
					break
				}
			}
			if !verified || floor.LauncherSigner != record.Origin.Signer {
				return fmt.Errorf("replica launcher differs from independent role floor")
			}
			deadline := g.ExpiresAt
			if floor.ExpiresAt.Before(deadline) {
				deadline = floor.ExpiresAt
			}
			bounded, stop := context.WithDeadline(originCtx, deadline)
			defer stop()
			retained, join := intersectAdmission(bounded, originCtx)
			defer join()
			return withReplicaPhysicalPeer(retained, p.confinement.kernel, pin, id, origin, floor, func(physical context.Context) error {
				stable, joinPhysical := intersectAdmission(retained, physical)
				defer joinPhysical()
				return p.withReplicaAdmission(stable, pin, id, g, action)
			})
		})
	})
}

func matchReplicaGrantIdentity(id workloadidentity.ObservedReplicaProcess, g NativeGrantV3) error {
	b := id.Binding.Payload
	gen := id.Generation.Payload
	l := id.Lease.Payload
	if id.Observation.Ambiguous || id.NodeID != b.Target.NodeID || id.BootID != b.Target.BootID || id.Observation.BootID != id.BootID || id.Observation.ProcessRef != b.Process || id.Observation.UID != b.UID || id.MigrationDigest == "" || id.LedgerInstance == "" || g.Target != b.Target || g.RoleEpoch != b.RoleEpoch || g.BindingID != b.BindingID || g.Generation != b.Generation || g.GenerationApprovalDigest != b.GenerationDigest || g.GenerationApprovalDigest != workloadidentity.HashGenerationApprovalV2(id.Generation) || g.DeploymentDigest != b.DeploymentDigest || g.LifetimeAdmissionDigest != workloadidentity.HashLifetimeBindingV2(id.Binding) || g.Process != b.Process || g.UID != b.UID || gen.Target != b.Target || gen.RoleEpoch != b.RoleEpoch || gen.Generation != b.Generation || gen.DeploymentDigest != b.DeploymentDigest || gen.UID != b.UID || gen.GID != b.GID || l.Target != b.Target || l.RoleEpoch != b.RoleEpoch || l.BindingID != b.BindingID || l.LifetimeDigest != g.LifetimeAdmissionDigest || l.Process != b.Process || l.SessionNonce != b.SessionNonce || l.OriginDigest != g.VerifiedOriginDigest {
		return fmt.Errorf("native V3 grant differs from actual replica identity")
	}
	return nil
}

func matchReplicaOriginIdentity(id workloadidentity.ObservedReplicaProcess, g NativeGrantV3, admission SignedReplicaConfinementAdmissionV3, s SignedReplicaLaunchOriginV3) error {
	b := id.Binding.Payload
	a := admission.Admission
	gen := id.Generation.Payload
	o := s.Origin
	i := o.Identity
	if a.Identity != i || o.AdmissionDigest == "" || o.AdmissionDigest != HashReplicaConfinementAdmissionV3(admission) || HashReplicaLaunchOriginV3(s) != g.VerifiedOriginDigest || i.Target != b.Target || i.RoleEpoch != b.RoleEpoch || i.Generation != b.Generation || i.GenerationApprovalDigest != b.GenerationDigest || i.DeploymentDigest != b.DeploymentDigest || i.BindingID != b.BindingID || i.LifetimeAdmissionDigest != g.LifetimeAdmissionDigest || i.Process != b.Process || i.StartTicks != b.StartTicks || i.SessionNonce != b.SessionNonce || i.UID != b.UID || i.GID != b.GID || i.ConfinementFloorDigest != gen.ConfinementFloorDigest || o.Evidence.HelperSHA256 != gen.HelperSHA256 || o.Evidence.AppSHA256 != gen.AppSHA256 {
		return fmt.Errorf("native origin differs from actual replica admission and generation")
	}
	return nil
}
func matchReplicaRoleFloor(id workloadidentity.ObservedReplicaProcess, o ReplicaLaunchOriginV3, f ConfinementRoleFloor) error {
	b := id.Binding.Payload
	r := f.Role
	if ConfinementRoleFloorDigest(f) != o.Identity.ConfinementFloorDigest || r.NodeID != b.Target.NodeID || r.BootID != b.Target.BootID || r.Scope != b.Target.Scope || r.Generation != b.Generation || r.DeploymentDigest != b.DeploymentDigest || r.UID != b.UID || r.GID != b.GID || f.HelperSHA256 != o.Evidence.HelperSHA256 || f.AppSHA256 != o.Evidence.AppSHA256 {
		return fmt.Errorf("replica generation differs from independent confinement floor")
	}
	return nil
}

// PeerObserver returns a borrowed assembly dependency, never an admission proof.
// The kernel owner retains its lifetime; V3 socket/native gate must share this
// exact observer rather than repinning through another independently built view.
func (p *NativeReplicaProvider) PeerObserver() *PeerObserver {
	if p == nil || p.ctx == nil || p.closing.Load() || p.ctx.Err() != nil {
		return nil
	}
	return p.observer
}

// A signer label is not key identity. The independently signed role floor names
// its approved launcher, whose key must agree across both protected owners.
func validateReplicaOriginOwner(c *AppArmorConfinement, origins *ReplicaOriginStore) error {
	if c == nil || origins == nil {
		return fmt.Errorf("actual origin and confinement policy required")
	}
	for _, of := range origins.cfg.Floors {
		floor, ok := c.roleFloorLocked(of.ConfinementFloorDigest)
		if !ok {
			return fmt.Errorf("origin floor lacks matching independent confinement approval")
		}
		key, known := c.cfg.LauncherKeys[floor.LauncherSigner]
		configured, exists := origins.cfg.LauncherKeys[of.LauncherSigner]
		if !known || !exists || floor.LauncherSigner != of.LauncherSigner || !bytes.Equal(key, configured.PublicKey) {
			return fmt.Errorf("origin launcher key differs from independent confinement authority")
		}
		r := floor.Role
		if r.NodeID != of.Target.NodeID || r.BootID != of.Target.BootID || r.Scope != of.Target.Scope || r.Generation != of.Generation || r.DeploymentDigest != of.DeploymentDigest || r.UID != of.UID || r.GID != of.GID || floor.HelperSHA256 != of.HelperSHA256 || floor.AppSHA256 != of.AppSHA256 || c.cfg.HostNamespaces != of.HostNamespaces {
			return fmt.Errorf("origin floor differs from independent confinement policy")
		}
	}
	return nil
}

func replicaProviderContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}
