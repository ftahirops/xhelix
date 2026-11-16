package workloadidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"
)

func (r *ReplicaStore) verifyInput(kind string, input any, at time.Time) error {
	switch kind {
	case "generation":
		s, ok := input.(SignedGenerationApprovalV2)
		if ok {
			return VerifyGenerationApprovalV2(s, r.cfg.Policy, at)
		}
	case "role":
		s, ok := input.(SignedRoleStateV2)
		if ok {
			return VerifyRoleStateV2(s, r.cfg.Policy, at)
		}
	case "binding":
		s, ok := input.(SignedLifetimeBindingV2)
		if ok {
			return VerifyLifetimeBindingV2(s, r.cfg.Policy, at)
		}
	case "replica_lease":
		s, ok := input.(SignedReplicaAuthorizationLeaseV3)
		if ok {
			return VerifyReplicaAuthorizationLeaseV3(s, r.cfg.Policy, at)
		}
	case "role_lease":
		s, ok := input.(SignedRoleAuthorizationLeaseV2)
		if ok {
			return VerifyRoleAuthorizationLeaseV2(s, r.cfg.Policy, at)
		}
	}
	return fmt.Errorf("unsupported replica transition")
}
func (r *ReplicaStore) target(t ReplicaTarget) error {
	if t.NodeID != r.cfg.NodeID || t.BootID != r.cfg.BootID {
		return fmt.Errorf("replica transition target mismatch")
	}
	return nil
}
func (r *ReplicaStore) fence(f ReplicaFence) error {
	if f.StoreInstance != r.state.Instance || f.ExpectedRevision != r.state.Revision || f.ExpectedHash != r.state.Hash {
		return fmt.Errorf("replica transition stale instance/revision/hash")
	}
	return nil
}
func replicaContains(list []ReplicaGenerationRef, g uint64, d string) bool {
	for _, ref := range list {
		if ref.Generation == g && ref.Digest == d {
			return true
		}
	}
	return false
}
func replicaGenerationLive(v replicaStoreView, t ReplicaTarget, epoch, g uint64, d string, at time.Time) (SignedGenerationApprovalV2, error) {
	s, ok := v.generations[d]
	p := s.Payload
	if !ok || p.Target != t || p.RoleEpoch != epoch || p.Generation != g || at.Before(p.IssuedAt) || !at.Before(p.ExpiresAt) {
		return s, fmt.Errorf("replica generation unavailable or expired")
	}
	return s, nil
}
func replicaRoleLive(v replicaStoreView, t ReplicaTarget, epoch uint64, at time.Time) (replicaRoleEntry, error) {
	entry, ok := v.roles[replicaTargetKey(t)]
	p := entry.Current.Payload
	if !ok || p.Action != "allow" || p.RoleEpoch != epoch || at.Before(p.IssuedAt) {
		return entry, fmt.Errorf("replica role withdrawn")
	}
	expires := p.ExpiresAt
	if entry.Lease != nil {
		expires = entry.Lease.Payload.ExpiresAt
	}
	if !at.Before(expires) {
		return entry, fmt.Errorf("replica role authority expired")
	}
	return entry, nil
}
func replicaGenerationAllowed(role replicaRoleEntry, g uint64, d string, at time.Time) bool {
	p := role.Current.Payload
	if !replicaContains(p.AllowedGenerations, g, d) || role.Removed[g] {
		return false
	}
	if len(p.AllowedGenerations) == 2 && !at.Before(p.OverlapExpiresAt) {
		var maximum uint64
		for _, ref := range p.AllowedGenerations {
			if ref.Generation > maximum {
				maximum = ref.Generation
			}
		}
		return g == maximum
	}
	return true
}
func (r *ReplicaStore) transition(v *replicaStoreView, kind string, raw []byte, at time.Time) error {
	switch kind {
	case "migration":
		return r.applyMigrationTransition(v, raw, at)
	case "clock":
		var clock replicaClockObservation
		if e := replicaStoreDecode(raw, &clock); e != nil {
			return e
		}
		if clock.At.IsZero() || !clock.At.Equal(at) {
			return fmt.Errorf("replica clock checkpoint invalid")
		}
		return nil
	case "generation":
		var s SignedGenerationApprovalV2
		if e := replicaStoreDecode(raw, &s); e != nil {
			return e
		}
		if e := r.verifyInput(kind, s, at); e != nil {
			return e
		}
		p := s.Payload
		if e := r.target(p.Target); e != nil {
			return e
		}
		hash := HashGenerationApprovalV2(s)
		if old, ok := v.generations[hash]; ok {
			a, _ := json.Marshal(old)
			if !bytes.Equal(a, raw) {
				return fmt.Errorf("generation digest conflict")
			}
			return fmt.Errorf("duplicate history transition")
		}
		if len(v.generations) >= MaxReplicaStoreRecords {
			return fmt.Errorf("generation history full")
		}
		// A number cannot be reassigned to new code/authority even before activation.
		for _, old := range v.generations {
			q := old.Payload
			if q.Target == p.Target && q.Generation == p.Generation {
				return fmt.Errorf("generation number already assigned")
			}
		}
		v.generations[hash] = s
		return nil
	case "role":
		var s SignedRoleStateV2
		if e := replicaStoreDecode(raw, &s); e != nil {
			return e
		}
		if e := r.verifyInput(kind, s, at); e != nil {
			return e
		}
		p := s.Payload
		if e := r.target(p.Target); e != nil {
			return e
		}
		if e := r.fence(p.Fence); e != nil {
			return e
		}
		key := replicaTargetKey(p.Target)
		entry, exists := v.roles[key]
		if !exists {
			if len(v.roles) >= MaxReplicaStoreRoles || p.Sequence != 1 || p.PreviousHash != "" || p.Action != "allow" {
				return fmt.Errorf("initial replica role transition invalid")
			}
			if mode, ok := replicaMigrationForTarget(*v, p.Target); ok {
				if p.RoleEpoch != mode.Record.Transition.Payload.RoleEpoch {
					return fmt.Errorf("initial role epoch differs from namespace migration")
				}
			} else if p.RoleEpoch != 1 {
				return fmt.Errorf("initial unjoined role epoch must be one")
			}
			entry.InitialEpoch = p.RoleEpoch
			entry.Removed = map[uint64]bool{}
		}
		old := entry.Current.Payload
		if exists {
			if p.Sequence != old.Sequence+1 || p.PreviousHash != HashRoleStateV2(entry.Current) || p.GenerationHighWater < old.GenerationHighWater {
				return fmt.Errorf("replica role sequence/high-water regression")
			}
			if p.Action == "revoke" {
				if p.RoleEpoch != old.RoleEpoch+1 || p.GenerationHighWater != old.GenerationHighWater {
					return fmt.Errorf("role revoke must advance epoch and retain generation high-water")
				}
			} else if old.Action == "revoke" {
				if p.RoleEpoch <= old.RoleEpoch {
					return fmt.Errorf("role reopening requires fresh higher epoch")
				}
			} else if p.RoleEpoch != old.RoleEpoch {
				return fmt.Errorf("allow cannot silently replace role epoch")
			}
			if p.Action == "allow" && old.Action == "allow" {
				if _, e := replicaRoleLive(*v, p.Target, old.RoleEpoch, at); e != nil {
					return fmt.Errorf("expired role requires independently reviewed new lifetime")
				}
			}
			entry.Removed = maps.Clone(entry.Removed)
			for _, ref := range old.AllowedGenerations {
				if p.RoleEpoch != old.RoleEpoch || !replicaContains(p.AllowedGenerations, ref.Generation, ref.Digest) || !replicaGenerationAllowed(entry, ref.Generation, ref.Digest, at) {
					entry.Removed[ref.Generation] = true
				}
			}
		}
		maxGeneration := old.GenerationHighWater
		for _, ref := range p.AllowedGenerations {
			if _, ok := replicaMigrationForTarget(*v, p.Target); ok {
				if e := replicaMigrationGenerationFloor(*v, p.Target, p.RoleEpoch, ref.Generation); e != nil {
					return e
				}
			}
			if entry.Removed[ref.Generation] {
				return fmt.Errorf("removed generation cannot return")
			}
			generation, e := replicaGenerationLive(*v, p.Target, p.RoleEpoch, ref.Generation, ref.Digest, at)
			if e != nil {
				return e
			}
			if e = ReplicaAuthorityCurrent(r.cfg.Policy, generation.Signer, ReplicaPurposeGeneration, p.Target, p.RoleEpoch, ref.Digest, at); e != nil {
				return e
			}
			retained := exists && p.RoleEpoch == old.RoleEpoch && replicaContains(old.AllowedGenerations, ref.Generation, ref.Digest)
			if !retained && ref.Generation <= old.GenerationHighWater {
				return fmt.Errorf("new generation must exceed retained high-water")
			}
			if ref.Generation > maxGeneration {
				maxGeneration = ref.Generation
			}
		}
		if p.GenerationHighWater != maxGeneration {
			return fmt.Errorf("role generation high-water mismatch")
		}
		entry.Current = s
		entry.Lease = nil
		v.roles[key] = entry
		return nil
	case "binding":
		var s SignedLifetimeBindingV2
		if e := replicaStoreDecode(raw, &s); e != nil {
			return e
		}
		if e := r.verifyInput(kind, s, at); e != nil {
			return e
		}
		p := s.Payload
		if e := r.target(p.Target); e != nil {
			return e
		}
		if e := r.fence(p.Fence); e != nil {
			return e
		}
		old, exists := v.bindings[p.BindingID]
		if p.Action == "revoke" {
			if !exists || old.Current.Payload.Action != "bind" || p.Sequence != 2 || p.PreviousHash != HashLifetimeBindingV2(old.Current) || p.InitialDigest != HashLifetimeBindingV2(old.Initial) || !replicaSameLifetime(old.Initial.Payload, p) {
				return fmt.Errorf("terminal replica revoke does not match immutable lifetime")
			}
			old.Current = s
			v.bindings[p.BindingID] = old
			return nil
		}
		if exists || len(v.bindings) >= MaxReplicaStoreBindings || len(v.owners) >= MaxReplicaStoreBindings {
			return fmt.Errorf("binding identity already retained or history full")
		}
		if _, ok := replicaMigrationForTarget(*v, p.Target); ok {
			if e := replicaMigrationGenerationFloor(*v, p.Target, p.RoleEpoch, p.Generation); e != nil {
				return e
			}
		}
		role, e := replicaRoleLive(*v, p.Target, p.RoleEpoch, at)
		if e != nil {
			return e
		}
		if !replicaGenerationAllowed(role, p.Generation, p.GenerationDigest, at) {
			return fmt.Errorf("generation not allowed")
		}
		generation, e := replicaGenerationLive(*v, p.Target, p.RoleEpoch, p.Generation, p.GenerationDigest, at)
		if e != nil {
			return e
		}
		g := generation.Payload
		if e := ReplicaAuthorityCurrent(r.cfg.Policy, generation.Signer, ReplicaPurposeGeneration, p.Target, p.RoleEpoch, p.GenerationDigest, at); e != nil {
			return e
		}
		if e := ReplicaAuthorityCurrent(r.cfg.Policy, role.Current.Signer, ReplicaPurposeRole, p.Target, p.RoleEpoch, p.GenerationDigest, at); e != nil {
			return e
		}
		allowedCG := false
		for _, cg := range g.CgroupIDs {
			if cg == p.Process.CgroupID {
				allowedCG = true
			}
		}
		if p.UID != g.UID || p.GID != g.GID || p.DeploymentDigest != g.DeploymentDigest || !allowedCG {
			return fmt.Errorf("binding exceeds exact generation floor")
		}
		owner := replicaOwnerKey(p.Target, p.Process)
		if _, ok := v.owners[owner]; ok {
			return fmt.Errorf("process lifetime cannot be reassigned")
		}
		if _, ok := v.sessions[p.SessionNonce]; ok {
			return fmt.Errorf("launch session cannot be reassigned")
		}
		count := 0
		for _, other := range v.bindings {
			q := other.Initial.Payload
			if q.Target == p.Target && other.Current.Payload.Action == "bind" && q.RoleEpoch == p.RoleEpoch {
				count++
				if q.Process.CgroupID == p.Process.CgroupID {
					return fmt.Errorf("active replicas require isolated cgroups")
				}
			}
		}
		if count >= MaxActiveReplicasPerRole {
			return fmt.Errorf("active replica capacity exhausted")
		}
		v.bindings[p.BindingID] = replicaBindingEntry{Initial: s, Current: s, OriginRole: role.Current}
		v.owners[owner] = p.BindingID
		v.sessions[p.SessionNonce] = p.BindingID
		return nil
	case "role_lease":
		var s SignedRoleAuthorizationLeaseV2
		if e := replicaStoreDecode(raw, &s); e != nil {
			return e
		}
		if e := r.verifyInput(kind, s, at); e != nil {
			return e
		}
		p := s.Payload
		if e := r.target(p.Target); e != nil {
			return e
		}
		if e := r.fence(p.Fence); e != nil {
			return e
		}
		entry, e := replicaRoleLive(*v, p.Target, p.RoleEpoch, at)
		if e != nil {
			return e
		}
		current := entry.Current.Payload
		if e := ReplicaAuthorityCurrent(r.cfg.Policy, entry.Current.Signer, ReplicaPurposeRole, p.Target, p.RoleEpoch, "", at); e != nil {
			return e
		}
		if entry.Lease != nil {
			if e := ReplicaAuthorityCurrent(r.cfg.Policy, entry.Lease.Signer, ReplicaPurposeRoleLease, p.Target, p.RoleEpoch, "", at); e != nil {
				return e
			}
		}
		if p.RoleStateHash != HashRoleStateV2(entry.Current) || p.RoleStateSequence != current.Sequence || p.GenerationHighWater != current.GenerationHighWater || !replicaSameRefs(p.AllowedGenerations, current.AllowedGenerations) {
			return fmt.Errorf("role lease cannot change approved role state")
		}
		if entry.Lease == nil {
			if p.LeaseSequence != 1 || p.PreviousLeaseHash != "" {
				return fmt.Errorf("initial role lease chain invalid")
			}
		} else {
			old := entry.Lease.Payload
			if p.LeaseSequence != old.LeaseSequence+1 || p.PreviousLeaseHash != HashRoleAuthorizationLeaseV2(*entry.Lease) || !p.ExpiresAt.After(old.ExpiresAt) {
				return fmt.Errorf("role lease chain/deadline regression")
			}
		}
		for _, ref := range p.AllowedGenerations {
			g, e := replicaGenerationLive(*v, p.Target, p.RoleEpoch, ref.Generation, ref.Digest, at)
			if e != nil {
				return e
			}
			if e := ReplicaAuthorityCurrent(r.cfg.Policy, g.Signer, ReplicaPurposeGeneration, p.Target, p.RoleEpoch, ref.Digest, at); e != nil {
				return e
			}
			if p.ExpiresAt.After(g.Payload.ExpiresAt) {
				return fmt.Errorf("role lease exceeds independent generation deadline")
			}
		}
		if p.NotBefore.After(at) {
			return fmt.Errorf("role lease may not backdate authorization gap")
		}
		entry.Lease = &s
		v.roles[replicaTargetKey(p.Target)] = entry
		return nil
	case "replica_lease":
		var s SignedReplicaAuthorizationLeaseV3
		if e := replicaStoreDecode(raw, &s); e != nil {
			return e
		}
		if e := r.verifyInput(kind, s, at); e != nil {
			return e
		}
		p := s.Payload
		if e := r.target(p.Target); e != nil {
			return e
		}
		if e := r.fence(p.Fence); e != nil {
			return e
		}
		entry, ok := v.bindings[p.BindingID]
		if !ok || entry.Current.Payload.Action != "bind" {
			return fmt.Errorf("replica lease binding withdrawn")
		}
		origin := entry.Initial.Payload
		if p.Target != origin.Target || p.RoleEpoch != origin.RoleEpoch || p.Generation != origin.Generation || p.GenerationDigest != origin.GenerationDigest || p.LifetimeDigest != HashLifetimeBindingV2(entry.Initial) || p.Process != origin.Process || p.SessionNonce != origin.SessionNonce {
			return fmt.Errorf("replica lease cannot replace immutable lifetime")
		}
		if e := replicaCurrentAuthorities(*v, r.cfg.Policy, p.Target, p.BindingID, at); e != nil {
			return e
		}
		role, e := replicaRoleLive(*v, p.Target, p.RoleEpoch, at)
		if e != nil {
			return e
		}
		if !replicaGenerationAllowed(role, p.Generation, p.GenerationDigest, at) {
			return fmt.Errorf("replica generation withdrawn")
		}
		g, e := replicaGenerationLive(*v, p.Target, p.RoleEpoch, p.Generation, p.GenerationDigest, at)
		if e != nil {
			return e
		}
		if entry.Lease == nil {
			if p.LeaseSequence != 1 || p.PreviousLeaseHash != "" || !at.Before(origin.ExpiresAt) {
				return fmt.Errorf("initial replica lease expired or chain invalid")
			}
		} else {
			old := entry.Lease.Payload
			if !at.Before(old.ExpiresAt) || p.LeaseSequence != old.LeaseSequence+1 || p.PreviousLeaseHash != HashReplicaAuthorizationLeaseV3(*entry.Lease) || p.OriginDigest != old.OriginDigest || !p.ExpiresAt.After(old.ExpiresAt) {
				return fmt.Errorf("replica lease cannot resurrect/replace predecessor")
			}
		}
		roleExpiry := role.Current.Payload.ExpiresAt
		if role.Lease != nil {
			roleExpiry = role.Lease.Payload.ExpiresAt
		}
		if p.NotBefore.After(at) || p.ExpiresAt.After(roleExpiry) || p.ExpiresAt.After(g.Payload.ExpiresAt) {
			return fmt.Errorf("replica lease exceeds independent authority deadlines")
		}
		entry.Lease = &s
		v.bindings[p.BindingID] = entry
		return nil
	}
	return fmt.Errorf("unknown replica history operation")
}
func replicaSameRefs(a, b []ReplicaGenerationRef) bool {
	if len(a) != len(b) {
		return false
	}
	for _, ref := range a {
		if !replicaContains(b, ref.Generation, ref.Digest) {
			return false
		}
	}
	return true
}
func replicaSameLifetime(a, b LifetimeBindingV2) bool {
	return a.Target == b.Target && a.RoleEpoch == b.RoleEpoch && a.BindingID == b.BindingID && a.Generation == b.Generation && a.GenerationDigest == b.GenerationDigest && a.DeploymentDigest == b.DeploymentDigest && a.Process == b.Process && a.StartTicks == b.StartTicks && a.UID == b.UID && a.GID == b.GID && a.SessionNonce == b.SessionNonce
}
func replicaIntentValid(v replicaStoreView, policy ReplicaTrustPolicy, target ReplicaTarget, id string, at time.Time) (string, string, error) {
	entry, ok := v.bindings[id]
	if !ok || entry.Initial.Payload.Target != target || entry.Current.Payload.Action != "bind" || entry.Lease == nil {
		return "", "", fmt.Errorf("replica intent has no current binding lease")
	}
	p := entry.Initial.Payload
	if e := replicaMigrationGenerationFloor(v, target, p.RoleEpoch, p.Generation); e != nil {
		return "", "", e
	}
	role, e := replicaRoleLive(v, target, p.RoleEpoch, at)
	if e != nil {
		return "", "", e
	}
	if !replicaGenerationAllowed(role, p.Generation, p.GenerationDigest, at) {
		return "", "", fmt.Errorf("replica generation withdrawn")
	}
	if _, e = replicaGenerationLive(v, target, p.RoleEpoch, p.Generation, p.GenerationDigest, at); e != nil {
		return "", "", e
	}
	if e := replicaCurrentAuthorities(v, policy, target, id, at); e != nil {
		return "", "", e
	}
	lease := entry.Lease.Payload
	if at.Before(lease.NotBefore) || !at.Before(lease.ExpiresAt) {
		return "", "", fmt.Errorf("replica lease expired")
	}
	roleHash := HashRoleStateV2(role.Current)
	if role.Lease != nil {
		roleHash = HashRoleAuthorizationLeaseV2(*role.Lease)
	}
	return HashReplicaAuthorizationLeaseV3(*entry.Lease), roleHash, nil
}
func (r *ReplicaStore) cancelAgainst(view replicaStoreView, at time.Time) {
	for id, entry := range r.active {
		lease, role, e := replicaIntentValid(view, r.cfg.Policy, entry.target, entry.binding, at)
		if e != nil || lease != entry.lease || role != entry.roleLease {
			entry.cancel()
			delete(r.active, id)
		}
	}
}
func (r *ReplicaStore) cancelInvalid(at time.Time) { r.cancelAgainst(r.view, at) }

// trackIntent is deliberately private: no current caller may treat ledger-only
// state as admission. The future common fence must join native kernel/provider
// evidence, migration mode, incidents, health and ownership before any callback.
func (r *ReplicaStore) trackIntent(ctx context.Context, target ReplicaTarget, binding string) (context.Context, context.CancelFunc, error) {
	if e := r.lock(ctx); e != nil {
		return nil, nil, e
	}
	defer r.mu.Unlock()
	return r.trackIntentLocked(ctx, target, binding)
}

// Caller holds the ledger mutex; no permission is granted by this intent fence.
func (r *ReplicaStore) trackIntentLocked(ctx context.Context, target ReplicaTarget, binding string) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("replica intent context required")
	}
	if e := ctx.Err(); e != nil {
		return nil, nil, e
	}
	if e := r.usable(); e != nil {
		return nil, nil, e
	}
	lease, role, e := replicaIntentValid(r.view, r.cfg.Policy, target, binding, r.observedAt)
	if e != nil {
		return nil, nil, e
	}
	if len(r.active) >= 4096 || r.nextIntent == ^uint64(0) {
		return nil, nil, fmt.Errorf("replica intent context capacity exhausted")
	}
	deadline := replicaIntentDeadline(r.view, r.cfg.Policy, target, binding)
	child, cancel := context.WithDeadline(ctx, deadline)
	r.nextIntent++
	id := r.nextIntent
	effectiveDeadline, _ := child.Deadline()
	r.active[id] = replicaIntent{target: target, binding: binding, cancel: cancel, lease: lease, roleLease: role, ctx: child, deadline: effectiveDeadline}
	release := func() {
		r.mu.Lock()
		if child.Err() == context.DeadlineExceeded && effectiveDeadline.After(r.observedAt) {
			r.observedAt = effectiveDeadline
		}
		delete(r.active, id)
		r.mu.Unlock()
		cancel()
	}
	return child, release, nil
}

// Required origin authority, including the role signer accepted at initial
// bind, remains independently live. A new current-role key cannot wash retired
// origin authority; preserving a live process across that rotation requires a
// separately reviewed reattestation protocol, absent here. Historical replay uses
// the protected accepted time; new intent/renewal uses current time instead.
func replicaCurrentAuthorities(v replicaStoreView, policy ReplicaTrustPolicy, target ReplicaTarget, id string, at time.Time) error {
	b, ok := v.bindings[id]
	if !ok {
		return fmt.Errorf("replica origin missing")
	}
	p := b.Initial.Payload
	role, ok := v.roles[replicaTargetKey(target)]
	if !ok {
		return fmt.Errorf("replica role missing")
	}
	gen, ok := v.generations[p.GenerationDigest]
	if !ok {
		return fmt.Errorf("replica generation missing")
	}
	required := []struct {
		signer  string
		purpose ReplicaPurpose
	}{{b.Initial.Signer, ReplicaPurposeBinding}, {b.OriginRole.Signer, ReplicaPurposeRole}, {gen.Signer, ReplicaPurposeGeneration}, {role.Current.Signer, ReplicaPurposeRole}}
	if b.Lease != nil {
		required = append(required, struct {
			signer  string
			purpose ReplicaPurpose
		}{b.Lease.Signer, ReplicaPurposeLease})
	}
	if role.Lease != nil {
		required = append(required, struct {
			signer  string
			purpose ReplicaPurpose
		}{role.Lease.Signer, ReplicaPurposeRoleLease})
	}
	for _, authority := range required {
		if e := ReplicaAuthorityCurrent(policy, authority.signer, authority.purpose, target, p.RoleEpoch, p.GenerationDigest, at); e != nil {
			return e
		}
	}
	return nil
}
func replicaIntentDeadline(v replicaStoreView, policy ReplicaTrustPolicy, target ReplicaTarget, id string) time.Time {
	b := v.bindings[id]
	p := b.Initial.Payload
	role := v.roles[replicaTargetKey(target)]
	gen := v.generations[p.GenerationDigest]
	deadline := b.Lease.Payload.ExpiresAt
	minimum := func(value time.Time) {
		if !value.IsZero() && value.Before(deadline) {
			deadline = value
		}
	}
	if role.Lease != nil {
		minimum(role.Lease.Payload.ExpiresAt)
	} else {
		minimum(role.Current.Payload.ExpiresAt)
	}
	minimum(gen.Payload.ExpiresAt)
	if len(role.Current.Payload.AllowedGenerations) == 2 {
		refs := role.Current.Payload.AllowedGenerations
		if p.Generation < refs[len(refs)-1].Generation {
			minimum(role.Current.Payload.OverlapExpiresAt)
		}
	}
	signers := []string{b.Initial.Signer, b.OriginRole.Signer, b.Lease.Signer, role.Current.Signer, gen.Signer}
	if role.Lease != nil {
		signers = append(signers, role.Lease.Signer)
	}
	for _, signer := range signers {
		g := policy.Keys[signer]
		minimum(g.NotAfter)
		minimum(g.RetiredAt)
	}
	return deadline
}
