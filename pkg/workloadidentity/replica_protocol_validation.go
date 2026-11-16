package workloadidentity

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func replicaProtocolHex(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func replicaProtocolText(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}
func replicaProtocolTarget(t ReplicaTarget) bool {
	return replicaProtocolText(t.NodeID, 128) && validBootID(t.BootID) && t.Scope.validate() == nil && replicaProtocolText(t.Scope.Organization, 256) && replicaProtocolText(t.Scope.Tenant, 256) && replicaProtocolText(t.Scope.Application, 256) && replicaProtocolText(t.Scope.Role, 128)
}
func replicaProtocolFence(f ReplicaFence) bool {
	return replicaProtocolHex(f.StoreInstance) && f.ExpectedRevision > 0 && f.ExpectedRevision < math.MaxUint64 && replicaProtocolHex(f.ExpectedHash)
}
func replicaProtocolSequence(seq uint64, prev string) bool {
	return seq > 0 && seq < math.MaxUint64 && (seq == 1 && prev == "" || seq > 1 && replicaProtocolHex(prev))
}
func replicaProtocolTime(issued, expires, at time.Time) bool {
	_, iz := issued.Zone()
	_, ez := expires.Zone()
	_, az := at.Zone()
	return !issued.IsZero() && !expires.IsZero() && !at.IsZero() && iz == 0 && ez == 0 && az == 0 && !at.Before(issued) && at.Before(expires) && expires.After(issued) && expires.Sub(issued) <= MaxReplicaMessageLifetime
}
func replicaProtocolProcess(p ProcessRef) bool {
	return p.PID > 1 && p.PID <= math.MaxInt32 && p.StartBootNS > 0 && p.CgroupID > 0
}
func replicaProtocolCgroups(ids []uint64) bool {
	if len(ids) == 0 || len(ids) > MaxReplicaCgroups {
		return false
	}
	for i, id := range ids {
		if id == 0 || i > 0 && id <= ids[i-1] {
			return false
		}
	}
	return true
}
func replicaProtocolRefs(refs []ReplicaGenerationRef, high uint64, empty bool) bool {
	if high == 0 || len(refs) > MaxReplicaGenerations || !empty && len(refs) == 0 {
		return false
	}
	for i, r := range refs {
		if r.Generation == 0 || r.Generation > high || !replicaProtocolHex(r.Digest) || i > 0 && r.Generation <= refs[i-1].Generation {
			return false
		}
	}
	return true
}
func replicaProtocolPurpose(p ReplicaPurpose) bool {
	switch p {
	case ReplicaPurposeRole, ReplicaPurposeGeneration, ReplicaPurposeBinding, ReplicaPurposeMode, ReplicaPurposeLease, ReplicaPurposeRoleLease, ReplicaPurposeModeRecovery:
		return true
	}
	return false
}
func replicaProtocolKeyGroup(p ReplicaPurpose) int {
	switch p {
	case ReplicaPurposeRole, ReplicaPurposeGeneration, ReplicaPurposeMode, ReplicaPurposeRoleLease, ReplicaPurposeModeRecovery:
		return 1
	case ReplicaPurposeBinding, ReplicaPurposeLease:
		return 2
	}
	return 0
}

// ValidateReplicaTrustPolicy checks bounded exact local delegation. It never
// derives trust from an observed hash, label, UID or application assertion.
func ValidateReplicaTrustPolicy(p ReplicaTrustPolicy) error {
	if p.Version != 2 || len(p.Keys) == 0 || len(p.Keys) > MaxReplicaTrustKeys {
		return fmt.Errorf("invalid replica trust policy")
	}
	keyGroups := map[string]int{}
	totalFloors := 0
	totalGenerations, totalCgroups := 0, 0
	for name, g := range p.Keys {
		if !replicaProtocolText(name, 128) || len(g.PublicKey) != ed25519.PublicKeySize || len(g.Purposes) == 0 || len(g.Purposes) > 6 || len(g.Floors) == 0 || len(g.Floors) > MaxReplicaTrustFloors || g.MaxValidity <= 0 || g.MaxValidity > MaxReplicaMessageLifetime || !replicaProtocolKeyTimes(g) {
			return fmt.Errorf("invalid exact replica signer delegation")
		}
		seen := map[ReplicaPurpose]bool{}
		group := 0
		for _, purpose := range g.Purposes {
			if !replicaProtocolPurpose(purpose) || seen[purpose] || group != 0 && group != replicaProtocolKeyGroup(purpose) {
				return fmt.Errorf("ambiguous or conflicting replica key purpose")
			}
			seen[purpose] = true
			group = replicaProtocolKeyGroup(purpose)
		}
		key := string(g.PublicKey)
		if old := keyGroups[key]; old != 0 && old != group {
			return fmt.Errorf("replica policy and binding authorities must use different keys")
		}
		keyGroups[key] = group
		totalFloors += len(g.Floors)
		if totalFloors > MaxReplicaTrustFloors {
			return fmt.Errorf("replica trust floors exceed budget")
		}
		seenFloor := map[string]bool{}
		for _, f := range g.Floors {
			if !replicaProtocolTarget(f.Target) || f.RoleEpoch == 0 || len(f.Generations) == 0 || len(f.Generations) > MaxReplicaTrustGenerations {
				return fmt.Errorf("invalid replica role floor")
			}
			identity, _ := json.Marshal(struct {
				Target ReplicaTarget
				Epoch  uint64
			}{f.Target, f.RoleEpoch})
			if seenFloor[string(identity)] {
				return fmt.Errorf("duplicate replica role floor")
			}
			seenFloor[string(identity)] = true
			for i, generation := range f.Generations {
				totalGenerations++
				totalCgroups += len(generation.CgroupIDs)
				if totalGenerations > MaxReplicaTrustGenerations || totalCgroups > MaxReplicaTrustCgroups {
					return fmt.Errorf("replica trust generation/cgroup budget exceeded")
				}
				if !replicaProtocolGenerationFloor(generation) || i > 0 && generation.Generation <= f.Generations[i-1].Generation {
					return fmt.Errorf("invalid exact replica generation floor")
				}
			}
		}
	}
	return nil
}

func replicaProtocolUTC(t time.Time) bool { _, offset := t.Zone(); return !t.IsZero() && offset == 0 }
func replicaProtocolKeyTimes(g ReplicaTrustGrant) bool {
	return replicaProtocolUTC(g.NotBefore) && replicaProtocolUTC(g.NotAfter) && g.NotAfter.After(g.NotBefore) && g.NotAfter.Sub(g.NotBefore) <= 366*24*time.Hour && (g.RetiredAt.IsZero() || replicaProtocolUTC(g.RetiredAt) && g.RetiredAt.After(g.NotBefore) && !g.RetiredAt.After(g.NotAfter))
}
func replicaProtocolKeyActive(g ReplicaTrustGrant, at time.Time) bool {
	return replicaProtocolUTC(at) && !at.Before(g.NotBefore) && at.Before(g.NotAfter) && (g.RetiredAt.IsZero() || at.Before(g.RetiredAt))
}

// ReplicaAuthorityCurrent checks a protected authority's present delegation.
// Callers replay signatures at trusted historical acceptance times, but MUST
// separately check every required origin/current signer here at current time.
// This check does not attest a process, current ledger state or release effect.
func ReplicaAuthorityCurrent(p ReplicaTrustPolicy, signer string, purpose ReplicaPurpose, target ReplicaTarget, epoch uint64, generationDigest string, at time.Time) error {
	if err := ValidateReplicaTrustPolicy(p); err != nil {
		return err
	}
	g, ok := p.Keys[signer]
	if !ok || !replicaProtocolPurpose(purpose) || !replicaProtocolTarget(target) || epoch == 0 || !replicaProtocolKeyActive(g, at) {
		return fmt.Errorf("replica authority unavailable at current time")
	}
	allowed := false
	for _, v := range g.Purposes {
		if v == purpose {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("replica authority purpose unavailable")
	}
	if generationDigest != "" && !replicaProtocolHex(generationDigest) || generationDigest == "" && (purpose == ReplicaPurposeGeneration || purpose == ReplicaPurposeBinding || purpose == ReplicaPurposeLease) {
		return fmt.Errorf("exact replica authority generation required")
	}
	for _, f := range g.Floors {
		if f.Target != target || f.RoleEpoch != epoch {
			continue
		}
		if generationDigest == "" {
			return nil
		}
		for _, generation := range f.Generations {
			if generation.GenerationDigest == generationDigest {
				return nil
			}
		}
	}
	return fmt.Errorf("replica authority current exact floor unavailable")
}
func replicaProtocolGenerationFloor(g ReplicaGenerationFloor) bool {
	return g.Generation > 0 && replicaProtocolHex(g.GenerationDigest) && validDigest(g.DeploymentDigest) && g.UID > 0 && g.GID > 0 && replicaProtocolHex(g.ConfinementFloorDigest) && replicaProtocolHex(g.HelperSHA256) && replicaProtocolHex(g.AppSHA256) && replicaProtocolCgroups(g.CgroupIDs)
}
func cloneReplicaTrustPolicy(p ReplicaTrustPolicy) (ReplicaTrustPolicy, error) {
	if err := ValidateReplicaTrustPolicy(p); err != nil {
		return ReplicaTrustPolicy{}, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return ReplicaTrustPolicy{}, err
	}
	var out ReplicaTrustPolicy
	err = json.Unmarshal(raw, &out)
	return out, err
}

type replicaProtocolMeta struct {
	target          ReplicaTarget
	epoch           uint64
	issued, expires time.Time
	refs            []ReplicaGenerationRef
	process         *ProcessRef
	uid, gid        uint32
	deployment      string
	generation      *GenerationApprovalV2
}

func replicaProtocolValidate(payload any, at time.Time) (replicaProtocolMeta, error) {
	var m replicaProtocolMeta
	valid := false
	switch p := payload.(type) {
	case RoleStateV2:
		m = replicaProtocolMeta{target: p.Target, epoch: p.RoleEpoch, issued: p.IssuedAt, expires: p.ExpiresAt, refs: p.AllowedGenerations}
		valid = p.Version == 2 && p.AllowedGenerations != nil && replicaProtocolFence(p.Fence) && replicaProtocolSequence(p.Sequence, p.PreviousHash) && (p.Action == "allow" || p.Action == "revoke") && replicaProtocolRefs(p.AllowedGenerations, p.GenerationHighWater, p.Action == "revoke")
		if p.Action == "revoke" {
			valid = valid && len(p.AllowedGenerations) == 0 && p.OverlapExpiresAt.IsZero()
		} else if len(p.AllowedGenerations) == 2 {
			_, offset := p.OverlapExpiresAt.Zone()
			valid = valid && offset == 0 && p.OverlapExpiresAt.After(p.IssuedAt) && !p.OverlapExpiresAt.After(p.ExpiresAt)
		} else {
			valid = valid && p.OverlapExpiresAt.IsZero()
		}
	case GenerationApprovalV2:
		m = replicaProtocolMeta{target: p.Target, epoch: p.RoleEpoch, issued: p.IssuedAt, expires: p.ExpiresAt, generation: &p}
		valid = p.Version == 2 && p.Generation > 0 && validDigest(p.DeploymentDigest) && p.UID > 0 && p.GID > 0 && replicaProtocolHex(p.ConfinementFloorDigest) && replicaProtocolHex(p.HelperSHA256) && replicaProtocolHex(p.AppSHA256) && replicaProtocolCgroups(p.CgroupIDs)
	case LifetimeBindingV2:
		m = replicaProtocolMeta{target: p.Target, epoch: p.RoleEpoch, issued: p.IssuedAt, expires: p.ExpiresAt, refs: []ReplicaGenerationRef{{p.Generation, p.GenerationDigest}}, process: &p.Process, uid: p.UID, gid: p.GID, deployment: p.DeploymentDigest}
		valid = p.Version == 2 && replicaProtocolFence(p.Fence) && replicaProtocolHex(p.BindingID) && replicaProtocolHex(p.SessionNonce) && replicaProtocolSequence(p.Sequence, p.PreviousHash) && replicaProtocolProcess(p.Process) && p.StartTicks > 0 && p.UID > 0 && p.GID > 0 && validDigest(p.DeploymentDigest) && p.Generation > 0 && replicaProtocolHex(p.GenerationDigest)
		valid = valid && (p.Action == "bind" && p.Sequence == 1 && p.InitialDigest == "" || p.Action == "revoke" && p.Sequence == 2 && replicaProtocolHex(p.InitialDigest) && p.PreviousHash == p.InitialDigest)
	case ReplicaModeTransitionV2:
		m = replicaProtocolMeta{target: p.Target, epoch: p.RoleEpoch, issued: p.IssuedAt, expires: p.ExpiresAt}
		valid = p.Version == 2 && replicaProtocolFence(p.Fence) && p.From == "legacy_v1" && p.To == "replica_v2" && replicaProtocolHex(p.LegacyHash)
	case ReplicaAuthorizationLeaseV3:
		m = replicaProtocolMeta{target: p.Target, epoch: p.RoleEpoch, issued: p.IssuedAt, expires: p.ExpiresAt, refs: []ReplicaGenerationRef{{p.Generation, p.GenerationDigest}}, process: &p.Process}
		_, offset := p.NotBefore.Zone()
		valid = p.Version == 3 && replicaProtocolFence(p.Fence) && replicaProtocolHex(p.BindingID) && replicaProtocolHex(p.SessionNonce) && replicaProtocolHex(p.LifetimeDigest) && replicaProtocolHex(p.OriginDigest) && p.Generation > 0 && replicaProtocolHex(p.GenerationDigest) && replicaProtocolProcess(p.Process) && replicaProtocolSequence(p.LeaseSequence, p.PreviousLeaseHash) && !p.NotBefore.IsZero() && offset == 0 && !p.NotBefore.Before(p.IssuedAt) && p.NotBefore.Before(p.ExpiresAt) && !at.Before(p.NotBefore)
	case RoleAuthorizationLeaseV2:
		m = replicaProtocolMeta{target: p.Target, epoch: p.RoleEpoch, issued: p.IssuedAt, expires: p.ExpiresAt, refs: p.AllowedGenerations}
		_, offset := p.NotBefore.Zone()
		valid = p.Version == 2 && replicaProtocolFence(p.Fence) && replicaProtocolHex(p.RoleStateHash) && p.RoleStateSequence > 0 && p.RoleStateSequence < math.MaxUint64 && replicaProtocolRefs(p.AllowedGenerations, p.GenerationHighWater, false) && replicaProtocolSequence(p.LeaseSequence, p.PreviousLeaseHash) && !p.NotBefore.IsZero() && offset == 0 && !p.NotBefore.Before(p.IssuedAt) && p.NotBefore.Before(p.ExpiresAt) && !at.Before(p.NotBefore)
	}
	if !valid || !replicaProtocolTarget(m.target) || m.epoch == 0 || !replicaProtocolTime(m.issued, m.expires, at) {
		return m, fmt.Errorf("invalid or inactive replica protocol payload")
	}
	return m, nil
}

func replicaProtocolFloorAllows(f ReplicaTrustFloor, m replicaProtocolMeta, digest string) bool {
	if f.Target != m.target || f.RoleEpoch != m.epoch {
		return false
	}
	if m.generation != nil {
		p := m.generation
		for _, g := range f.Generations {
			if g.Generation == p.Generation && g.GenerationDigest == digest && g.DeploymentDigest == p.DeploymentDigest && g.UID == p.UID && g.GID == p.GID && g.ConfinementFloorDigest == p.ConfinementFloorDigest && g.HelperSHA256 == p.HelperSHA256 && g.AppSHA256 == p.AppSHA256 {
				for _, cg := range p.CgroupIDs {
					if !replicaProtocolContainsCgroup(g.CgroupIDs, cg) {
						return false
					}
				}
				return true
			}
		}
		return false
	}
	for _, ref := range m.refs {
		found := false
		for _, g := range f.Generations {
			if ref.Generation == g.Generation && ref.Digest == g.GenerationDigest && (m.uid == 0 || m.uid == g.UID) && (m.gid == 0 || m.gid == g.GID) && (m.deployment == "" || m.deployment == g.DeploymentDigest) && (m.process == nil || replicaProtocolContainsCgroup(g.CgroupIDs, m.process.CgroupID)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func replicaProtocolContainsCgroup(ids []uint64, id uint64) bool {
	for _, cg := range ids {
		if cg == id {
			return true
		}
	}
	return false
}
