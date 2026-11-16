package workloadidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// LegacyRoleSnapshotV2 is review evidence for a future joined mode transition.
// Its digest covers both current signed intent and all retained ownership for
// that explicit role. It grants neither replica membership nor native access.
// ReplicaModeTransitionV2.LegacyHash must name this digest, not merely the hash
// of the latest manifest (which omits older process ownership tombstones).
type LegacyRoleSnapshotV2 struct {
	Version             int                   `json:"version"`
	Target              ReplicaTarget         `json:"target"`
	CurrentIntent       *Entry                `json:"current_intent"`
	GenerationHighWater uint64                `json:"generation_high_water"`
	OwnedLifetimes      []LegacyOwnedLifetime `json:"owned_lifetimes"`
	Hash                string                `json:"hash"`
}

type LegacyOwnedLifetime struct {
	BootID      string `json:"boot_id"`
	PID         uint32 `json:"pid"`
	StartBootNS uint64 `json:"process_start_boot_ns"`
}

func legacyRoleSnapshotHash(s LegacyRoleSnapshotV2) string {
	s.Hash = ""
	raw, _ := json.Marshal(s)
	h := sha256.Sum256(append([]byte("xhelix.workload.legacy-role-snapshot.v2\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// The independent mode signature authenticates these complete legacy facts.
// This checks bounded unambiguous shape only, not original legacy-key trust.
func validateLegacyMigrationSnapshot(s LegacyRoleSnapshotV2) error {
	if s.Version != 2 || !replicaProtocolTarget(s.Target) || !replicaProtocolHex(s.Hash) || s.Hash != legacyRoleSnapshotHash(s) || len(s.OwnedLifetimes) > maxOwners {
		return fmt.Errorf("invalid authenticated legacy role snapshot")
	}
	for i, p := range s.OwnedLifetimes {
		if p.BootID != s.Target.BootID || p.PID <= 1 || p.PID > 1<<31-1 || p.StartBootNS == 0 {
			return fmt.Errorf("invalid legacy ownership lifetime")
		}
		if i > 0 {
			old := s.OwnedLifetimes[i-1]
			if p.PID < old.PID || p.PID == old.PID && p.StartBootNS <= old.StartBootNS {
				return fmt.Errorf("legacy owners must be sorted and unique")
			}
		}
	}
	if s.CurrentIntent == nil {
		if s.GenerationHighWater != 0 || len(s.OwnedLifetimes) != 0 {
			return fmt.Errorf("legacy facts missing their signed intent")
		}
		return nil
	}
	e := s.CurrentIntent
	m := e.Signed.Manifest
	if m.NodeID != s.Target.NodeID || m.Scope != s.Target.Scope || m.validate(e.AppliedAt) != nil || e.AppliedBootNS == 0 || !replicaProtocolText(e.Signed.Signer, 128) || len(e.Signed.Signature) != 88 || s.GenerationHighWater != m.Generation {
		return fmt.Errorf("legacy intent facts do not match reviewed role")
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signed.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != e.Signed.Signature {
		return fmt.Errorf("canonical legacy signature required for migration")
	}
	if m.BootID == s.Target.BootID {
		for _, p := range m.Processes {
			found := false
			for _, owner := range s.OwnedLifetimes {
				if owner.PID == p.PID && owner.StartBootNS == p.StartBootNS {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("current legacy process missing ownership tombstone")
			}
		}
	}
	return nil
}

// LegacyRoleSnapshot reads the actual registry under owned read custody. A
// request's supplied owner list or generation counter can never stand in for
// this snapshot. Unpartitioned application intent is deliberately unsupported:
// it requires a separate reviewed application-partition migration, rather than
// guessing which explicit role owns its older process lifetimes.
func (r *Registry) LegacyRoleSnapshot(ctx context.Context, scope Scope) (LegacyRoleSnapshotV2, error) {
	if r == nil || ctx == nil || !replicaProtocolTarget(ReplicaTarget{NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Scope: scope}) {
		return LegacyRoleSnapshotV2{}, fmt.Errorf("initialized registry, context and explicit role scope required")
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return LegacyRoleSnapshotV2{}, err
		}
		if r.mu.TryRLock() {
			break
		}
		select {
		case <-ctx.Done():
			return LegacyRoleSnapshotV2{}, ctx.Err()
		case <-ticker.C:
		}
	}
	defer r.mu.RUnlock()
	return r.legacyRoleSnapshotLocked(ctx, scope)
}

// Caller retains the registry read or write lock, including through any later
// compare-and-swap and durable legacy withdrawal performed by a mode bridge.
func (r *Registry) legacyRoleSnapshotLocked(ctx context.Context, scope Scope) (LegacyRoleSnapshotV2, error) {
	if ctx == nil || !replicaProtocolTarget(ReplicaTarget{NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Scope: scope}) {
		return LegacyRoleSnapshotV2{}, fmt.Errorf("canonical replica review target and context required")
	}
	if err := ctx.Err(); err != nil {
		return LegacyRoleSnapshotV2{}, err
	}
	if r.closed || r.nativeStopping.Load() || r.stateErr != nil {
		return LegacyRoleSnapshotV2{}, fmt.Errorf("legacy registry unavailable for migration review")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return LegacyRoleSnapshotV2{}, err
	}
	unpartitioned := scope
	unpartitioned.Role = ""
	if _, exists := r.state.Entries[unpartitioned.key()]; exists {
		return LegacyRoleSnapshotV2{}, fmt.Errorf("unpartitioned application intent requires explicit partition migration")
	}
	s := LegacyRoleSnapshotV2{Version: ReplicaProtocolVersion, Target: ReplicaTarget{NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Scope: scope}, OwnedLifetimes: []LegacyOwnedLifetime{}}
	if entry, exists := r.state.Entries[scope.key()]; exists {
		if !replicaProtocolText(entry.Signed.Signer, 128) {
			return LegacyRoleSnapshotV2{}, fmt.Errorf("legacy signer requires canonical reviewed replacement before migration")
		}
		copied := cloneEntry(entry)
		s.CurrentIntent = &copied
		s.GenerationHighWater = copied.Signed.Manifest.Generation
	}
	for i, owner := range r.state.Owners {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return LegacyRoleSnapshotV2{}, err
			}
		}
		if owner.Scope == scope && owner.BootID == r.cfg.BootID {
			s.OwnedLifetimes = append(s.OwnedLifetimes, LegacyOwnedLifetime{owner.BootID, owner.PID, owner.StartBootNS})
		}
	}
	sort.Slice(s.OwnedLifetimes, func(i, j int) bool {
		a, b := s.OwnedLifetimes[i], s.OwnedLifetimes[j]
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		return a.StartBootNS < b.StartBootNS
	})
	s.Hash = legacyRoleSnapshotHash(s)
	if err := validateLegacyMigrationSnapshot(s); err != nil {
		return LegacyRoleSnapshotV2{}, err
	}
	if err := ctx.Err(); err != nil {
		return LegacyRoleSnapshotV2{}, err
	}
	return s, nil
}
