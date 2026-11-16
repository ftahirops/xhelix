package workloadidentity

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ValidateIntent verifies a signed intent against this registry's protected
// authority, node and boot before a caller performs kernel observation. It does
// not observe a process, check/consume sequence state, persist intent, grant any
// permission or promise that a later Apply will succeed. Apply independently
// repeats signature, sequence and fresh-observation admission. Callers must not
// invoke this method while retaining a registry callback/read lock.
func (r *Registry) ValidateIntent(ctx context.Context, s SignedManifest) error {
	if r == nil || ctx == nil {
		return fmt.Errorf("initialized identity registry and intent context required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Bound the only caller-owned slice before copying, and the encoded signature
	// before decoding. The manifest validator bounds every identity string below.
	if len(s.Manifest.Processes) > 256 || len(s.Signer) > 128 || strings.TrimSpace(s.Signer) == "" || len(s.Signature) != 88 {
		return fmt.Errorf("bounded signed workload intent required")
	}
	m := s.Manifest
	for _, field := range []struct {
		value string
		max   int
	}{{m.NodeID, 128}, {m.BootID, 36}, {m.Scope.Organization, 256}, {m.Scope.Tenant, 256}, {m.Scope.Application, 256}, {m.Scope.Role, 128}, {m.Role, 128}, {m.DeploymentDigest, 71}, {m.PreviousHash, 64}, {m.Action, 6}} {
		if len(field.value) > field.max {
			return fmt.Errorf("workload intent identity exceeds preflight budget")
		}
	}
	s = cloneSigned(s)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !r.mu.TryRLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	defer r.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.closed || r.nativeStopping.Load() || r.stateErr != nil || r.nativeObservationLoss || !r.NativeHealth().Ready || r.now == nil {
		return fmt.Errorf("identity registry unavailable for intent preflight")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return err
	}
	if err := verify(s, r.cfg.Policy, r.cfg.NodeID, r.now().UTC()); err != nil {
		return err
	}
	if s.Manifest.BootID != r.cfg.BootID {
		return fmt.Errorf("manifest targets a different boot")
	}
	if r.legacyReplicaFencedLocked(s.Manifest.Scope) {
		return ErrLegacyReplicaModeWithdrawn
	}
	return ctx.Err()
}
