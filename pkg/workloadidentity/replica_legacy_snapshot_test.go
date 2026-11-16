//go:build linux

package workloadidentity

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLegacyReplicaReviewCoversRetainedOwnersAndIgnoresOtherRoleChurn(t *testing.T) {
	r, _, key, boot := roleFixture(t)
	first := applyRole(t, r, key, "web", 1234, *boot)
	*boot++
	e := event(1236, 11, 99, *boot)
	e.UID = 1000
	r.ObserveAndEnrich(&e)
	next := first.Manifest
	next.Generation++
	next.Sequence++
	next.PreviousHash = Hash(first)
	next.Processes = []ProcessRef{{PID: 1236, StartBootNS: 11, CgroupID: 99}}
	second := signed(t, key, next)
	if _, err := r.Apply(second); err != nil {
		t.Fatal(err)
	}
	snapshot, err := r.LegacyRoleSnapshot(context.Background(), next.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.GenerationHighWater != 2 || snapshot.CurrentIntent == nil || Hash(snapshot.CurrentIntent.Signed) != Hash(second) || len(snapshot.OwnedLifetimes) != 2 || snapshot.OwnedLifetimes[0].PID != 1234 || snapshot.OwnedLifetimes[1].PID != 1236 {
		t.Fatalf("review lost replaced lifetime or current generation: %+v", snapshot)
	}
	dropped := snapshot
	dropped.OwnedLifetimes = append([]LegacyOwnedLifetime(nil), snapshot.OwnedLifetimes[1:]...)
	if legacyRoleSnapshotHash(dropped) == snapshot.Hash {
		t.Fatal("review hash authenticated only the current manifest")
	}
	rolled := snapshot
	rolled.GenerationHighWater--
	if legacyRoleSnapshotHash(rolled) == snapshot.Hash {
		t.Fatal("review hash omitted generation high-water")
	}
	*boot++
	applyRole(t, r, key, "db-worker", 1235, *boot)
	again, err := r.LegacyRoleSnapshot(context.Background(), next.Scope)
	if err != nil || again.Hash != snapshot.Hash {
		t.Fatal("unrelated role invalidated scoped review", err)
	}
	// Returned review material must not alias the authoritative registry.
	snapshot.CurrentIntent.Signed.Manifest.Processes[0].PID = 77
	snapshot.OwnedLifetimes[0].PID = 88
	unchanged, err := r.LegacyRoleSnapshot(context.Background(), next.Scope)
	if err != nil || unchanged.Hash != again.Hash {
		t.Fatal("caller mutation changed actual legacy review", err)
	}
}

func TestLegacyReplicaSnapshotRefusesAmbiguousRoleAndHonorsLockCancellation(t *testing.T) {
	r, _, key, boot := fixture(t)
	e := event(1234, 10, 99, *boot)
	r.ObserveAndEnrich(&e)
	intent := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(intent); err != nil {
		t.Fatal(err)
	}
	scope := intent.Manifest.Scope
	scope.Role = "web"
	if _, err := r.LegacyRoleSnapshot(context.Background(), scope); err == nil {
		t.Fatal("unpartitioned app intent was silently assigned to an explicit role")
	}
	r.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	done := make(chan error, 1)
	go func() { _, err := r.LegacyRoleSnapshot(ctx, scope); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Error("review ignored lock-wait deadline", err)
		}
	case <-time.After(time.Second):
		t.Error("review wait escaped its operation context")
	}
	cancel()
	r.mu.Unlock()
	if _, err := r.LegacyRoleSnapshot(nil, scope); err == nil {
		t.Fatal("nil context accepted")
	}
	for _, invalid := range []string{" web", "web\tadmin", string([]byte{0xff})} {
		bad := scope
		bad.Role = invalid
		if _, err := r.LegacyRoleSnapshot(context.Background(), bad); err == nil {
			t.Fatal("noncanonical replica target accepted")
		}
	}
}
