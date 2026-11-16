//go:build linux

package secretrelease

import (
	"context"
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func nativeFence(t *testing.T, f *fixture, guard Gate) (*nativecontrol.Store, *AuthorityGate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rp, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := nativecontrol.Open(nativecontrol.Config{Directory: dir, Target: f.id.NodeID, BootID: f.id.BootID, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: pub, Resources: []string{f.signed.Grant.Binding.SecretID}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": rp}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = store.Close(ctx)
	})
	state, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	l, err := nativecontrol.SignLease(nativecontrol.Lease{Target: f.id.NodeID, BootID: f.id.BootID, Resource: f.signed.Grant.Binding.SecretID, ObjectHash: f.signed.Grant.Binding.ObjectHash, Controller: "xhelix", Instance: strings.Repeat("a", 32), Generation: 1, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "owner"}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyOwnership(l); err != nil {
		t.Fatal(err)
	}
	g, err := NewAuthorityGate(store, "xhelix", strings.Repeat("a", 32), guard)
	if err != nil {
		t.Fatal(err)
	}
	return store, g
}

func TestNativeAuthorityFenceCannotBeErasedByInnerGuard(t *testing.T) {
	for _, mode := range []string{"allowed", "hold-before", "hold-during-guard", "hold-after-accept", "nil-guard-context", "inner-deny"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			var store *nativecontrol.Store
			openHold := func() {
				t.Helper()
				if _, err := store.OpenHold(nativecontrol.Scope{Kind: "host"}, "detector", "native restriction", "incident-1"); err != nil {
					t.Fatal(err)
				}
			}
			guard := gateFunc(func(_ context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
				if mode == "hold-during-guard" {
					openHold()
				}
				if mode == "nil-guard-context" {
					return action(nil)
				}
				if mode == "inner-deny" {
					return context.Canceled
				}
				// Deliberately discard the ownership context. The composition must
				// preserve it independently of this guard's choice.
				return action(context.Background())
			})
			var gate *AuthorityGate
			store, gate = nativeFence(t, f, guard)
			f.engine.gate = gate
			if mode == "hold-before" {
				openHold()
			}
			if mode == "hold-after-accept" {
				opened := false
				f.engine.now = func() time.Time {
					if !opened && f.journal.Stats().Records > 0 {
						opened = true
						openHold()
					}
					return f.now
				}
			}
			calls := 0
			err := f.engine.releaseObserved(context.Background(), f.id, f.signed, f.sf, func(ctx context.Context, _ []byte) error { calls++; return ctx.Err() })
			if mode == "allowed" {
				if err != nil || calls != 1 {
					t.Fatalf("valid release failed: %v calls %d", err, calls)
				}
			} else if err == nil || calls != 0 {
				t.Fatalf("restriction bypassed: %v calls %d", err, calls)
			}
			wantRecords := uint64(0)
			if mode == "allowed" || mode == "hold-after-accept" {
				wantRecords = 1
			}
			if uint64(f.journal.Stats().Records) != wantRecords {
				t.Fatal("wrong capability consumption boundary")
			}
			if store.Status().Active != 0 {
				t.Fatal("authority admission leaked")
			}
		})
	}
}

func TestNativeAuthorityGateRequiresIndependentGuardAndMatchingIdentity(t *testing.T) {
	f := newFixture(t)
	store, gate := nativeFence(t, f, admitGate)
	var typedNil gateFunc
	for _, guard := range []Gate{nil, typedNil} {
		if _, err := NewAuthorityGate(store, "xhelix", strings.Repeat("a", 32), guard); err == nil {
			t.Fatal("missing independent guard accepted")
		}
	}
	for _, mode := range []string{"node", "boot", "unauthenticated", "resource", "object"} {
		t.Run(mode, func(t *testing.T) {
			id, g := f.id, f.signed.Grant
			switch mode {
			case "node":
				id.NodeID = "other"
			case "boot":
				id.BootID = "22222222-2222-2222-2222-222222222222"
			case "unauthenticated":
				id.Workload.Authenticated = false
			case "resource":
				g.Binding.SecretID = "other"
			case "object":
				g.Binding.ObjectHash = strings.Repeat("f", 64)
			}
			if err := gate.WithAllowedRelease(context.Background(), id, g, func(context.Context) error { t.Fatal("mismatched identity admitted"); return nil }); err == nil {
				t.Fatal("mismatch accepted")
			}
		})
	}
	if err := store.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuthorityGate(store, "xhelix", strings.Repeat("a", 32), admitGate); err == nil {
		t.Fatal("closed store accepted")
	}
}
