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

type falseMeasuredProviderGuard struct{ provider *AppArmorConfinement }

func (g falseMeasuredProviderGuard) MeasuredConfinementProvider() *AppArmorConfinement {
	return g.provider
}
func (g falseMeasuredProviderGuard) WithAllowedRelease(ctx context.Context, _ workloadidentity.ObservedProcess, _ Grant, action func(context.Context) error) error {
	return action(ctx)
}

func TestNativeGateRejectsClaimedProviderWithoutActualMeasuredCallback(t *testing.T) {
	f := measuredConfinement(t)
	f.activate(t)
	if err := f.c.CheckMeasuredBinding(f.id, f.g, f.g.RoleFloorDigest); err != nil {
		t.Fatal(err)
	}
	ownerPub, ownerKey, _ := ed25519.GenerateKey(nil)
	recoveryPub, _, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := nativecontrol.Open(nativecontrol.Config{Directory: dir, Target: f.cfg.NodeID, BootID: f.cfg.BootID, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: ownerPub, Resources: []string{f.g.Binding.SecretID}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": recoveryPub}})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(context.Background())
	state, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lease, err := nativecontrol.SignLease(nativecontrol.Lease{Target: f.cfg.NodeID, BootID: f.cfg.BootID, Resource: f.g.Binding.SecretID, ObjectHash: f.g.Binding.ObjectHash, Controller: "xhelix", Instance: strings.Repeat("a", 32), Generation: 1, Epoch: state.Epoch, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "owner"}, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.ApplyOwnership(lease); err != nil {
		t.Fatal(err)
	}
	guard := falseMeasuredProviderGuard{provider: f.c}
	authority, err := NewAuthorityGate(store, "xhelix", lease.Instance, guard)
	if err != nil {
		t.Fatal(err)
	}
	native := &NativeGate{cfg: NativeGateConfig{NodeID: f.cfg.NodeID, BootID: f.cfg.BootID, MeasuredConfinement: f.c}, authority: authority}
	if err = native.WithAllowedRelease(context.Background(), f.id, f.g, func(context.Context) error {
		t.Fatal("claimed pointer bypassed real live confinement/cancellation")
		return nil
	}); err == nil {
		t.Fatal("missing private callback marker admitted native action")
	}
}
