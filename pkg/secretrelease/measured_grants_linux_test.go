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

func TestMeasuredGrantSigningNeverDowngradesOrSplitsNonceIdentity(t *testing.T) {
	f := newFixture(t)
	g := f.signed.Grant
	g.Version, g.RoleFloorDigest = 2, strings.Repeat("a", 64)
	v2, err := Sign(g, f.signed.Signer, f.key)
	if err != nil || v2.Grant.Version != 2 {
		t.Fatalf("measured grant downcast: %+v %v", v2, err)
	}
	if ID(v2) != ID(f.signed) {
		t.Fatal("version change split a single-use nonce into two capabilities")
	}
	if string(payload(v2)) == string(payload(f.signed)) {
		t.Fatal("measured grant lacks a separate signature domain")
	}
	g.Version = 1
	if _, err := Sign(g, f.signed.Signer, f.key); err == nil {
		t.Fatal("legacy grant accepted measured-role authority")
	}
	g.Version, g.RoleFloorDigest = 2, ""
	if _, err := Sign(g, f.signed.Signer, f.key); err == nil {
		t.Fatal("measured grant accepted no role floor")
	}
}

func TestMeasuredResourcePolicyRejectsArbitraryAndMissingProviders(t *testing.T) {
	f := newFixture(t)
	resource := RoleBindingFloor{FloorDigest: strings.Repeat("a", 64), SecretID: f.signed.Grant.Binding.SecretID, Purpose: "query", ObjectHash: f.signed.Grant.Binding.ObjectHash}
	for _, gate := range []Gate{admitGate, &NativeGate{}} {
		cfg := f.cfg
		cfg.Policy = Policy{Version: 2, Authorities: map[string]Authority{f.signed.Signer: {PublicKey: f.key.Public().(ed25519.PublicKey), RoleFloors: []RoleBindingFloor{resource}}}}
		if _, err := New(cfg, f.broker, f.journal, gate, &workloadidentity.Registry{}); err == nil {
			t.Fatal("arbitrary gate authorized future manifest scope")
		}
	}
}

// This composes real durable ownership, grant verification, the measured-role
// provider state machine and decryption transaction using synthetic native
// identity/kernel fixtures. It does not exercise public peer pins, live BPF,
// health polling or the production constructor's real host qualification.
func TestMeasuredSecretTransactionRequiresLiveBindingAndFreshResourceFloor(t *testing.T) {
	base := newFixture(t)
	m := measuredConfinement(t)
	m.activate(t)
	g := m.g
	g.Binding.ObjectHash, _ = ObjectHash(base.sf)
	resource := RoleBindingFloor{FloorDigest: g.RoleFloorDigest, SecretID: g.Binding.SecretID, Purpose: g.Binding.Purpose, ObjectHash: g.Binding.ObjectHash}
	_, ownershipKey, _ := ed25519.GenerateKey(nil)
	recoveryPub, _, _ := ed25519.GenerateKey(nil)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := nativecontrol.Open(nativecontrol.Config{Directory: directory, Target: m.cfg.NodeID, BootID: m.cfg.BootID, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: ownershipKey.Public().(ed25519.PublicKey), Resources: []string{g.Binding.SecretID}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": recoveryPub}})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close(context.Background())
	state, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lease, err := nativecontrol.SignLease(nativecontrol.Lease{Target: m.cfg.NodeID, BootID: m.cfg.BootID, Resource: g.Binding.SecretID, ObjectHash: g.Binding.ObjectHash, Controller: "xhelix", Instance: strings.Repeat("a", 32), Generation: 1, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "owner"}, ownershipKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyOwnership(lease); err != nil {
		t.Fatal(err)
	}
	authority, err := NewAuthorityGate(store, "xhelix", lease.Instance, m.c)
	if err != nil {
		t.Fatal(err)
	}
	registry := &workloadidentity.Registry{}
	native := &NativeGate{cfg: NativeGateConfig{NodeID: m.cfg.NodeID, BootID: m.cfg.BootID, MeasuredConfinement: m.c}, authority: authority, workloads: registry}
	cfg := Config{NodeID: m.cfg.NodeID, BootID: m.cfg.BootID, Policy: Policy{Version: 2, Authorities: map[string]Authority{base.signed.Signer: {PublicKey: base.key.Public().(ed25519.PublicKey), RoleFloors: []RoleBindingFloor{resource}}}}}
	engine, err := New(cfg, base.broker, base.journal, native, registry)
	if err != nil {
		t.Fatal(err)
	}
	engine.bootNow = func() (uint64, error) { return m.id.Observation.EventBootNS + 1, nil }
	signed, err := Sign(g, base.signed.Signer, base.key)
	if err != nil {
		t.Fatal(err)
	}
	delivered := 0
	deliver := func(context.Context, []byte) error { delivered++; return nil }
	if err := engine.releaseObserved(context.Background(), m.id, signed, base.sf, deliver); err != nil {
		t.Fatal(err)
	}
	if delivered != 1 {
		t.Fatal("approved measured transaction did not deliver exactly once")
	}
	if err := engine.releaseObserved(context.Background(), m.id, signed, base.sf, deliver); err == nil || delivered != 1 {
		t.Fatal("measured nonce replay delivered")
	}
	if err := m.c.RetireBinding(context.Background(), m.retirement(t)); err != nil {
		t.Fatal(err)
	}
	g.Nonce = strings.Repeat("2", 32)
	signed, err = Sign(g, base.signed.Signer, base.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.releaseObserved(context.Background(), m.id, signed, base.sf, deliver); err == nil || delivered != 1 {
		t.Fatal("retired binding released another secret")
	}
}
