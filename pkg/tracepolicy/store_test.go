package tracepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestStorePersistsValidatedMonitorIntentWithoutClaimingAttachment(t *testing.T) {
	packs, err := BuiltinPacks()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trace-policies.json")
	store, err := OpenStore(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Install(packs[0]); err != nil {
		t.Fatal(err)
	}
	if err := store.SetEnabled(packs[0].Name, true); err != nil {
		t.Fatal(err)
	}
	status := store.Status()
	if status.Loaded != 1 || status.Policies[0].EffectiveState != "unattached" || status.Policies[0].Attached || status.Policies[0].Enforcing {
		t.Fatalf("status inferred attachment or enforcement: %+v", status)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("policy store mode=%v err=%v, want 0600", info, err)
	}
	reopened, err := OpenStore(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	loaded := reopened.List()
	if len(loaded) != 1 || !loaded[0].Enabled || loaded[0].Pack.Name != packs[0].Name {
		t.Fatalf("desired policy state did not survive restart: %+v", loaded)
	}
	if err := reopened.SetMode(packs[0].Name, ModeEnforce); err == nil {
		t.Fatal("monitor-first built-in policy promoted without operator signature")
	}
}

func TestStoreRequiresVerifiedPromotionAndDeleteIsAtomic(t *testing.T) {
	packs, err := BuiltinPacks()
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policies.json")
	store, err := OpenStore(path, nil, public)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := PromotePack(packs[0], "test-operator", private)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Install(pack); err != nil {
		t.Fatal(err)
	}
	pack.Policy.Hooks[0].Arguments = append(pack.Policy.Hooks[0].Arguments, "argv")
	if err := store.Install(pack); err == nil {
		t.Fatal("tampered enforcement pack replaced the verified stored pack")
	}
	status := store.Status()
	if status.Loaded != 1 || status.Policies[0].DesiredMode != ModeEnforce {
		t.Fatalf("failed replacement changed active inventory: %+v", status)
	}
	if err := store.Delete(packs[0].Name); err != nil {
		t.Fatal(err)
	}
	if len(store.List()) != 0 {
		t.Fatal("delete did not commit")
	}
}

func TestStoreRejectsSymlinkStoreFile(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{"version":1,"policies":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policies.json")
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(path, nil, nil); err == nil {
		t.Fatal("symlinked policy store was accepted")
	}
}
