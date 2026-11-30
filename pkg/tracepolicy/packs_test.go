package tracepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestBuiltInPacksAreValidatedMonitorFirst(t *testing.T) {
	packs, err := BuiltinPacks()
	if err != nil {
		t.Fatal(err)
	}
	if len(packs) != 6 {
		t.Fatalf("got %d curated packs, want 6", len(packs))
	}
	seen := map[string]bool{}
	for _, pack := range packs {
		if seen[pack.Name] {
			t.Fatalf("duplicate pack %q", pack.Name)
		}
		seen[pack.Name] = true
		if pack.Mode != ModeMonitor {
			t.Fatalf("built-in pack %q is not monitor-first", pack.Name)
		}
		if err := pack.Validate(); err != nil {
			t.Fatalf("pack %q: %v", pack.Name, err)
		}
	}
}

func TestEnforcementPackRequiresVerifiedExplicitPromotion(t *testing.T) {
	packs, err := BuiltinPacks()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PromotePack(packs[0], "operator-a", priv); err != nil {
		t.Fatal(err)
	}
	promoted, err := PromotePack(packs[0], "operator-a", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPromotion(promoted, pub); err != nil {
		t.Fatalf("valid promotion rejected: %v", err)
	}
	promoted.Policy.Hooks[0].Arguments[0] = "unknown"
	if err := VerifyPromotion(promoted, pub); err == nil {
		t.Fatal("modified enforcement pack retained valid promotion")
	}
	packs[0].Mode = ModeEnforce
	if err := packs[0].Validate(); err == nil {
		t.Fatal("unpromoted pack accepted enforcement mode")
	}
}
