package egresspolicy

import (
	"context"
	"crypto/ed25519"
	"os"
	"sync"
	"testing"
)

func TestRuntimeStatusTracksVerifiedInventoryAndInvalidState(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir, make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	first := s.Status()
	if first.Generation == 0 || first.Loaded != 0 || first.LastError != "" {
		t.Fatalf("unexpected empty inventory status: %+v", first)
	}
	if err := os.WriteFile(dir+"/bad.yaml", []byte("invalid: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err == nil {
		t.Fatal("malformed policy unexpectedly loaded")
	}
	second := s.Status()
	if second.Generation <= first.Generation || second.LastError == "" || len(second.Invalid) == 0 {
		t.Fatalf("invalid state missing from status: %+v", second)
	}
}

func TestRuntimeStatusNeverInfersEnforcementFromSignedMode(t *testing.T) {
	p := samplePolicy()
	p.Mode = ModeDenyDefault
	s, _ := newTestStoreWithPolicy(t, p)
	status := s.Status()
	if len(status.Policies) != 1 || status.Policies[0].DesiredMode != ModeDenyDefault || !status.Policies[0].Validated || status.Policies[0].Enforcing || status.Policies[0].EnforcementState != "decision_only" {
		t.Fatalf("desired policy mode falsely implied active enforcement: %+v", status)
	}
}

func TestWatcherConcurrentStopJoins(t *testing.T) {
	s, err := NewStore(t.TempDir(), make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := s.StartWatcher(ctx)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); stop() }()
	}
	wg.Wait()
	stop()
}
