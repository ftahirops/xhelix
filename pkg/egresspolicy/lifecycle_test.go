package egresspolicy

import (
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
)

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
