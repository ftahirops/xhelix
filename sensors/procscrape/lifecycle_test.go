package procscrape

import (
	"context"
	"sync"
	"testing"
)

// This adapter owns no readers or goroutines; retain its repeatable no-op
// Start/Stop contract rather than inventing background work to join.
func TestConcurrentLifecycleRemainsRestartable(t *testing.T) {
	s := NewSensor(nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if err := s.Start(context.Background(), nil); err != nil {
					t.Error(err)
				}
				_ = s.Health()
				if err := s.Stop(context.Background()); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	_ = s.Stop(context.Background())
	if s.Health().Healthy {
		t.Fatal("stopped adapter reports healthy")
	}
	if err := s.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !s.Health().Healthy {
		t.Fatal("adapter did not restart")
	}
	_ = s.Stop(context.Background())
}
