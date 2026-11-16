package workloadidentity

import (
	"os"
	"testing"
	"time"
)

func TestNativeHealthDoesNotReenterReadLockWhenCloseIsQueued(t *testing.T) {
	r, _, _, _ := fixture(t)
	if !r.NativeHealth().Ready {
		t.Fatal("opened registry not available")
	}
	r.mu.RLock()
	locked := true
	defer func() {
		if locked {
			r.mu.RUnlock()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- r.Close() }()
	deadline := time.After(2 * time.Second)
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for r.NativeHealth().Ready {
		select {
		case <-deadline:
			t.Fatal("native close signal waited for retained read lock")
		case <-ticker.C:
		}
	}
	// A new RLock here would deadlock behind the queued writer.
	result := make(chan NativeHealth, 1)
	go func() { result <- r.NativeHealth() }()
	select {
	case h := <-result:
		if h.Ready || h.Error == "" {
			t.Fatal("closing registry reported healthy")
		}
	case <-time.After(time.Second):
		t.Fatal("native health re-entered registry lock")
	}
	r.mu.RUnlock()
	locked = false
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNativeHealthPublishesPersistenceFailureAndRevision(t *testing.T) {
	r, cfg, key, _ := fixture(t)
	if err := os.Mkdir(cfg.Path, 0700); err != nil {
		t.Fatal(err)
	}
	e := event(42, 1, 99, uint64(100*time.Second))
	r.ObserveAndEnrich(&e)
	m := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 42, StartBootNS: 1, CgroupID: 99}}})
	if _, err := r.Apply(m); err == nil {
		t.Fatal("fixture persistence unexpectedly succeeded")
	}
	h := r.NativeHealth()
	if h.Ready || h.Error == "" || h.NodeID != cfg.NodeID || h.BootID != cfg.BootID {
		t.Fatal("persistence failure not published")
	}
	var zero Registry
	if zero.NativeHealth().Ready {
		t.Fatal("zero registry exposed readiness")
	}
}

func TestUnchangedNativeHealthPublicationDoesNotAllocatePerEvent(t *testing.T) {
	r, _, _, _ := fixture(t)
	r.mu.Lock()
	defer r.mu.Unlock()
	if allocations := testing.AllocsPerRun(100, func() { r.publishNativeHealthLocked() }); allocations != 0 {
		t.Fatalf("unchanged readiness allocated %v times per event", allocations)
	}
}
