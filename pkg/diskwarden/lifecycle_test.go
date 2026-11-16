package diskwarden

import (
	"context"
	"sync"
	"testing"
)

func TestStopDuringInitialDelay(t *testing.T) {
	w := New(Config{StateDir: t.TempDir(), LogDir: t.TempDir()})
	w.Start(context.Background())
	done := w.done
	w.Start(context.Background())
	if w.done != done {
		t.Fatal("duplicate Start replaced worker")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); w.Stop() }()
	}
	wg.Wait()
	select {
	case <-done:
	default:
		t.Fatal("Stop returned before worker exited")
	}
	if w.Stats().Runs != 0 {
		t.Fatal("cancelled initial delay still ran a disk pass")
	}
	w.Start(context.Background())
	if w.done != done {
		t.Fatal("stopped warden restarted")
	}
}

func TestCancelledTickAndWait(t *testing.T) {
	w := New(Config{StateDir: t.TempDir(), LogDir: t.TempDir()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.Tick(ctx)
	if w.Stats().Runs != 0 {
		t.Fatal("cancelled Tick performed work")
	}
	w.Start(ctx)
	w.Wait()
	w.Stop()
	w = New(Config{StateDir: t.TempDir(), LogDir: t.TempDir()})
	w.Wait()
	w.Stop()
	w.Start(context.Background())
	if w.done != nil {
		t.Fatal("Start after Stop launched worker")
	}
}
