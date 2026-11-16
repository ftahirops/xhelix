//go:build linux

package execguard

import (
	"context"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStopJoinsLoopAndClosesOwnedDescriptor(t *testing.T) {
	// A private pipe exercises the actual poll/teardown loop without opening
	// fanotify, marking a host filesystem, or answering permission events.
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[1])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := New(nil)
	g.fd, g.cancel, g.done = pipe[0], cancel, make(chan struct{})
	g.running.Store(true)
	go func() { defer close(g.done); defer g.running.Store(false); g.loop(ctx) }()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := g.Stop(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if g.fd != -1 || g.running.Load() {
		t.Fatalf("Stop returned before cleanup: fd=%d running=%t", g.fd, g.running.Load())
	}
	select {
	case <-g.done:
	default:
		t.Fatal("loop not joined")
	}
}
