package snicheck

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

func TestStopJoinsAndReleasesPending(t *testing.T) {
	d := New(connstate.New(0), nil, Config{EvalDelay: time.Hour})
	d.Start(context.Background())
	done := d.done
	d.Start(context.Background())
	if d.done != done {
		t.Fatal("duplicate Start replaced worker")
	}
	d.Note(1, "curl", "curl", 0, net.ParseIP("192.0.2.1"), 443)
	if d.Stats().Pending != 1 {
		t.Fatal("missing pending entry")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); d.Stop() }()
	}
	wg.Wait()
	select {
	case <-done:
	default:
		t.Fatal("Stop returned before worker exited")
	}
	d.Note(1, "curl", "curl", 0, net.ParseIP("192.0.2.1"), 443)
	d.Start(context.Background())
	if d.running.Load() || d.Stats().Pending != 0 {
		t.Fatal("stopped detector retained work or restarted")
	}
}

func TestCancelAndWait(t *testing.T) {
	d := New(connstate.New(0), nil, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	d.Start(ctx)
	cancel()
	d.Wait()
	if d.running.Load() {
		t.Fatal("Wait returned with running detector")
	}
	d.Stop()
	d = New(connstate.New(0), nil, Config{})
	d.Wait()
	d.Stop()
	d.Start(context.Background())
	if d.done != nil {
		t.Fatal("Start after Stop launched worker")
	}
}
