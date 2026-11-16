package lifecycle

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGroupStopCancelsAndJoins(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := NewGroup(parent)
	var exited atomic.Int32
	for i := 0; i < 8; i++ {
		if !g.Go("worker", func(ctx context.Context) {
			<-ctx.Done()
			exited.Add(1)
		}) {
			t.Fatal("work rejected before Stop")
		}
	}
	ctx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	if err := g.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if got := exited.Load(); got != 8 {
		t.Fatalf("joined %d workers, want 8", got)
	}
	if parent.Err() != nil {
		t.Fatal("Stop canceled the parent")
	}
	if g.Go("late", func(context.Context) { t.Error("rejected work ran") }) {
		t.Fatal("work accepted after Stop")
	}
	if err := g.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestGroupDeadlineNamesPendingAndAllowsRetry(t *testing.T) {
	g := NewGroup(context.Background())
	release := make(chan struct{})
	defer func() {
		close(release)
		_ = g.Stop(context.Background())
	}()
	for _, name := range []string{"zeta", "alpha", "alpha"} {
		g.Go(name, func(context.Context) { <-release })
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	err := g.Stop(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "pending: alpha, alpha, zeta") {
		t.Fatalf("deadline error = %v", err)
	}
	if g.Go("late", func(context.Context) {}) {
		t.Fatal("accepted work after timed-out Stop")
	}
}

func TestGroupParentCancellation(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	g := NewGroup(parent)
	g.Go("worker", func(ctx context.Context) { <-ctx.Done() })
	cancel()
	if g.Go("late", func(context.Context) {}) {
		t.Fatal("accepted work after parent cancellation")
	}
	ctx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	if err := g.Stop(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestGroupConcurrentGoAndStop(t *testing.T) {
	g := NewGroup(context.Background())
	var callers sync.WaitGroup
	var accepted, exited atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 64; i++ {
		callers.Add(2)
		go func() {
			defer callers.Done()
			if g.Go("worker", func(ctx context.Context) {
				<-ctx.Done()
				exited.Add(1)
			}) {
				accepted.Add(1)
			}
		}()
		go func() {
			defer callers.Done()
			if err := g.Stop(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	callers.Wait()
	if accepted.Load() != exited.Load() {
		t.Fatalf("accepted %d, exited %d", accepted.Load(), exited.Load())
	}
}

func TestGroupCompletedAndEmptyStopWithCanceledContext(t *testing.T) {
	for _, withWorker := range []bool{false, true} {
		g := NewGroup(context.Background())
		if withWorker {
			g.Go("finished", func(context.Context) {})
		}
		if err := g.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := g.Stop(ctx); err != nil {
			t.Fatalf("completed group: %v", err)
		}
	}
}

func TestGroupConcurrentStopsHaveIndependentDeadlines(t *testing.T) {
	g := NewGroup(context.Background())
	release := make(chan struct{})
	g.Go("blocked", func(context.Context) { <-release })
	joined := make(chan error, 1)
	go func() { joined <- g.Stop(context.Background()) }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.Stop(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Stop = %v", err)
	}
	close(release)
	select {
	case err := <-joined:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("other Stop did not finish")
	}
}
