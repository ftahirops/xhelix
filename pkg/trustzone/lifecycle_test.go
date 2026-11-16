package trustzone

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/daemon/lifecycle"
)

func TestWatcherConcurrentStopAndShutdown(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "zones.yaml"), LabelTrusted)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	stops := []func(){m.StartWatcher(parent), m.StartWatcher(parent)}
	ctx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				stops[i%len(stops)]()
			} else if err := m.Shutdown(ctx); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	for _, stop := range stops {
		stop()
	}
	m.StartWatcher(parent)()
	m.lifecycleMu.Lock()
	remaining := len(m.watchers)
	m.lifecycleMu.Unlock()
	if remaining != 0 {
		t.Fatalf("%d watchers remain", remaining)
	}
	if parent.Err() != nil {
		t.Fatal("shutdown canceled parent")
	}
}

func TestWatcherShutdownDeadlineAndRetry(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "zones.yaml"), LabelTrusted)
	ctx, cancel := context.WithCancel(context.Background())
	w := &watcher{cancel: cancel}
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer func() { unblock(); _ = m.Shutdown(context.Background()) }()
	// Model a reload that cannot finish until an underlying file operation
	// returns. Shutdown must report its deadline and retain the join handle.
	w.task = lifecycle.StartTask(ctx, func(ctx context.Context) { <-ctx.Done(); <-release })
	m.watchers = map[*watcher]struct{}{w: {}}
	deadline, deadlineCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer deadlineCancel()
	if err := m.Shutdown(deadline); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown=%v", err)
	}
	unblock()
	joinCtx, joinCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer joinCancel()
	if err := m.Shutdown(joinCtx); err != nil {
		t.Fatal(err)
	}
}

func TestWatcherParentCancellationAndNilShutdown(t *testing.T) {
	var nilManager *Manager
	nilManager.StartWatcher(context.Background())()
	if err := nilManager.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	m := New(filepath.Join(t.TempDir(), "zones.yaml"), LabelTrusted)
	ctx, cancel := context.WithCancel(context.Background())
	stop := m.StartWatcher(ctx)
	cancel()
	stop()
	stop()
	if err := m.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}
