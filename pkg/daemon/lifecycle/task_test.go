package lifecycle

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestTaskStopJoinsAndSupportsConcurrentCallers(t *testing.T) {
	exited := make(chan struct{})
	task := StartTask(context.Background(), func(ctx context.Context) {
		<-ctx.Done()
		close(exited)
	})
	var callers sync.WaitGroup
	for i := 0; i < 8; i++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			if err := task.Stop(context.Background()); err != nil {
				t.Error(err)
			}
			select {
			case <-exited:
			default:
				t.Error("Stop returned before task exit")
			}
		}()
	}
	callers.Wait()
}

func TestTaskStopReportsIncompleteCleanup(t *testing.T) {
	release := make(chan struct{})
	task := StartTask(context.Background(), func(context.Context) { <-release })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := task.Stop(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
	select {
	case <-task.Done():
		t.Error("blocked task appears finished")
	default:
	}
	close(release)
	if err := task.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTaskParentCancellationReachesWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	task := StartTask(ctx, func(ctx context.Context) { <-ctx.Done() })
	cancel()
	if err := task.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}
