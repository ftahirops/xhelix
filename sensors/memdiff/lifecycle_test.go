package memdiff

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	mdiff "github.com/xhelix/xhelix/pkg/memdiff"
	"github.com/xhelix/xhelix/pkg/model"
)

type fakeScanner struct{ run func(context.Context) }

func (s fakeScanner) Run(ctx context.Context, _ time.Duration, _ chan<- model.Event, _ string) {
	s.run(ctx)
}
func (s fakeScanner) Stats() mdiff.Stats { return mdiff.Stats{} }

func TestStopJoinsScannerAndPreservesRestart(t *testing.T) {
	s := NewSensor("test", time.Hour, nil)
	for generation := 0; generation < 3; generation++ {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		dependencyUsed := false
		s.scanner = fakeScanner{run: func(ctx context.Context) {
			close(entered)
			<-ctx.Done()
			<-release // model an in-flight Tick that cannot be cancelled
			dependencyUsed = true
		}}
		ctx, cancel := context.WithCancel(context.Background())
		out := make(chan model.Event)
		if err := s.Start(ctx, out); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { once.Do(func() { close(release) }); cancel(); _ = s.Stop(context.Background()) })
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("scanner never entered")
		}
		if generation%2 == 0 {
			cancel()
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if err := s.Stop(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Stop: %v", err)
		}
		if err := s.Stop(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("repeated Stop: %v", err)
		}
		stopCancel()
		if err := s.Start(context.Background(), out); err == nil {
			t.Fatal("restart overlapped blocked Tick")
		}
		once.Do(func() { close(release) })
		joinCtx, joinCancel := context.WithTimeout(context.Background(), time.Second)
		if err := s.Stop(joinCtx); err != nil {
			t.Fatal(err)
		}
		joinCancel()
		cancel()
		close(out)
		if !dependencyUsed {
			t.Fatal("returned before final dependency access")
		}
		if s.Health().Healthy {
			t.Fatal("stopped scanner reports healthy")
		}
	}
}

func TestParentCancellationAndConcurrentLifecycle(t *testing.T) {
	s := NewSensor("test", time.Hour, nil)
	s.scanner = fakeScanner{run: func(ctx context.Context) { <-ctx.Done() }}
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx, nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-s.life.done:
	case <-time.After(time.Second):
		t.Fatal("parent did not stop scanner")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = s.Start(context.Background(), nil)
				_ = s.Health()
				stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
				if err := s.Stop(stopCtx); err != nil {
					t.Errorf("Stop: %v", err)
				}
				stopCancel()
			}
		}()
	}
	wg.Wait()
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}
