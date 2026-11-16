package procmem

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	pmem "github.com/xhelix/xhelix/pkg/procmem"
)

type scanFunc func() []pmem.Finding

func (f scanFunc) Scan() []pmem.Finding { return f() }

func TestStopJoinsScanAndRetainsTimedOutGeneration(t *testing.T) {
	s := NewSensor("test", time.Hour, nil)
	for generation := 0; generation < 3; generation++ {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		s.scanner = scanFunc(func() []pmem.Finding {
			close(entered)
			<-release // Scan has no context API; shutdown must report its deadline.
			return []pmem.Finding{{Kind: "fake"}}
		})
		ctx, cancel := context.WithCancel(context.Background())
		out := make(chan model.Event, 1)
		if err := s.Start(ctx, out); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { once.Do(func() { close(release) }); cancel(); _ = s.Stop(context.Background()) })
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("scan never entered")
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if generation%2 == 0 {
			cancel()
		}
		if err := s.Stop(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Stop: %v", err)
		}
		if err := s.Stop(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("repeated Stop: %v", err)
		}
		stopCancel()
		if err := s.Start(context.Background(), out); err == nil {
			t.Fatal("restart overlapped blocked scan")
		}
		once.Do(func() { close(release) })
		joined, joinCancel := context.WithTimeout(context.Background(), time.Second)
		if err := s.Stop(joined); err != nil {
			t.Fatal(err)
		}
		joinCancel()
		cancel()
		close(out)
		if s.Health().Healthy {
			t.Fatal("stopped scan reports healthy")
		}
	}
}

func TestConcurrentLifecycleAndHealth(t *testing.T) {
	s := NewSensor("test", time.Hour, nil)
	s.scanner = scanFunc(func() []pmem.Finding { return nil })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = s.Start(context.Background(), nil)
				_ = s.Health()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				if err := s.Stop(ctx); err != nil {
					t.Errorf("Stop: %v", err)
				}
				cancel()
			}
		}()
	}
	wg.Wait()
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDroppedFindingsAreVisibleInSensorHealth(t *testing.T) {
	s := NewSensor("test", time.Hour, nil)
	s.scanner = scanFunc(func() []pmem.Finding {
		return []pmem.Finding{{Kind: "deleted_binary"}, {Kind: "thread_outside_module"}}
	})
	if err := s.Start(context.Background(), make(chan model.Event)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if s.Health().DropCount == 2 {
			_ = s.Stop(context.Background())
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("dropped findings not visible: %+v", s.Health())
}
