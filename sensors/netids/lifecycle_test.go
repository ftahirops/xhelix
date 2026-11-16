package netids

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("owned work did not finish")
	}
}

func TestSupervisorJoinsBackendAndRestarts(t *testing.T) {
	s := &SuricataSupervisor{BinaryPath: filepath.Join(t.TempDir(), "unused"), MinRestartDelay: time.Hour}
	for generation := 0; generation < 3; generation++ {
		entered := make(chan struct{})
		resourceClosed := false
		s.runOnceFunc = func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			resourceClosed = true
			return ctx.Err()
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := s.Start(ctx); err != nil {
			t.Fatal(err)
		}
		waitDone(t, entered)
		if err := s.Start(ctx); err == nil {
			t.Fatal("overlapping supervisor Start succeeded")
		}
		if generation%2 == 0 {
			cancel()
			waitDone(t, s.life.done)
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
				defer stopCancel()
				if err := s.Stop(stopCtx); err != nil {
					t.Errorf("Stop: %v", err)
				}
			}()
		}
		wg.Wait()
		cancel()
		if !resourceClosed {
			t.Fatal("supervisor returned before backend cleanup")
		}
		if s.Healthy() {
			t.Fatal("stopped supervisor reports healthy")
		}
	}
}

func TestSensorJoinsUncooperativeSupervisor(t *testing.T) {
	for _, parentCancel := range []bool{false, true} {
		s := NewSensor(filepath.Join(t.TempDir(), "eve.json"), "fake", "fake", "test")
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		dependencyUsed := false
		s.newSupervisor = func() *SuricataSupervisor {
			return &SuricataSupervisor{
				BinaryPath: filepath.Join(t.TempDir(), "unused"),
				runOnceFunc: func(ctx context.Context) error {
					close(entered)
					<-ctx.Done()
					<-release
					dependencyUsed = true
					return ctx.Err()
				},
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		out := make(chan model.Event)
		if err := s.Start(ctx, out); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { once.Do(func() { close(release) }); cancel(); _ = s.Stop(context.Background()) })
		waitDone(t, entered)
		if parentCancel {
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
		if err := s.Start(context.Background(), nil); err == nil {
			t.Fatal("restarted before child supervisor exited")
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
			t.Fatal("sensor returned before child cleanup")
		}
	}
}

func TestSensorTailerCancellationRestartAndHealth(t *testing.T) {
	s := NewSensor(filepath.Join(t.TempDir(), "eve.json"), "", "", "test")
	_ = s.Health() // no tailer yet
	for generation := 0; generation < 3; generation++ {
		out := make(chan model.Event)
		ctx, cancel := context.WithCancel(context.Background())
		if err := s.Start(ctx, out); err != nil {
			t.Fatal(err)
		}
		_ = s.Health()
		cancel()
		waitDone(t, s.life.done)
		if err := s.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		close(out)
	}
	// An empty configuration must remain safe to inspect and stop as well.
	empty := NewSensor("", "", "", "test")
	_ = empty.Health()
	if err := empty.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := empty.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = empty.Health()
}

func TestEveBlockedReaderClosesOnCancellation(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	reading := make(chan struct{})
	go func() {
		defer close(done)
		tailOwnedFile(ctx, r, func() {
			close(reading)
			_ = NewEveTailer("unused").tail(ctx, r, nil)
		})
	}()
	waitDone(t, reading)
	cancel()
	waitDone(t, done)
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("source not closed: %v", err)
	}
}

func TestSensorConcurrentLifecycleAndHealth(t *testing.T) {
	s := NewSensor(filepath.Join(t.TempDir(), "missing"), "", "", "test")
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

func TestHealthCountsOnlyDeliverableAttempts(t *testing.T) {
	for _, capacity := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("capacity_%d", capacity), func(t *testing.T) {
			s := NewSensor("", "", "", "test")
			s.tailer = NewEveTailer("unused")
			path := filepath.Join(t.TempDir(), "eve.json")
			data := "{\"event_type\":\"flow\"}\n" +
				"{\"event_type\":\"flow\"}\n" +
				"malformed\n" +
				"{\"event_type\":\"filtered_type\"}\n"
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			// Malformed and filtered records must not count as successful delivery.
			out := make(chan model.Event, capacity)
			go func() { defer close(done); _ = s.tailer.tail(ctx, f, out) }()
			deadline := time.Now().Add(time.Second)
			for s.tailer.LinesRead() != 4 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			cancel()
			waitDone(t, done)
			h := s.Health()
			if s.tailer.LinesRead() != 4 || s.tailer.DeliveryAttempts() != 2 {
				t.Fatalf("lines=%d attempts=%d; want 4, 2", s.tailer.LinesRead(), s.tailer.DeliveryAttempts())
			}
			wantDropped := uint64(2 - capacity)
			if h.EventsReceived != 2 || h.DropCount != wantDropped || h.DropConsumerFull != wantDropped || h.DropDecode != 0 || len(out) != capacity {
				t.Fatalf("health=%+v emitted=%d; want attempts=2 drops=%d emitted=%d", h, len(out), wantDropped, capacity)
			}
			if delivered := h.EventsReceived - h.DropConsumerFull - h.DropDecode; delivered != uint64(len(out)) {
				t.Fatalf("runtime loss total=%d, actual deliveries=%d", delivered, len(out))
			}
			if h.KernelLossKnown {
				t.Fatal("EVE records cannot establish kernel capture loss")
			}
		})
	}
}
