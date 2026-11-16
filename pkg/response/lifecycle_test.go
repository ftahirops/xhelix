package response

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/decision"
	"github.com/xhelix/xhelix/pkg/model"
)

type gatedSnapshot struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int64
}

func (s *gatedSnapshot) Capture(int, string, string) (string, error) {
	s.calls.Add(1)
	close(s.entered)
	<-s.release
	return "test-snapshot", nil
}

func TestLifecycleStopJoinsOnAlertAndRejects(t *testing.T) {
	s := &gatedSnapshot{entered: make(chan struct{}), release: make(chan struct{})}
	e := New(Config{Policy: Policy{"test.rule": ActionSnapshot}, Snapshotter: s})
	// Work before Start is supported and must also be joined.
	alertDone := make(chan struct{})
	go func() { defer close(alertDone); e.OnAlert(mkAlert()) }()
	select {
	case <-s.entered:
	case <-time.After(time.Second):
		t.Fatal("snapshot not entered")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := e.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop: %v", err)
	}
	e.OnAlert(mkAlert())
	if e.Stats().Dropped != 1 || s.calls.Load() != 1 {
		t.Fatal("work accepted after Stop")
	}
	if err := e.Start(context.Background()); err == nil {
		t.Fatal("Start reopened stopped engine")
	}
	x := NewExecutor(e)
	if got := x.Execute(context.Background(), &decision.ActionPlan{Snapshot: true}, mkAlert()); got != nil {
		t.Fatal("Execute accepted after Stop")
	}
	var wg sync.WaitGroup
	returned := make(chan struct{}, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.Stop(context.Background()); err != nil {
				t.Error(err)
			}
			returned <- struct{}{}
		}()
	}
	select {
	case <-returned:
		t.Fatal("concurrent Stop returned before callback")
	case <-time.After(20 * time.Millisecond):
	}
	close(s.release)
	wg.Wait()
	<-alertDone
	if st := e.Stats(); st.Snapshot != 1 || st.Alerts != 2 || st.Dropped != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestLifecycleStopJoinsExecutorSink(t *testing.T) {
	e := New(Config{})
	x := NewExecutor(e)
	entered, release := make(chan struct{}), make(chan struct{})
	x.ResultSink = func(*Result) { close(entered); <-release }
	go x.Execute(context.Background(), &decision.ActionPlan{}, mkAlert())
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := e.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop: %v", err)
	}
	close(release)
	if err := e.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleParentCancellationJoinsWebhook(t *testing.T) {
	entered := make(chan struct{})
	e := New(Config{Policy: Policy{"test.rule": ActionWebhook}, Webhook: func(ctx context.Context, _ model.Alert) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	go e.OnAlert(mkAlert())
	<-entered
	cancel()
	select {
	case <-e.done:
	case <-time.After(time.Second):
		t.Fatal("parent cancellation did not join work")
	}
	e.OnAlert(mkAlert())
	if e.Stats().Dropped != 1 {
		t.Fatal("alert accepted after cancellation")
	}
	if err := e.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleConcurrentOnAlertStop(t *testing.T) {
	for iteration := 0; iteration < 20; iteration++ {
		var calls atomic.Uint64
		e := New(Config{Policy: Policy{"test.rule": ActionWebhook}, Webhook: func(context.Context, model.Alert) error { calls.Add(1); return nil }})
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 20; i++ {
					e.OnAlert(mkAlert())
				}
				if err := e.Stop(context.Background()); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if st := e.Stats(); st.Alerts != 240 || st.Alerts != calls.Load()+st.Dropped {
			t.Fatalf("stats: %+v calls=%d", st, calls.Load())
		}
	}
}
