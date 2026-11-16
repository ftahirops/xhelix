package alert

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

type lifecycleSink struct {
	count       atomic.Int64
	closes      atomic.Int64
	active      atomic.Bool
	unsafeClose atomic.Bool
	canceled    atomic.Bool
	entered     chan struct{}
	block       bool
	release     chan struct{}
	closeErr    error
}

func (s *lifecycleSink) Name() string { return "lifecycle" }
func (s *lifecycleSink) Send(ctx context.Context, _ model.Alert) error {
	s.active.Store(true)
	defer s.active.Store(false)
	if s.entered != nil {
		close(s.entered)
	}
	if s.block {
		<-ctx.Done()
	}
	if s.release != nil {
		<-s.release
	}
	if ctx.Err() != nil {
		s.canceled.Store(true)
		return ctx.Err()
	}
	s.count.Add(1)
	return nil
}
func (s *lifecycleSink) Close() error {
	s.unsafeClose.Store(s.active.Load())
	s.closes.Add(1)
	return s.closeErr
}

func waitBus(t *testing.T, b *Bus) {
	t.Helper()
	select {
	case <-b.done:
	case <-time.After(2 * time.Second):
		t.Fatal("bus workers did not terminate")
	}
}

func TestStatsAccountForDeliveryAndRejectedIngress(t *testing.T) {
	s := &lifecycleSink{}
	b := NewBus([]model.Sink{s}, 8, nil)
	for i := 0; i < 5; i++ {
		if !b.Send(model.Alert{}) {
			t.Fatal("unexpected rejection")
		}
	}
	if err := b.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b.Send(model.Alert{}) {
		t.Fatal("accepted closed ingress")
	}
	stats := b.Stats()
	if stats.Submitted != 6 || stats.Accepted != 5 || stats.Dropped != 1 || stats.SinkAttempts != 5 || stats.SinkSucceeded != 5 || stats.SinkFailed != 0 || stats.QueueDepth != 0 {
		t.Fatalf("loss counters inconsistent: %+v", stats)
	}
}

func TestShutdownDrainsBeforeClosingEvenBeforeRun(t *testing.T) {
	s := &lifecycleSink{}
	b := NewBus([]model.Sink{s}, 8, nil)
	for i := 0; i < 8; i++ {
		if !b.Send(model.Alert{}) {
			t.Fatal("alert rejected before shutdown")
		}
	}
	if err := b.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.count.Load() != 8 || s.closes.Load() != 1 || s.unsafeClose.Load() || s.canceled.Load() {
		t.Fatalf("drain/close order: count=%d closes=%d unsafe=%t canceled=%t",
			s.count.Load(), s.closes.Load(), s.unsafeClose.Load(), s.canceled.Load())
	}
	if b.Send(model.Alert{}) {
		t.Fatal("send accepted after shutdown")
	}
	if err := b.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.closes.Load() != 1 {
		t.Fatal("sink closed more than once")
	}
}

func TestParentCancellationDrainsWithLiveDeliveryContext(t *testing.T) {
	s := &lifecycleSink{}
	b := NewBus([]model.Sink{s}, 8, nil)
	ctx, cancel := context.WithCancel(context.Background())
	for i := 0; i < 8; i++ {
		b.Send(model.Alert{})
	}
	cancel()
	b.Start(ctx)
	waitBus(t, b)
	if s.count.Load() != 8 || s.canceled.Load() {
		t.Fatalf("accepted alerts lost: count=%d", s.count.Load())
	}
}

func TestShutdownDeadlineCancelsDeliveryBeforeSinkClose(t *testing.T) {
	s := &lifecycleSink{block: true, entered: make(chan struct{})}
	b := NewBus([]model.Sink{s}, 8, nil)
	b.Start(context.Background())
	b.Send(model.Alert{})
	select {
	case <-s.entered:
	case <-time.After(time.Second):
		t.Fatal("worker never entered Send")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := b.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline lost: %v", err)
	}
	waitBus(t, b)
	if !s.canceled.Load() || s.closes.Load() != 1 || s.unsafeClose.Load() {
		t.Fatal("sink closed before canceled delivery exited")
	}
}

func TestConcurrentSendRoutingAndShutdown(t *testing.T) {
	b := NewBus([]model.Sink{&lifecycleSink{}}, 128, nil)
	b.Start(context.Background())
	var senders sync.WaitGroup
	for i := 0; i < 4; i++ {
		senders.Add(1)
		go func() {
			defer senders.Done()
			for j := 0; j < 1000; j++ {
				b.SetGate(func(model.Alert) bool { return true })
				b.Send(model.Alert{})
			}
		}()
	}
	if err := b.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	senders.Wait()
}

func TestShutdownReportsSinkCloseError(t *testing.T) {
	fail := errors.New("flush failed")
	b := NewBus([]model.Sink{&lifecycleSink{closeErr: fail}}, 1, nil)
	if err := b.Shutdown(context.Background()); !errors.Is(err, fail) {
		t.Fatalf("close failure lost: %v", err)
	}
}

func TestShutdownDoesNotCloseUncooperativeSinkDuringSend(t *testing.T) {
	s := &lifecycleSink{entered: make(chan struct{}), release: make(chan struct{})}
	b := NewBus([]model.Sink{s}, 1, nil)
	b.Start(context.Background())
	b.Send(model.Alert{})
	select {
	case <-s.entered:
	case <-time.After(time.Second):
		t.Fatal("worker never entered Send")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := b.Shutdown(ctx)
	if s.closes.Load() != 0 || s.unsafeClose.Load() {
		t.Error("active sink closed by shutdown caller")
	}
	close(s.release)
	waitBus(t, b)
	if !errors.Is(err, context.DeadlineExceeded) || s.closes.Load() != 1 || s.unsafeClose.Load() {
		t.Fatalf("deadline/worker cleanup violated: err=%v closes=%d", err, s.closes.Load())
	}
	if b.SinkFailed() != 1 {
		t.Fatalf("failed delivery was not counted: %d", b.SinkFailed())
	}
}

func TestShutdownJoinsRoutingCallbacks(t *testing.T) {
	s := &lifecycleSink{}
	b := NewBus([]model.Sink{s}, 1, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	b.SetRouter(func(model.Alert) (bool, *model.Alert) {
		close(entered)
		<-release
		return true, nil
	})
	go b.Send(model.Alert{})
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := b.Shutdown(ctx)
	if s.closes.Load() != 0 {
		t.Error("sink closed while routing callback still active")
	}
	close(release)
	waitBus(t, b)
	if !errors.Is(err, context.DeadlineExceeded) || s.closes.Load() != 1 {
		t.Fatalf("routing lifetime not joined: err=%v closes=%d", err, s.closes.Load())
	}
}
