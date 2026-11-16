package ebpf

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

type lifecycleBackend struct {
	release chan struct{}
	stops   atomic.Int32
}

func (*lifecycleBackend) Start(context.Context, chan<- model.Event) error { return nil }
func (b *lifecycleBackend) Stop(ctx context.Context) error {
	b.stops.Add(1)
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (*lifecycleBackend) Healthy() bool            { return true }
func (*lifecycleBackend) Drops() uint64            { return 0 }
func (*lifecycleBackend) DropRingbuf() uint64      { return 0 }
func (*lifecycleBackend) DropConsumerFull() uint64 { return 0 }
func (*lifecycleBackend) DropDecode() uint64       { return 0 }

func TestSensorStopRetriesBackendJoinAfterDeadline(t *testing.T) {
	b := &lifecycleBackend{release: make(chan struct{})}
	s := &Sensor{backend: b}
	if err := s.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Stop(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("first stop: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Stop(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("retry skipped live backend: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(b.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("retry did not join")
	}
	if b.stops.Load() != 2 {
		t.Fatalf("backend stop calls = %d", b.stops.Load())
	}
}
