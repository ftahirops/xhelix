//go:build linux

package memory

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLBRJoinsCallbacksAndOwnsDescriptorUntilExit(t *testing.T) {
	s := NewLBRSampler(99)
	for generation := 0; generation < 3; generation++ {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		s.open = func() (int, error) { return fds[0], nil }
		ctx, cancel := context.WithCancel(context.Background())
		if err := s.Start(ctx, func(_ LBRAnomaly) { close(entered); <-release }); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			once.Do(func() { close(release) })
			cancel()
			_ = s.Stop(context.Background())
			_ = unix.Close(fds[1])
		})
		if err := s.Start(ctx, nil); err == nil {
			t.Fatal("overlapping Start succeeded")
		}
		payload := make([]byte, 8)
		binary.NativeEndian.PutUint64(payload, 2_000_000)
		if _, err := unix.Write(fds[1], payload); err != nil {
			t.Fatal(err)
		}
		waitDone(t, entered)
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
		if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); err != nil {
			t.Fatalf("descriptor closed while callback still owned it: %v", err)
		}
		if err := s.Start(context.Background(), nil); err == nil {
			t.Fatal("restart overlapped callback")
		}
		once.Do(func() { close(release) })
		joinCtx, joinCancel := context.WithTimeout(context.Background(), time.Second)
		if err := s.Stop(joinCtx); err != nil {
			t.Fatal(err)
		}
		joinCancel()
		cancel()
		if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("descriptor not closed after join: %v", err)
		}
	}
}

func TestLBRParentCancellationClosesIdleBackend(t *testing.T) {
	s := NewLBRSampler(99)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	s.open = func() (int, error) { return fds[0], nil }
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx, func(_ LBRAnomaly) { t.Error("idle backend emitted callback") }); err != nil {
		t.Fatal(err)
	}
	cancel()
	waitDone(t, s.life.done)
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("parent cancellation leaked descriptor: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLBRStartupFailureCanRetry(t *testing.T) {
	s := NewLBRSampler(99)
	s.open = func() (int, error) { return -1, errors.New("fake open failure") }
	if err := s.Start(context.Background(), nil); err == nil {
		t.Fatal("missing startup failure")
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	s.open = func() (int, error) { return fds[0], nil }
	if err := s.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}
