//go:build linux

package dpi

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"golang.org/x/sys/unix"
)

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("owned work did not finish")
	}
}

func TestShutdownJoinsProcessorAndRetainsDescriptor(t *testing.T) {
	s := New(Config{}, connstate.New(8))
	for generation := 0; generation < 3; generation++ {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		dependencyUsed := false
		s.impl.open = func() (int, error) { return fds[0], nil }
		s.impl.process = func([]byte, int, *connstate.Table) {
			close(entered)
			<-release
			dependencyUsed = true
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := s.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { once.Do(func() { close(release) }); cancel(); _ = s.Stop(); _ = unix.Close(fds[1]) })
		if err := s.Start(ctx); err == nil {
			t.Fatal("overlapping Start succeeded")
		}
		if _, err := unix.Write(fds[1], []byte("fake frame")); err != nil {
			t.Fatal(err)
		}
		waitDone(t, entered)
		if generation%2 == 0 {
			cancel()
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if err := s.Shutdown(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown: %v", err)
		}
		if err := s.Shutdown(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("repeated Shutdown: %v", err)
		}
		stopCancel()
		if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); err != nil {
			t.Fatalf("descriptor closed during processing: %v", err)
		}
		if err := s.Start(context.Background()); err == nil {
			t.Fatal("restart overlapped processor")
		}
		results := make(chan error, 8)
		ready := make(chan struct{}, 8)
		for i := 0; i < 8; i++ {
			go func() { ready <- struct{}{}; results <- s.Stop() }()
		}
		for i := 0; i < 8; i++ {
			<-ready
		}
		select {
		case err := <-results:
			t.Fatalf("concurrent Stop returned before processor exited: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		once.Do(func() { close(release) })
		for i := 0; i < 8; i++ {
			select {
			case err := <-results:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("Stop did not join")
			}
		}
		cancel()
		if !dependencyUsed {
			t.Fatal("Stop returned before final dependency access")
		}
		if s.Health() == nil {
			t.Fatal("stopped sniffer reports healthy")
		}
		if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("descriptor leaked: %v", err)
		}
	}
}

func TestParentCancellationClosesIdleBackend(t *testing.T) {
	s := New(Config{}, connstate.New(8))
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	s.impl.open = func() (int, error) { return fds[0], nil }
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	waitDone(t, s.impl.life.done)
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("parent cancellation leaked descriptor: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownDuringSetupIsBounded(t *testing.T) {
	s := New(Config{}, connstate.New(8))
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	entered, release, started := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.impl.open = func() (int, error) { close(entered); <-release; return fds[0], nil }
	var startErr error
	go func() { defer close(started); startErr = s.Start(context.Background()) }()
	t.Cleanup(func() { once.Do(func() { close(release) }); _ = s.Stop() })
	waitDone(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	once.Do(func() { close(release) })
	waitDone(t, started)
	if startErr != nil {
		t.Fatal(startErr)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("cancelled setup leaked descriptor: %v", err)
	}
}

func TestConcurrentStartStopAndHealth(t *testing.T) {
	s := New(Config{}, connstate.New(8))
	s.impl.open = func() (int, error) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		_ = unix.Close(fds[1])
		return fds[0], nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = s.Start(context.Background())
				_ = s.Health()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				if err := s.Shutdown(ctx); err != nil {
					t.Errorf("Shutdown: %v", err)
				}
				cancel()
			}
		}()
	}
	wg.Wait()
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestStartupFailureAndCancelledStart(t *testing.T) {
	s := New(Config{}, nil)
	s.impl.open = func() (int, error) { t.Error("opened socket without table"); return -1, nil }
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("nil table accepted")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	s = New(Config{}, connstate.New(8))
	s.impl.open = func() (int, error) { return -1, errors.New("fake open failure") }
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("missing open failure")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start: %v", err)
	}
}
