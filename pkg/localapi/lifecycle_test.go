package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func await(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("server work did not exit")
	}
}

func shutdown(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func waitAccepted(t *testing.T, s *Server, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.RLock()
		got := len(s.run.conns)
		s.mu.RUnlock()
		if got == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("expected %d accepted connections", n)
}

func TestShutdownClosesIdleAndPartialRequests(t *testing.T) {
	s := NewServer(tempSocket(t))
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	for i := 0; i < 3; i++ {
		c, err := net.Dial("unix", s.path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if i == 1 {
			_, err = c.Write([]byte{0, 0}) // incomplete length
		} else if i == 2 {
			_, err = c.Write([]byte{0, 0, 0, 10, '{'}) // incomplete body
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	waitAccepted(t, s, 3)
	shutdown(t, s)
	waitAccepted(t, s, 0)
	if _, err := os.Lstat(s.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still present: %v", err)
	}
}

func TestParentCancellationJoinsStreamAndIdleClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewServer(tempSocket(t))
	entered, exited := make(chan struct{}), make(chan struct{})
	s.RegisterStreamer("silent", func(ctx context.Context, _ json.RawMessage, _ chan<- any) error {
		close(entered)
		defer close(exited)
		<-ctx.Done()
		return ctx.Err()
	})
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	idle, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := writeFrame(c.conn, envelope{Method: "silent"}); err != nil {
		t.Fatal(err)
	}
	await(t, entered)
	cancel()
	await(t, s.run.done) // parent cancellation alone owns shutdown
	await(t, exited)
	shutdown(t, s)
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("Start after cancellation succeeded")
	}
}

func TestSilentStreamClientCancellationAndDisconnect(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		name := "cancel"
		if disconnect {
			name = "disconnect"
		}
		t.Run(name, func(t *testing.T) {
			s := NewServer(tempSocket(t))
			entered, exited := make(chan struct{}), make(chan struct{})
			s.RegisterStreamer("silent", func(ctx context.Context, _ json.RawMessage, _ chan<- any) error {
				close(entered)
				defer close(exited)
				<-ctx.Done()
				return ctx.Err()
			})
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { shutdown(t, s) })
			c, err := Dial(s.path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			var streamErr error
			go func() {
				defer close(done)
				streamErr = c.Stream(ctx, "silent", nil, nil)
			}()
			await(t, entered)
			if disconnect {
				_ = c.Close()
			} else {
				cancel()
			}
			await(t, done)
			if !disconnect && !errors.Is(streamErr, context.Canceled) {
				t.Fatalf("Stream error = %v", streamErr)
			}
			await(t, exited)
			waitAccepted(t, s, 0)
		})
	}
}

func TestShutdownReportsUncooperativeCallbacks(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		name := "unary"
		if streaming {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			s := NewServer(tempSocket(t))
			entered, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			t.Cleanup(func() {
				releaseOnce.Do(func() { close(release) })
				shutdown(t, s)
			})
			callback := func() {
				close(entered)
				<-release // deliberately ignores context
				close(exited)
			}
			if streaming {
				s.RegisterStreamer("blocked", func(context.Context, json.RawMessage, chan<- any) error {
					callback()
					return nil
				})
			} else {
				s.RegisterHandler("blocked", func(context.Context, json.RawMessage) (any, error) {
					callback()
					return "finished", nil
				})
			}
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			c, err := Dial(s.path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := writeFrame(c.conn, envelope{Method: "blocked"}); err != nil {
				t.Fatal(err)
			}
			await(t, entered)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Shutdown = %v, want deadline exceeded", err)
			}
			if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("repeated Shutdown hid unfinished callback: %v", err)
			}
			select {
			case <-s.run.done:
				t.Fatal("shutdown falsely reported callback completion")
			default:
			}
			_ = c.conn.SetReadDeadline(time.Now().Add(time.Second))
			if err := readResponse(c.conn, &envelope{}); err == nil {
				t.Fatal("shutdown did not close the connection")
			}
			releaseOnce.Do(func() { close(release) })
			shutdown(t, s)
			await(t, exited)
		})
	}
}

func TestConcurrentStartStop(t *testing.T) {
	for i := 0; i < 20; i++ {
		s := NewServer(tempSocket(t))
		if i%2 == 0 {
			if err := s.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := s.Start(context.Background()); err != nil {
				t.Fatalf("repeated Start: %v", err)
			}
		}
		var wg sync.WaitGroup
		for j := 0; j < 12; j++ {
			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				if j%2 == 0 {
					_ = s.Start(context.Background())
				} else if err := s.Stop(); err != nil {
					t.Errorf("Stop: %v", err)
				}
			}(j)
		}
		wg.Wait()
		shutdown(t, s)
	}
}

func TestStopBeforeStartAndCancelledStart(t *testing.T) {
	s := NewServer(tempSocket(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start = %v", err)
	}
	shutdown(t, s)
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("Start after Stop succeeded")
	}
}

func TestExistingPathsPreserved(t *testing.T) {
	for _, kind := range []string{"active socket", "regular file", "symlink", "stale socket"} {
		t.Run(kind, func(t *testing.T) {
			path := tempSocket(t)
			switch kind {
			case "active socket", "stale socket":
				ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				if kind == "stale socket" {
					ln.SetUnlinkOnClose(false)
					_ = ln.Close()
				}
			case "regular file":
				if err := os.WriteFile(path, []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("missing-target", path); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			s := NewServer(path)
			if err := s.Start(context.Background()); err == nil {
				t.Fatal("Start replaced existing path")
			}
			shutdown(t, s)
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("existing path changed: %v", err)
			}
			if kind == "active socket" {
				c, err := net.Dial("unix", path)
				if err != nil {
					t.Fatalf("unrelated listener no longer reachable: %v", err)
				}
				_ = c.Close()
			}
		})
	}
}

func TestShutdownPreservesReplacementSocket(t *testing.T) {
	s := NewServer(tempSocket(t))
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	if err := os.Rename(s.path, s.path+".old"); err != nil {
		t.Fatal(err)
	}
	other, err := net.Listen("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	shutdown(t, s)
	c, err := net.Dial("unix", s.path)
	if err != nil {
		t.Fatalf("replacement listener removed: %v", err)
	}
	_ = c.Close()
}

func TestRejectedUIDNeverDispatches(t *testing.T) {
	s := NewServer(tempSocket(t), OptionAllowUIDs(uint32(os.Geteuid())+1))
	s.RegisterHandler("forbidden", func(context.Context, json.RawMessage) (any, error) {
		t.Error("unauthorized callback invoked")
		return nil, nil
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.conn.SetDeadline(time.Now().Add(time.Second))
	_ = writeFrame(c.conn, envelope{Method: "forbidden"})
	var response envelope
	if err := readResponse(c.conn, &response); err != nil {
		t.Fatal(err)
	}
	if response.Err != "unauthorized_peer_uid" {
		t.Fatalf("response = %+v", response)
	}
	shutdown(t, s)
}

func TestShutdownInterruptsBlockedStreamWrite(t *testing.T) {
	s := NewServer(tempSocket(t))
	entered, exited := make(chan struct{}), make(chan struct{})
	s.RegisterStreamer("flood", func(ctx context.Context, _ json.RawMessage, out chan<- any) error {
		defer close(exited)
		payload := strings.Repeat("x", 1<<20)
		sent := 0
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case out <- payload:
				sent++
				if sent == 17 { // dispatch has consumed a frame; client never reads
					close(entered)
				}
			}
		}
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := writeFrame(c.conn, envelope{Method: "flood"}); err != nil {
		t.Fatal(err)
	}
	await(t, entered)
	shutdown(t, s)
	await(t, exited)
}

func TestShutdownJoinsCooperativeUnaryCallback(t *testing.T) {
	s := NewServer(tempSocket(t))
	entered := make(chan struct{})
	dependencyUsed := false // Shutdown must synchronize this callback's write
	s.RegisterHandler("wait", func(ctx context.Context, _ json.RawMessage) (any, error) {
		close(entered)
		<-ctx.Done()
		dependencyUsed = true
		return nil, ctx.Err()
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := writeFrame(c.conn, envelope{Method: "wait"}); err != nil {
		t.Fatal(err)
	}
	await(t, entered)
	shutdown(t, s)
	if !dependencyUsed {
		t.Fatal("Shutdown returned before the callback's final dependency access")
	}
}

func TestStreamerCanCloseOutput(t *testing.T) {
	s := NewServer(tempSocket(t))
	s.RegisterStreamer("close", func(_ context.Context, _ json.RawMessage, out chan<- any) error {
		out <- "last"
		close(out)
		return nil
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.conn.SetDeadline(time.Now().Add(time.Second))
	count := 0
	if err := c.Stream(context.Background(), "close", nil, func(json.RawMessage) error {
		count++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("got %d frames, want 1", count)
	}
}

func TestPeerUIDFailsClosed(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, ok := peerUID(a); ok {
		t.Fatal("non-Unix connection authenticated")
	}
	s := NewServer(tempSocket(t))
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdown(t, s) })
	c, err := net.Dial("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if _, ok := peerUID(c); ok {
		t.Fatal("closed connection authenticated")
	}
}
