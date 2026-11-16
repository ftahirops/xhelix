package intel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownCancelsInitialRefresh(t *testing.T) {
	entered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(entered)
		<-r.Context().Done()
	}))
	defer srv.Close()
	m := NewManager([]Feed{{Name: "local", URL: srv.URL}}, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	go func() { m.Start(parent); close(started) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("initial refresh did not start")
	}
	ctx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.Shutdown(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("Start did not return after Shutdown")
	}
	m.Stop()
	if parent.Err() != nil {
		t.Fatal("Shutdown canceled parent")
	}
}

func TestStartSharesInitialRefresh(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "203.0.113.7\n")
	}))
	defer srv.Close()
	m := NewManager([]Feed{{Name: "local", URL: srv.URL}}, "", nil)
	defer m.Stop()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); m.Start(context.Background()) }()
	}
	wg.Wait()
	if requests.Load() != 1 || !m.IsBad(net.ParseIP("203.0.113.7")) {
		t.Fatalf("requests=%d, missing initial intel=%v", requests.Load(), !m.IsBad(net.ParseIP("203.0.113.7")))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestShutdownDeadlineAndRetry(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	m := NewManager([]Feed{{Name: "blocked", URL: "http://local.invalid"}}, "", nil)
	m.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release // deliberately uncooperative transport
		return nil, errors.New("released")
	})
	defer func() { unblock(); m.Stop() }()
	go m.Start(context.Background())
	<-entered
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if err := m.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown=%v", err)
	}
	unblock()
	joinCtx, joinCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer joinCancel()
	if err := m.Shutdown(joinCtx); err != nil {
		t.Fatalf("retry Shutdown=%v", err)
	}
}

func TestStopBeforeStart(t *testing.T) {
	m := NewManager(nil, "", nil)
	m.Stop()
	m.Stop()
	m.Start(context.Background())
}
