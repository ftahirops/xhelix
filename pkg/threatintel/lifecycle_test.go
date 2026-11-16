package threatintel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownCancelsInitialParallelFetch(t *testing.T) {
	entered := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	f := New(Config{Sources: []Source{{"one", srv.URL}, {"two", srv.URL}}})
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan error, 1)
	go func() { started <- f.Start(parent) }()
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("parallel fetch did not start")
		}
	}
	ctx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f.Shutdown(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-started:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Start=%v", err)
		}
	case <-ctx.Done():
		t.Fatal("Start did not return")
	}
	f.Stop()
	if parent.Err() != nil {
		t.Fatal("Shutdown canceled parent")
	}
}

func TestInitialFailureRetryAndPeriodicCancellation(t *testing.T) {
	var requests atomic.Int32
	periodic := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			_, _ = io.WriteString(w, "203.0.113.0/24\n")
		default:
			close(periodic)
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	f := New(Config{Sources: []Source{{"local", srv.URL}}, RefreshEvery: 10 * time.Millisecond})
	defer f.Stop()
	if err := f.Start(context.Background()); err == nil {
		t.Fatal("initial failure was hidden")
	}
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.Set().Lookup(net.ParseIP("203.0.113.7")).Source != "local" {
		t.Fatal("initial intel missing")
	}
	select {
	case <-periodic:
	case <-time.After(5 * time.Second):
		t.Fatal("periodic refresh did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if f.Set().Lookup(net.ParseIP("203.0.113.7")).Source != "local" {
		t.Fatal("cancellation lost previous intel")
	}
}

func TestStopBeforeStart(t *testing.T) {
	f := New(Config{Sources: []Source{{"unused", "http://local.invalid"}}})
	f.Stop()
	f.Stop()
	if err := f.Start(context.Background()); err == nil {
		t.Fatal("stopped fetcher restarted")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestShutdownDeadlineAndRetry(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	f := New(Config{Sources: []Source{{"blocked", "http://local.invalid"}}})
	f.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, errors.New("released")
	})
	defer func() { unblock(); f.Stop() }()
	started := make(chan error, 1)
	go func() { started <- f.Start(context.Background()) }()
	<-entered
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if err := f.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown=%v", err)
	}
	unblock()
	joinCtx, joinCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer joinCancel()
	if err := f.Shutdown(joinCtx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-started:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Start=%v", err)
		}
	case <-joinCtx.Done():
		t.Fatal("Start did not return")
	}
}

func TestAllowOfflineAndCanceledStartup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	f := New(Config{Sources: []Source{{"local", srv.URL}}, AllowOffline: true})
	if err := f.Start(context.Background()); err != nil {
		t.Fatalf("offline Start=%v", err)
	}
	f.Stop()
	f = New(Config{Sources: []Source{{"local", srv.URL}}, AllowOffline: true})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Start=%v", err)
	}
	f.Stop()
}
