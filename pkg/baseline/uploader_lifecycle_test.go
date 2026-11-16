package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type uploaderRoundTripper func(*http.Request) (*http.Response, error)

func (f uploaderRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newLifecycleUploader(t *testing.T, queueDir string) *Uploader {
	t.Helper()
	u, err := NewUploader(UploaderConfig{URL: "http://hub.invalid", HostTag: "test", QueueDir: queueDir, UploadInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := u.Shutdown(ctx); err != nil {
			t.Errorf("cleanup Shutdown: %v", err)
		}
	})
	return u
}

func uploaderWindows() []*Window {
	return []*Window{newWindow("test", time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC))}
}

func awaitUploaderSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("uploader did not reach lifecycle checkpoint")
	}
}

func TestUploaderShutdownCancelsAndJoinsPushBeforeStart(t *testing.T) {
	u := newLifecycleUploader(t, "")
	entered := make(chan struct{})
	u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	var drains atomic.Int64
	u.cfg.VerdictFn = func() *VerdictSummary { drains.Add(1); return &VerdictSummary{Total: 1} }
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	awaitUploaderSignal(t, entered)
	if err := u.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u.active != 0 || u.Stats().Failed != 1 {
		t.Fatalf("Shutdown did not join upload: active=%d stats=%+v", u.active, u.Stats())
	}
	if err := u.Push(uploaderWindows()); !errors.Is(err, ErrUploaderClosed) {
		t.Fatalf("post-shutdown Push: %v", err)
	}
	u.Start(context.Background())
	if u.started || drains.Load() != 1 {
		t.Fatal("rejected work started a worker or drained verdicts")
	}
	if err := u.Push(nil); err != nil {
		t.Fatalf("empty Push should remain a no-op: %v", err)
	}
}

func TestUploaderShutdownCancelsRealHTTP(t *testing.T) {
	entered, cancelled := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(entered)
		<-r.Context().Done()
		close(cancelled)
	}))
	t.Cleanup(srv.Close)
	u := newLifecycleUploader(t, "")
	u.cfg.URL = srv.URL
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	awaitUploaderSignal(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := u.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	awaitUploaderSignal(t, cancelled)
}

func TestUploaderShutdownDeadlineCanBeRetried(t *testing.T) {
	u := newLifecycleUploader(t, "")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		close(entered)
		// Model uncooperative I/O that cannot be interrupted by context.
		<-release
		return nil, r.Context().Err()
	})
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	awaitUploaderSignal(t, entered)
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer cancel()
	if err := u.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown deadline: %v", err)
	}
	if err := u.Push(uploaderWindows()); !errors.Is(err, ErrUploaderClosed) {
		t.Fatalf("deadline reopened admission: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := u.Shutdown(context.Background()); err != nil {
		t.Fatalf("retry Shutdown: %v", err)
	}
}

func TestUploaderStartCancellationOwnsEarlierPush(t *testing.T) {
	u := newLifecycleUploader(t, "")
	entered, cancelled := make(chan struct{}), make(chan struct{})
	u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-r.Context().Done()
		close(cancelled)
		return nil, r.Context().Err()
	})
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	awaitUploaderSignal(t, entered)
	ctx, cancel := context.WithCancel(context.Background())
	u.Start(ctx)
	u.Start(context.Background()) // must not replace the owning context
	cancel()
	awaitUploaderSignal(t, cancelled)
	if err := u.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := u.Push(uploaderWindows()); !errors.Is(err, ErrUploaderClosed) {
		t.Fatalf("parent cancellation did not seal admission: %v", err)
	}
}

func TestUploaderShutdownPreservesQueueAndFinalPush(t *testing.T) {
	dir := t.TempDir()
	u := newLifecycleUploader(t, dir)
	var drains atomic.Int64
	u.cfg.VerdictFn = func() *VerdictSummary {
		return &VerdictSummary{Total: int(drains.Add(1))}
	}
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	var requests atomic.Int64
	u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		if requests.Add(1) == 1 {
			close(entered)
		}
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	u.Start(context.Background())
	u.Start(context.Background())
	awaitUploaderSignal(t, entered)
	if err := u.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatalf("final durable Push after Shutdown: %v", err)
	}
	u.Start(context.Background())
	if st := u.Stats(); st.QueuedOnDisk != 2 || st.Uploaded != 0 || requests.Load() != 1 || drains.Load() != 2 {
		t.Fatalf("shutdown lost queue or admitted a retry: %+v requests=%d drains=%d", st, requests.Load(), drains.Load())
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 2 {
		t.Fatalf("queued files: %v, %v", files, err)
	}
	for i, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var env uploadEnvelope
		if err := json.Unmarshal(body, &env); err != nil || env.VerdictSummary == nil || env.VerdictSummary.Total != i+1 {
			t.Fatalf("queue envelope lost drained verdicts: %+v, %v", env, err)
		}
	}
	// A fresh instance must retry both intact envelopes without draining again.
	next := newLifecycleUploader(t, dir)
	var sent atomic.Int64
	delivered := make(chan struct{})
	next.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		if sent.Add(1) == 2 {
			close(delivered)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})
	next.Start(context.Background())
	awaitUploaderSignal(t, delivered)
	if err := next.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := next.Stats(); st.QueuedOnDisk != 0 || st.Uploaded != 2 {
		t.Fatalf("retry did not drain durable batches: %+v", st)
	}
}

func TestUploaderPullRareCancellation(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "caller", true: "shutdown"}[shutdown], func(t *testing.T) {
			u := newLifecycleUploader(t, "")
			entered := make(chan struct{})
			u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
				close(entered)
				<-r.Context().Done()
				return nil, r.Context().Err()
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			finished := make(chan struct{})
			go func() { defer close(finished); _, _ = u.PullRare(ctx, "test") }()
			awaitUploaderSignal(t, entered)
			if shutdown {
				if err := u.Shutdown(context.Background()); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			awaitUploaderSignal(t, finished)
			if err := u.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := u.PullRare(context.Background(), "test"); !errors.Is(err, ErrUploaderClosed) {
				t.Fatalf("post-shutdown PullRare: %v", err)
			}
		})
	}
}

func TestUploaderConcurrentPushAndShutdown(t *testing.T) {
	u := newLifecycleUploader(t, "")
	u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	windows := uploaderWindows()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if err := u.Push(windows); err != nil && !errors.Is(err, ErrUploaderClosed) {
					t.Errorf("Push: %v", err)
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = u.Shutdown(context.Background()) }()
	}
	wg.Wait()
	if u.active != 0 {
		t.Fatalf("Shutdown left %d workers", u.active)
	}
}

func TestUploaderShutdownBeforeStart(t *testing.T) {
	u := newLifecycleUploader(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// An already joined uploader succeeds even when the wait context is cancelled.
	if err := u.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	u.Start(context.Background())
	if u.started || u.active != 0 {
		t.Fatal("shutdown-before-start admitted a retry worker")
	}
	if err := u.Push(uploaderWindows()); !errors.Is(err, ErrUploaderClosed) {
		t.Fatalf("shutdown-before-start admitted Push: %v", err)
	}
}

type uploaderCancelledBody struct {
	ctx     context.Context
	reading chan struct{}
}

func (b *uploaderCancelledBody) Read([]byte) (int, error) {
	close(b.reading)
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (*uploaderCancelledBody) Close() error { return nil }

func TestUploaderCancelledResponseRetainsQueue(t *testing.T) {
	u := newLifecycleUploader(t, t.TempDir())
	reading := make(chan struct{})
	u.client.Transport = uploaderRoundTripper(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       &uploaderCancelledBody{ctx: r.Context(), reading: reading},
			Header:     make(http.Header),
		}, nil
	})
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	u.Start(context.Background())
	awaitUploaderSignal(t, reading)
	if err := u.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := u.Stats(); st.QueuedOnDisk != 1 || st.Uploaded != 0 || st.Failed != 1 {
		t.Fatalf("cancelled response was acknowledged: %+v", st)
	}
}

func TestUploaderMetadataFetchCancelledJoinedAndCachedForFinalPush(t *testing.T) {
	u := newLifecycleUploader(t, t.TempDir())
	entered, exited := make(chan struct{}), make(chan struct{})
	var fetches atomic.Int64
	want := CohortTags{HostRole: "server", Environment: "production"}
	u.cfg.CohortFn = func() CohortTags { t.Error("legacy callback overrode contextual fetch"); return CohortTags{} }
	u.cfg.CohortContextFn = func(ctx context.Context) CohortTags {
		if fetches.Add(1) == 1 {
			return want
		}
		close(entered)
		<-ctx.Done()
		close(exited)
		return CohortTags{} // cancellation must not replace the successful snapshot
	}
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatal(err)
	}
	pushed := make(chan error, 1)
	go func() { pushed <- u.Push(uploaderWindows()) }()
	awaitUploaderSignal(t, entered)
	if err := u.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	default:
		t.Fatal("Shutdown did not join metadata fetch")
	}
	if err := <-pushed; err != nil {
		t.Fatalf("cancelled metadata prevented durable Push: %v", err)
	}
	if err := u.Push(uploaderWindows()); err != nil {
		t.Fatalf("final durable Push: %v", err)
	}
	if fetches.Load() != 2 {
		t.Fatal("final Push fetched metadata after Shutdown")
	}
	files, err := filepath.Glob(filepath.Join(u.queueDir, "*.json"))
	if err != nil || len(files) != 3 {
		t.Fatalf("durable metadata batches: %v, %v", files, err)
	}
	for _, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var env uploadEnvelope
		if err := json.Unmarshal(body, &env); err != nil || env.Cohort != want {
			t.Fatalf("cached metadata was lost: %+v, %v", env, err)
		}
	}
}
