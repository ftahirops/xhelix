package egressmon

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/destclass"
)

func TestTimeSeriesCloseJoinsAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.db")
	ts, err := NewIPTimeSeries(IPTimeSeriesConfig{DBPath: path, BucketSize: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ip := net.ParseIP("192.0.2.1")
	ts.RecordOut(ip, 1234, now)
	ts.StartFlushLoop(context.Background())
	done := ts.done
	ts.StartFlushLoop(context.Background())
	if ts.done != done {
		t.Fatal("duplicate loop started")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ts.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()
	select {
	case <-done:
	default:
		t.Fatal("DB closed before worker joined")
	}
	ts.RecordIn(ip, 999, now)
	ts.StartFlushLoop(context.Background())
	if len(ts.pending) != 0 || ts.done != done {
		t.Fatal("closed store accepted work")
	}
	reopened, err := NewIPTimeSeries(IPTimeSeriesConfig{DBPath: path, BucketSize: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	points, err := reopened.Series(ip, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil || len(points) != 1 || points[0].BytesOut != 1234 || points[0].BytesIn != 0 {
		t.Fatalf("final flush was not persisted: %+v, %v", points, err)
	}
}

func TestTimeSeriesStopLeavesDBUsable(t *testing.T) {
	ts := newTestTS(t)
	ctx, cancel := context.WithCancel(context.Background())
	ts.StartFlushLoop(ctx)
	cancel()
	ts.Wait()
	ts.StopFlushLoop()
	ts.StopFlushLoop()
	ts.RecordOut(net.ParseIP("192.0.2.1"), 50, time.Now())
	if err := ts.Flush(); err != nil {
		t.Fatalf("StopFlushLoop closed DB: %v", err)
	}
	other := newTestTS(t)
	other.Wait()
	other.StopFlushLoop()
	other.StartFlushLoop(context.Background())
	if other.done != nil {
		t.Fatal("Start after Stop launched worker")
	}
}

func TestTimeSeriesCloseReportsWorkerFinalFlushFailure(t *testing.T) {
	ts := newTestTS(t)
	// Fault injection: make the worker's final flush encounter a closed DB.
	if err := ts.db.Close(); err != nil {
		t.Fatal(err)
	}
	ts.RecordOut(net.ParseIP("192.0.2.1"), 50, time.Now())
	ts.StartFlushLoop(context.Background())
	ts.StopFlushLoop()
	err := ts.Close()
	if err == nil || ts.Close() != err {
		t.Fatalf("Close did not preserve the final flush error: %v", err)
	}
}

func TestRollupStopJoinsBeforeClosingFile(t *testing.T) {
	obs := New(destclass.New(), time.Minute)
	r := NewRollup(obs, t.TempDir(), time.Hour, "test")
	// Block the initial write. Stop must join this in-flight write before closing.
	r.mu.Lock()
	if err := r.Start(context.Background()); err != nil {
		r.mu.Unlock()
		t.Fatal(err)
	}
	done := r.done
	if err := r.Start(context.Background()); err != nil || r.done != done {
		r.mu.Unlock()
		t.Fatalf("duplicate Start: %v", err)
	}
	stopped := make(chan struct{})
	go func() { r.Stop(); close(stopped) }()
	select {
	case <-stopped:
		r.mu.Unlock()
		t.Fatal("Stop returned while write was blocked")
	default:
	}
	r.mu.Unlock()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not join writer")
	}
	select {
	case <-done:
	default:
		t.Fatal("Stop did not join worker")
	}
	if r.curFile != nil {
		t.Fatal("worker left file open")
	}
	r.Stop()
	if err := r.Start(context.Background()); err != nil || r.done != done {
		t.Fatal("stopped rollup restarted")
	}
}

func TestRollupCancelWaitAndStopBeforeStart(t *testing.T) {
	r := NewRollup(New(destclass.New(), time.Minute), t.TempDir(), time.Hour, "")
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	r.Wait()
	if r.curFile != nil {
		t.Fatal("Wait returned before file closed")
	}
	r.Stop()
	r = NewRollup(nil, t.TempDir(), time.Hour, "")
	r.Wait()
	r.Stop()
	if err := r.Start(context.Background()); err != nil || r.done != nil {
		t.Fatal("Start after Stop launched worker")
	}
}
