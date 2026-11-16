package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestHotConcurrentStartSubmitClose(t *testing.T) {
	for iteration := 0; iteration < 10; iteration++ {
		h, err := OpenHot(filepath.Join(t.TempDir(), "concurrent.db"))
		if err != nil {
			t.Fatal(err)
		}
		h.db.SetMaxOpenConns(1)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for worker := 0; worker < 12; worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				h.StartWriter(context.Background(), 1024)
				for i := 0; i < 50; i++ {
					h.Submit(model.NewEvent("race", model.SeverityInfo))
				}
				if err := h.Close(); err != nil {
					t.Error(err)
				}
			}()
		}
		close(start)
		wg.Wait()
		submitted, written, dropped := h.WriteStats()
		if submitted != 600 || submitted != written+dropped {
			t.Fatalf("stats: %d/%d/%d", submitted, written, dropped)
		}
		if depth, _ := h.QueueStats(); depth != 0 {
			t.Fatalf("stranded queue: %d", depth)
		}
		reopened, err := OpenHot(h.path)
		if err != nil {
			t.Fatal(err)
		}
		count, err := reopened.Count(context.Background())
		_ = reopened.Close()
		if err != nil || uint64(count) != written {
			t.Fatalf("persisted=%d written=%d err=%v", count, written, err)
		}
	}
}

func TestHotCanceledWriterDrainsAndRejects(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "cancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	h.StartWriter(ctx, 2048)
	for i := 0; i < 1200; i++ {
		h.Submit(model.NewEvent("cancel", model.SeverityInfo))
	}
	cancel()
	select {
	case <-h.writeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled writer did not drain")
	}
	h.Submit(model.NewEvent("rejected", model.SeverityInfo))
	h.StartWriter(context.Background(), 1) // cancellation cannot reopen admission
	s, w, d := h.WriteStats()
	if s != 1201 || w != 1200 || d != 1 {
		t.Fatalf("stats: %d/%d/%d", s, w, d)
	}
	if depth, capacity := h.QueueStats(); depth != 0 || capacity != 2048 {
		t.Fatalf("queue: %d/%d", depth, capacity)
	}
	count, err := h.Count(context.Background())
	if err != nil || count != 1200 {
		t.Fatalf("count=%d err=%v", count, err)
	}
}

func TestHotShutdownTimeoutContinuesDrain(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "timeout.db"))
	if err != nil {
		t.Fatal(err)
	}
	h.db.SetMaxOpenConns(1)
	conn, err := h.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = h.Close() })
	writerCtx, cancelWriter := context.WithCancel(context.Background())
	defer cancelWriter()
	h.StartWriter(writerCtx, 10)
	h.Submit(model.NewEvent("blocked", model.SeverityInfo))
	cancelWriter()
	// Cancellation must seal admission even if the writer cannot acquire a
	// database connection. It must not require a later Close to notice cancel.
	deadline := time.Now().Add(time.Second)
	for {
		h.writeMu.Lock()
		sealed := h.stopping
		h.writeMu.Unlock()
		if sealed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancel did not seal blocked writer")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	h.Submit(model.NewEvent("rejected", model.SeverityInfo))
	_ = conn.Close()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	s, w, d := h.WriteStats()
	if s != 2 || w != 1 || d != 1 {
		t.Fatalf("stats: %d/%d/%d", s, w, d)
	}
}

func TestHotFailedBatchCountsEveryRow(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "failure.db"))
	if err != nil {
		t.Fatal(err)
	}
	h.db.SetMaxOpenConns(1)
	conn, err := h.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = h.Close() })
	h.StartWriter(context.Background(), 2048)
	e := model.NewEvent("duplicate", model.SeverityInfo)
	for i := 0; i < hotWriteBatchDefault; i++ {
		h.Submit(e)
	}
	for i := 0; i < 13; i++ {
		h.Submit(model.NewEvent("later", model.SeverityInfo))
	}
	_ = conn.Close()
	if err := h.Close(); err == nil {
		t.Fatal("expected persistence error")
	}
	if err := h.Close(); err == nil {
		t.Fatal("repeat Close lost persistence error")
	}
	s, w, d := h.WriteStats()
	if s != hotWriteBatchDefault+13 || w != 13 || d != hotWriteBatchDefault {
		t.Fatalf("stats: %d/%d/%d", s, w, d)
	}
}

func TestHotSynchronousSubmitCloseWaits(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "sync-close.db"))
	if err != nil {
		t.Fatal(err)
	}
	h.db.SetMaxOpenConns(1)
	conn, err := h.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = h.Close() })
	submitted := make(chan struct{})
	go func() {
		defer close(submitted)
		h.Submit(model.NewEvent("sync", model.SeverityInfo))
	}()
	deadline := time.Now().Add(time.Second)
	for h.db.Stats().WaitCount == 0 {
		if time.Now().After(deadline) {
			t.Fatal("Submit did not reach SQLite")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	_ = conn.Close()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	<-submitted
	if s, w, d := h.WriteStats(); s != 1 || w != 1 || d != 0 {
		t.Fatalf("stats: %d/%d/%d", s, w, d)
	}
}

func TestHotSynchronousSubmitCounters(t *testing.T) {
	h, err := OpenHot(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("sync", model.SeverityInfo)
	h.Submit(e)
	h.Submit(e) // duplicate ID fails synchronously
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h.StartWriter(context.Background(), 10)
	h.Submit(e)
	s, w, d := h.WriteStats()
	if s != 3 || w != 1 || d != 2 {
		t.Fatalf("stats: %d/%d/%d", s, w, d)
	}
	if depth, capacity := h.QueueStats(); depth != 0 || capacity != 0 {
		t.Fatalf("writer started after close: %d/%d", depth, capacity)
	}
}
