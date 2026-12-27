package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func fillHot(t *testing.T, h *HotStore, n int) {
	t.Helper()
	base := time.Now().Add(-48 * time.Hour)
	for i := 0; i < n; i++ {
		ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
		ev.Time, ev.PID, ev.Comm = base.Add(time.Duration(i)*time.Millisecond), uint32(i+1), "app"
		if err := h.Insert(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
}

// The retention prune was one DELETE: on a multi-GB table it outlived its 60 s
// context, was rolled back and never freed anything, and the pruner then
// skipped the size cap behind it (hot.db 3.05 GiB against 2 GiB).
func TestTimePruneKeepsProgressWhenDeadlineHits(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "hot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	const n = 8000
	fillHot(t, h, n)
	oldBatch, oldHook := sizePruneBatch, sizePruneHook
	defer func() { sizePruneBatch, sizePruneHook = oldBatch, oldHook }()
	sizePruneBatch = 500
	pctx, cancel := context.WithCancel(context.Background())
	sizePruneHook = cancel // the deadline hits right after the first committed batch
	deleted, _ := h.Prune(pctx, time.Now().UnixNano())
	left, _ := h.Count(context.Background())
	if deleted < 500 || deleted > 1500 {
		t.Fatalf("deleted=%d; want about one batch (500) kept after the deadline, not 0 (rolled back) and not all %d", deleted, n)
	}
	if left+deleted != n {
		t.Fatalf("left=%d deleted=%d of %d: progress not durable", left, deleted, n)
	}
}

// incremental_vacuum ran as one statement; a deadline mid-way freed nothing.
// It now returns pages in committed chunks, so a deadline keeps what it freed
// and the next tick continues.
func TestIncrementalVacuumKeepsProgressWhenDeadlineHits(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "hot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	fillHot(t, h, 6000)
	if _, err := h.Prune(context.Background(), time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	free := func() int64 {
		var f int64
		if err := h.db.QueryRow(`PRAGMA freelist_count`).Scan(&f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	before := free()
	if before < 40 {
		t.Skipf("only %d free pages; need a larger fixture", before)
	}
	oldChunk, oldHook := vacuumChunkPages, vacuumHook
	defer func() { vacuumChunkPages, vacuumHook = oldChunk, oldHook }()
	vacuumChunkPages = 8
	ctx, cancel := context.WithCancel(context.Background())
	vacuumHook = cancel // deadline right after the first committed chunk
	if err := incrementalVacuum(ctx, h.db); err == nil {
		t.Fatal("want the deadline error, got nil")
	}
	after := free()
	if after >= before || after == 0 {
		t.Fatalf("free pages %d -> %d: want some returned (one chunk) and the rest left for the next tick", before, after)
	}
	// The next tick finishes the job.
	vacuumHook = nil
	if err := incrementalVacuum(context.Background(), h.db); err != nil {
		t.Fatal(err)
	}
	if f := free(); f != 0 {
		t.Fatalf("free pages after completion = %d", f)
	}
}
