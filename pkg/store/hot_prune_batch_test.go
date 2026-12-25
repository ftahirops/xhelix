package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// The size prune deleted the oldest quarter in ONE statement. On a multi-GB
// hot.db that statement outlived its context ("context deadline exceeded"),
// SQLite rolled it back, and the next minute started over: hot.db grew to 4 GB
// against a 3 GB cap while the writer fought the delete (store:hot lost 1.5M
// events). Deletes must commit in bounded batches so a deadline keeps the
// progress made.
func TestSizePruneKeepsProgressWhenDeadlineHits(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "hot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	const n = 8000
	for i := 0; i < n; i++ {
		ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
		ev.Time, ev.PID, ev.Comm = base.Add(time.Duration(i)*time.Millisecond), uint32(i+1), "app"
		if err := h.Insert(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	oldBatch, oldHook := sizePruneBatch, sizePruneHook
	defer func() { sizePruneBatch, sizePruneHook = oldBatch, oldHook }()
	sizePruneBatch = 500
	pctx, cancel := context.WithCancel(ctx)
	sizePruneHook = cancel // the deadline hits right after the first committed batch
	deleted, _ := h.PruneBySize(pctx, 1)
	left, _ := h.Count(ctx)
	if deleted < 500 || deleted > 1500 {
		t.Fatalf("deleted=%d; want about one batch (500) kept after the deadline, not 0 (rolled back) and not the whole quarter (2000)", deleted)
	}
	if left+deleted != n {
		t.Fatalf("left=%d deleted=%d of %d: progress not durable", left, deleted, n)
	}
}
