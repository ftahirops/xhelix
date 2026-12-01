package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// One PruneBySize call must bring the file within the limit, however far
// over it is. A single delete-a-quarter pass per tick left hot.db at 4.8 GB
// against a 2 GB limit on a busy host (2026-12-01).
func TestPruneBySizeBringsFileWithinLimit(t *testing.T) {
	ctx := context.Background()
	h, err := OpenHot(filepath.Join(t.TempDir(), "hot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	base := time.Now().Add(-time.Hour)
	pad := strings.Repeat("x", 600)
	const n = 6000
	for i := 0; i < n; i++ {
		ev := model.NewEvent("ebpf.spawn", model.SeverityInfo)
		ev.Time, ev.PID, ev.Comm = base.Add(time.Duration(i)*time.Millisecond), uint32(i+1), "app"
		ev.Tags["kind"], ev.Tags["argv"], ev.Tags["seq"] = "proc_spawn", pad, fmt.Sprint(i)
		if err := h.Insert(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	before, err := h.FileSize()
	if err != nil {
		t.Fatal(err)
	}
	limit := before / 6 // far more than one quarter-delete can reach
	deleted, err := h.PruneBySize(ctx, limit)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := h.FileSize()
	left, _ := h.Count(ctx)
	if after > limit {
		t.Fatalf("file is %d bytes after pruning, limit %d (was %d, deleted %d rows, %d left)", after, limit, before, deleted, left)
	}
	if deleted == 0 || left == 0 || left+deleted != n {
		t.Fatalf("deleted=%d left=%d of %d: pruning must keep the newest rows and account for all", deleted, left, n)
	}
	// The newest event survives; the oldest is gone.
	var newest, oldest int
	if err := h.db.QueryRow(`SELECT COUNT(*) FROM events WHERE ts >= ?`, base.Add(time.Duration(n-1)*time.Millisecond).UnixNano()).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRow(`SELECT COUNT(*) FROM events WHERE ts <= ?`, base.UnixNano()).Scan(&oldest); err != nil {
		t.Fatal(err)
	}
	if newest != 1 || oldest != 0 {
		t.Fatalf("newest kept=%d (want 1), oldest kept=%d (want 0)", newest, oldest)
	}
	// Within the limit: a second call deletes nothing.
	if again, err := h.PruneBySize(ctx, limit); err != nil || again != 0 {
		t.Fatalf("second call deleted %d rows (err=%v)", again, err)
	}
}
