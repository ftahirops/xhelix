package source

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/sqlcap"
)

func TestPruneBySizeBoundsTheFileEventsFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)
	pad := strings.Repeat("p", 300)
	for i := 0; i < 5000; i++ {
		if _, err := st.RecordEvent(ctx, GraphEvent{
			SourceAnchorID: 1, Time: base.Add(time.Duration(i) * time.Millisecond),
			PID: uint32(i), Kind: KindSpawn, TargetPath: pad,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = st.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	limit := sqlcap.FileBytes(path) / 4
	n, err := st.PruneBySize(ctx, limit)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("deleted nothing from an over-limit store")
	}
	if got := sqlcap.FileBytes(path); got > limit {
		t.Fatalf("file %d bytes, limit %d", got, limit)
	}
	var newest int64
	if err := st.db.QueryRow(`SELECT MAX(time_ns) FROM source_events`).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if want := base.Add(4999 * time.Millisecond).UnixNano(); newest != want {
		t.Fatalf("newest event lost: max time_ns %d want %d", newest, want)
	}
}
