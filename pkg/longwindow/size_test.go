package longwindow

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/sqlcap"
)

func TestPruneBySizeBoundsTheFileAndKeepsNewest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lw.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	base := time.Now().Add(-time.Hour)
	pad := strings.Repeat("v", 400)
	for i := 0; i < 6000; i++ {
		if err := st.Record(base.Add(time.Duration(i)*time.Millisecond), "g", "egress_ip", fmt.Sprintf("%d-%s", i, pad)); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = st.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	limit := sqlcap.FileBytes(path) / 4
	n, err := st.PruneBySize(context.Background(), limit)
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
	if err := st.db.QueryRow(`SELECT MAX(ts_ns) FROM events`).Scan(&newest); err != nil {
		t.Fatal(err)
	}
	if want := base.Add(5999 * time.Millisecond).UnixNano(); newest != want {
		t.Fatalf("newest event lost: max ts %d want %d", newest, want)
	}
}
