package sqlcap

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func open(t *testing.T, pragmas string) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)"+pragmas)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if pragmas != "" {
		// Production calls Convert right after opening, because the DSN pragma
		// alone only takes effect on a file that has no tables yet.
		if err := Convert(db); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`CREATE TABLE ev (ts INTEGER NOT NULL, pad TEXT NOT NULL); CREATE INDEX ev_ts ON ev(ts)`); err != nil {
		t.Fatal(err)
	}
	return db, path
}

func fill(t *testing.T, db *sql.DB, from, to int) {
	t.Helper()
	pad := strings.Repeat("x", 512)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := from; i < to; i++ {
		if _, err := tx.Exec(`INSERT INTO ev(ts, pad) VALUES (?, ?)`, i, pad); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestPruneOldestBringsFileWithinLimit(t *testing.T) {
	db, path := open(t, DSNPragmas)
	fill(t, db, 0, 8000) // about 4 MB
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	before := FileBytes(path)
	limit := before / 5
	n, err := PruneOldest(context.Background(), db, path, limit, "ev", "ts")
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("deleted no rows")
	}
	if got := FileBytes(path); got > limit {
		t.Fatalf("file %d bytes after prune, limit %d (before %d)", got, limit, before)
	}
	var oldest, newest int64
	if err := db.QueryRow(`SELECT MIN(ts), MAX(ts) FROM ev`).Scan(&oldest, &newest); err != nil {
		t.Fatal(err)
	}
	if newest != 7999 {
		t.Fatalf("newest row lost: max ts %d", newest)
	}
	if oldest == 0 {
		t.Fatal("oldest row survived")
	}
}

func TestPruneOldestLeavesSmallFileAlone(t *testing.T) {
	db, path := open(t, DSNPragmas)
	fill(t, db, 0, 100)
	n, err := PruneOldest(context.Background(), db, path, 1<<30, "ev", "ts")
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v, want a no-op", n, err)
	}
}

func TestConvertMakesLegacyFileReclaimable(t *testing.T) {
	db, path := open(t, "") // legacy: auto_vacuum NONE
	var mode int
	_ = db.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode)
	if mode != 0 {
		t.Fatalf("setup: auto_vacuum=%d, want 0", mode)
	}
	fill(t, db, 0, 6000)
	if err := Convert(db); err != nil {
		t.Fatal(err)
	}
	_ = db.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode)
	if mode != 2 {
		t.Fatalf("auto_vacuum=%d after Convert, want 2", mode)
	}
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	limit := FileBytes(path) / 4
	if _, err := PruneOldest(context.Background(), db, path, limit, "ev", "ts"); err != nil {
		t.Fatal(err)
	}
	if got := FileBytes(path); got > limit {
		t.Fatalf("converted file still %d bytes, limit %d", got, limit)
	}
}

func TestPruneWithoutConversionDoesNotShrink(t *testing.T) {
	// The reason Convert exists: on an auto_vacuum=NONE file deleting rows frees
	// nothing, so PruneOldest must stop instead of emptying the table.
	db, path := open(t, "")
	fill(t, db, 0, 6000)
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if _, err := PruneOldest(context.Background(), db, path, FileBytes(path)/4, "ev", "ts"); err != nil && !errors.Is(err, ErrNoVacuumProgress) {
		t.Fatal(err)
	}
	var left int
	_ = db.QueryRow(`SELECT COUNT(*) FROM ev`).Scan(&left)
	if left < 1500 {
		t.Fatalf("only %d of 6000 rows left: the prune emptied the table chasing a size that was not moving", left)
	}
}

func TestVacuumKeepsProgressWhenDeadlineHits(t *testing.T) {
	db, path := open(t, DSNPragmas)
	fill(t, db, 0, 8000)
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	if _, err := db.Exec(`DELETE FROM ev WHERE ts < 7000`); err != nil {
		t.Fatal(err)
	}
	old := vacuumChunkPages
	vacuumChunkPages = 8
	defer func() { vacuumChunkPages = old; vacuumHook = nil }()
	ctx, cancel := context.WithCancel(context.Background())
	chunks := 0
	vacuumHook = func() {
		chunks++
		if chunks == 3 {
			cancel()
		}
	}
	before := FileBytes(path)
	if err := Vacuum(ctx, db); err == nil {
		t.Fatal("want the cancelled context to surface")
	}
	if FileBytes(path) >= before {
		t.Fatalf("file did not shrink (%d -> %d): a cancelled vacuum lost its progress", before, FileBytes(path))
	}
}
