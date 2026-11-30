package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	_ "modernc.org/sqlite"
)

func openRaw(t *testing.T, path string, busyMS int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(%d)", path, busyMS))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func userVersion(t *testing.T, db *sql.DB) int {
	t.Helper()
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// makeV1 builds a v1 hot.db (pre-chain schema) with one row.
func makeV1(t *testing.T, path string) {
	t.Helper()
	db := openRaw(t, path, 1000)
	if _, err := db.Exec(schemaMigrations[0].sql); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events (id, ts, sensor, severity, pid, tags) VALUES ('old', 1, 'ebpf.proc', 'info', 9, '{}')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
}

// A v1 database that already has chain_id (an opener that lost a race, or a
// column added out of band) still migrates: the ALTER is skipped, not fatal.
func TestHotMigrationSkipsExistingColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hot.db")
	makeV1(t, path)
	db := openRaw(t, path, 1000)
	if _, err := db.Exec(`ALTER TABLE events ADD COLUMN chain_id TEXT`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	h, err := OpenHot(path)
	if err != nil {
		t.Fatalf("open v1 DB that already has chain_id: %v", err)
	}
	if v := userVersion(t, h.db); v != len(schemaMigrations) {
		t.Fatalf("user_version=%d want %d", v, len(schemaMigrations))
	}
	_ = h.Close()
}

// Running the migration repeatedly (already-migrated DB) is a no-op.
func TestHotMigrationIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hot.db")
	makeV1(t, path)
	db := openRaw(t, path, 1000)
	for i := 0; i < 3; i++ {
		if err := initSchema(db); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if v := userVersion(t, db); v != len(schemaMigrations) {
		t.Fatalf("user_version=%d", v)
	}
}

// Several openers racing the same v1 file all succeed and the column is
// added exactly once.
func TestHotMigrationConcurrentOpeners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hot.db")
	makeV1(t, path)
	const n = 8
	dbs := make([]*sql.DB, n)
	for i := range dbs {
		dbs[i] = openRaw(t, path, 5000)
		if err := dbs[i].Ping(); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	for i := range dbs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = initSchema(dbs[i])
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("opener %d: %v", i, err)
		}
	}
	var cols int
	if err := dbs[0].QueryRow(`SELECT COUNT(*) FROM pragma_table_info('events') WHERE name = 'chain_id'`).Scan(&cols); err != nil || cols != 1 {
		t.Fatalf("chain_id columns=%d (%v)", cols, err)
	}
	if v := userVersion(t, dbs[0]); v != len(schemaMigrations) {
		t.Fatalf("user_version=%d", v)
	}
}

// A step that fails mid-migration is rolled back explicitly: the version is
// not stamped and the write lock is released at once, so another connection
// can write without waiting on a transaction left open in the pool.
func TestHotMigrationRollsBackOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hot.db")
	db := openRaw(t, path, 1000)
	// user_version 1 but no events table: the v2 ALTER fails.
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if err := initSchema(db); err == nil {
		t.Fatal("migration against a missing table succeeded")
	}
	if v := userVersion(t, db); v != 1 {
		t.Fatalf("failed migration stamped user_version=%d", v)
	}
	other := openRaw(t, path, 50)
	if _, err := other.Exec(`CREATE TABLE probe (x INTEGER)`); err != nil {
		t.Fatalf("write lock still held after failed migration: %v", err)
	}
}
