// Package sqlcap bounds the on-disk size of a SQLite database that is pruned by
// age only. Deleting rows from SQLite never shrinks the file by itself: the pages go
// to a freelist, and the file keeps its high-water mark until they are vacuumed and
// checkpointed. The helpers here do that in committed steps, so a deadline keeps the
// progress already made. They mirror the hot store's proven prune (pkg/store/hot.go)
// without touching it.
package sqlcap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
)

// DSNPragmas are the connection pragmas a capped database needs. Append to a
// "file:<path>?..." DSN. auto_vacuum only takes effect on a fresh file; Convert
// handles an existing one.
const DSNPragmas = "&_pragma=journal_size_limit(67108864)&_pragma=auto_vacuum(incremental)"

var (
	// vacuumChunkPages is the free pages returned per incremental_vacuum step.
	vacuumChunkPages = 4096
	// pruneBatch is the rows deleted per transaction.
	pruneBatch = 20000
	// vacuumHook runs after each committed vacuum chunk (tests only).
	vacuumHook func()
)

// maxPasses bounds one PruneOldest call: 0.75^16 leaves 1% of the rows.
const maxPasses = 16

// ErrNoVacuumProgress means incremental_vacuum freed no pages, which happens on a
// database that is not in auto_vacuum=INCREMENTAL mode. Call Convert first.
var ErrNoVacuumProgress = errors.New("sqlcap: incremental_vacuum made no progress (database is not auto_vacuum=INCREMENTAL)")

// Convert upgrades an existing auto_vacuum=NONE database to INCREMENTAL, which
// needs a one-time full VACUUM. Best effort: on error (for example too little free
// disk for the rewrite) it returns the error and the database stays usable, only
// without in-place space reclaim.
func Convert(db *sql.DB) error {
	var mode int
	if err := db.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return err
	}
	if mode == 2 {
		return nil
	}
	if _, err := db.Exec(`PRAGMA auto_vacuum=INCREMENTAL`); err != nil {
		return err
	}
	_, err := db.Exec(`VACUUM`)
	return err
}

// FileBytes is the size of the main database file (0 for an in-memory database).
func FileBytes(path string) int64 {
	if path == "" || path == ":memory:" {
		return 0
	}
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// Vacuum returns every free page to the filesystem, a chunk at a time. Each chunk
// commits, so a deadline keeps what was already returned.
func Vacuum(ctx context.Context, db *sql.DB) error {
	prev := int64(-1)
	for {
		var free int64
		if err := db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
			return err
		}
		if free <= 0 {
			return nil
		}
		// On a file that is not in incremental auto_vacuum mode the pragma frees
		// nothing and the free list never shrinks: stop instead of spinning.
		if prev >= 0 && free >= prev {
			return ErrNoVacuumProgress
		}
		prev = free
		rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, vacuumChunkPages))
		if err != nil {
			return err
		}
		for rows.Next() {
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		// Let the freed tail leave the file now: it is what moves the size.
		_, _ = db.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
		if vacuumHook != nil {
			vacuumHook()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// PruneOldest deletes the oldest rows of table (ordered by the integer column tsCol)
// until the database file at path is within maxBytes, then returns the freed space
// to the filesystem. It returns the rows deleted. table and tsCol are trusted
// identifiers from the caller, never user input.
//
// Each pass deletes the oldest quarter in committed batches. It stops when the file
// is within the limit, the table is empty, or a pass did not shrink the file (a
// blocked checkpoint): it never empties the table chasing a size that is not moving.
func PruneOldest(ctx context.Context, db *sql.DB, path string, maxBytes int64, table, tsCol string) (int64, error) {
	if path == "" || path == ":memory:" || maxBytes <= 0 {
		return 0, nil
	}
	var total int64
	last := int64(-1)
	for pass := 0; pass < maxPasses; pass++ {
		size := FileBytes(path)
		if size <= maxBytes {
			return total, nil
		}
		if last >= 0 && size >= last {
			return total, nil
		}
		last = size
		var cutoff int64
		err := db.QueryRowContext(ctx, fmt.Sprintf(
			`SELECT %[2]s FROM %[1]s ORDER BY %[2]s ASC LIMIT 1 OFFSET (SELECT COUNT(*) FROM %[1]s) / 4`,
			table, tsCol)).Scan(&cutoff)
		if err == sql.ErrNoRows {
			return total, nil
		}
		if err != nil {
			return total, fmt.Errorf("size prune scan %s: %w", table, err)
		}
		// "<=" so a table whose rows share one timestamp still shrinks.
		var n int64
		for {
			res, err := db.ExecContext(ctx, fmt.Sprintf(
				`DELETE FROM %[1]s WHERE rowid IN (SELECT rowid FROM %[1]s WHERE %[2]s <= ? LIMIT ?)`,
				table, tsCol), cutoff, pruneBatch)
			if err != nil {
				return total + n, fmt.Errorf("size prune delete %s (after %d rows): %w", table, n, err)
			}
			k, _ := res.RowsAffected()
			n += k
			if k < int64(pruneBatch) {
				break
			}
		}
		total += n
		if err := Vacuum(ctx, db); err != nil {
			return total, fmt.Errorf("size prune vacuum %s: %w", table, err)
		}
		_, _ = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		if n == 0 {
			return total, nil
		}
	}
	return total, nil
}
