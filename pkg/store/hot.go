// Package store implements the hot, warm, and cold persistence
// tiers for events.
//
// In Phase 0 only the hot tier exists, backed by SQLite (modernc.org
// pure-Go driver, no CGo). Warm/cold tiers land in later phases.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/xhelix/xhelix/pkg/model"
)

// HotStore is a 24-hour ring of recent events on local disk.
type HotStore struct {
	db   *sql.DB
	path string

	// Async write-behind path (opt-in via StartWriter). When enabled, the
	// hot-path caller uses Submit — a non-blocking enqueue — instead of the
	// synchronous Insert, so a SQLite stall can never block the single pipeline
	// dispatch goroutine (which would back-pressure sensors into event drops).
	// The hot store is a recent-events query cache; the cold store and forensic
	// chain are the durable paths, so dropping under sustained write pressure is
	// acceptable here. On overflow we drop OLDEST (keep the most recent events,
	// which is what dashboards and RCA query), mirroring the coldstore queue.
	writeMu    sync.Mutex
	writeQ     []model.Event
	writeCap   int
	writerOn   atomic.Bool
	wake       chan struct{} // buffered(1): nudge the writer to drain early
	writeDone  chan struct{}
	submitted  atomic.Uint64
	written    atomic.Uint64
	dropped    atomic.Uint64
	stopping   bool // guarded by writeMu; never reopened after cancellation/shutdown
	syncWrites sync.WaitGroup
	closeOnce  sync.Once
	closeDone  chan struct{}
	closeErr   error
	writerErr  error // writer-owned; read only after writeDone
}

// OpenHot opens (or creates) the SQLite-backed hot store at path.
//
// path may be ":memory:" for tests.
func OpenHot(path string) (*HotStore, error) {
	dsn := path
	if path != ":memory:" {
		// journal_size_limit caps the WAL file: after each checkpoint
		// SQLite truncates it back to 64 MiB instead of leaving it at
		// the high-water-mark forever (a burst once grew hot.db-wal to
		// 3.5 GiB on disk while holding only ~573 live frames —
		// 2026-06-18). busy_timeout makes writers (esp. the retention
		// Prune) wait for the lock instead of failing instantly with
		// SQLITE_BUSY ("hot prune (time) failed ... database is locked"),
		// which had stalled retention and let the table grow unbounded.
		// Matches the coldstore DSN.
		// auto_vacuum(incremental): freed pages (from retention DELETEs)
		// go to a freelist that PRAGMA incremental_vacuum reclaims in
		// place — no full-rewrite VACUUM, which took an exclusive lock
		// for tens of seconds and dropped concurrent inserts with
		// SQLITE_BUSY (2026-06-18). NOTE: this only takes effect on a
		// fresh DB; an existing auto_vacuum=NONE file must be converted
		// once with `PRAGMA auto_vacuum=INCREMENTAL; VACUUM;`.
		dsn = "file:" + path + "?_pragma=journal_mode(WAL)" +
			"&_pragma=synchronous(NORMAL)" +
			"&_pragma=busy_timeout(5000)" +
			"&_pragma=journal_size_limit(67108864)" +
			"&_pragma=auto_vacuum(incremental)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open hot store: %w", err)
	}
	if path != ":memory:" {
		// One-time conversion of a legacy auto_vacuum=NONE file to
		// INCREMENTAL, so PruneBySize's incremental_vacuum actually reclaims
		// disk. The DSN pragma above only affects freshly-created DBs; a
		// daemon upgraded in place would otherwise never shrink hot.db.
		convertToIncrementalVacuum(db)
	}
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return &HotStore{db: db, path: path, closeDone: make(chan struct{})}, nil
}

// convertToIncrementalVacuum upgrades a legacy auto_vacuum=NONE database to
// INCREMENTAL (mode 2). auto_vacuum can only be changed by setting the pragma
// and then running a full VACUUM; on a fresh DB the DSN pragma already did
// this, so we only pay the (expensive, one-time) VACUUM when the file predates
// the pragma. Best-effort: on error (e.g. insufficient free disk for the
// rewrite) we log and continue — retention DROP/DELETE still work, only the
// in-place page reclaim is unavailable until the conversion succeeds.
func convertToIncrementalVacuum(db *sql.DB) {
	var mode int
	if err := db.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return
	}
	if mode == 2 { // already INCREMENTAL
		return
	}
	if _, err := db.Exec(`PRAGMA auto_vacuum=INCREMENTAL`); err != nil {
		return
	}
	if _, err := db.Exec(`VACUUM`); err != nil {
		return
	}
}

// Close seals admission, drains the async writer, and releases the database.
// Concurrent callers all wait for completion and receive the same result.
func (h *HotStore) Close() error {
	return h.Shutdown(context.Background())
}

// Shutdown seals Submit admission, drains accepted work, then closes the DB.
// ctx bounds this caller's wait, not the drain: a timed-out shutdown continues
// in the background. Later Shutdown/Close calls wait for the same completion.
// The owner must stop other direct DB users (Insert, queries, pruning) first.
func (h *HotStore) Shutdown(ctx context.Context) error {
	h.closeOnce.Do(func() {
		h.writeMu.Lock()
		h.stopping = true
		done := h.writeDone
		h.nudge()
		h.writeMu.Unlock()
		go func() {
			if done != nil {
				<-done
			}
			h.syncWrites.Wait()
			h.closeErr = errors.Join(h.writerErr, h.db.Close())
			close(h.closeDone)
		}()
	})
	select {
	case <-h.closeDone:
		return h.closeErr
	default:
	}
	select {
	case <-h.closeDone:
		return h.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Insert appends an event to the store. Older events are pruned by
// Prune(); we don't auto-prune on every insert to keep writes cheap.
func (h *HotStore) Insert(ctx context.Context, e model.Event) error {
	tagJSON, _ := json.Marshal(e.Tags)
	_, err := h.db.ExecContext(ctx, `
		INSERT INTO events (id, ts, sensor, severity, host, pid, comm, image, rule, tags, chain_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		e.ID.String(), e.Time.UnixNano(), e.Sensor, e.Severity.String(),
		e.Host, e.PID, e.Comm, e.Image, e.Rule, string(tagJSON), chainIDColumn(e),
	)
	if err != nil {
		return fmt.Errorf("insert event: %w", err)
	}
	return nil
}

// Count returns the total number of events currently stored.
func (h *HotStore) Count(ctx context.Context) (int64, error) {
	var n int64
	err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&n)
	return n, err
}

// Prune deletes events older than the given UNIX-nanosecond cutoff.
// Returns the number of rows deleted.
func (h *HotStore) Prune(ctx context.Context, cutoffNs int64) (int64, error) {
	// Bounded batches, each its own transaction: one DELETE over a multi-GB
	// table outlived its 60 s context ("prune: context deadline exceeded"),
	// was rolled back and restarted every minute, so retention never ran and
	// the size prune behind it never got its turn (VM flood, 2026-12-27:
	// hot.db 3.05 GiB against a 2 GiB limit). A deadline now keeps the
	// batches already committed.
	var n int64
	for {
		res, err := h.db.ExecContext(ctx, `DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE ts < ? LIMIT ?)`, cutoffNs, sizePruneBatch)
		if err != nil {
			return n, fmt.Errorf("prune (after %d rows): %w", n, err)
		}
		k, _ := res.RowsAffected()
		n += k
		if sizePruneHook != nil {
			sizePruneHook()
		}
		if k < int64(sizePruneBatch) {
			return n, nil
		}
	}
}

// RecentByPID returns events for a given pid, newest first, up to
// limit rows. Used by the TUI history view.
func (h *HotStore) RecentByPID(ctx context.Context, pid uint32, limit int) ([]model.Event, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := h.db.QueryContext(ctx, `
		SELECT id, ts, sensor, severity, pid, comm, image, rule, tags
		FROM events WHERE pid = ? ORDER BY ts DESC LIMIT ?`, pid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var idS, sev, tagsS string
		var nsTs int64
		if err := rows.Scan(&idS, &nsTs, &e.Sensor, &sev, &e.PID, &e.Comm, &e.Image, &e.Rule, &tagsS); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(tagsS), &e.Tags)
		_ = idS
		_ = sev
		out = append(out, e)
	}
	return out, rows.Err()
}

// chainIDColumn is the indexed copy of the SP-2 chain_id tag. Unrooted events
// carry no chain_id and are stored as NULL, so the partial index stays small
// and a chain query can never return the host's unrooted background.
func chainIDColumn(e model.Event) any {
	if id := e.Tags["chain_id"]; id != "" {
		return id
	}
	return nil
}

// RecentByChain returns events stamped with chainID, newest first, up to
// limit rows, via the events_chain_ts partial index. Rows written before the
// v2 schema (no chain_id column value) are not returned; they age out under
// normal retention. An empty chainID returns nothing.
func (h *HotStore) RecentByChain(ctx context.Context, chainID string, limit int) ([]model.Event, error) {
	if chainID == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := h.db.QueryContext(ctx, `
		SELECT id, ts, sensor, severity, pid, comm, image, rule, tags
		FROM events WHERE chain_id = ? ORDER BY ts DESC LIMIT ?`, chainID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var idS, sev, tagsS string
		var nsTs int64
		if err := rows.Scan(&idS, &nsTs, &e.Sensor, &sev, &e.PID, &e.Comm, &e.Image, &e.Rule, &tagsS); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(tagsS), &e.Tags)
		e.Time = time.Unix(0, nsTs).UTC()
		if parsed, ok := model.ParseSeverity(sev); ok {
			e.Severity = parsed
		}
		_ = idS
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecentBySensor returns events for a given sensor name, newest first.
// Used by the TUI DNS view (sensor="dnsresolver" or similar).
func (h *HotStore) RecentBySensor(ctx context.Context, sensor string, limit int) ([]model.Event, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := h.db.QueryContext(ctx, `
		SELECT id, ts, sensor, severity, pid, comm, image, rule, tags
		FROM events WHERE sensor = ? ORDER BY ts DESC LIMIT ?`, sensor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var idS, sev, tagsS string
		var nsTs int64
		if err := rows.Scan(&idS, &nsTs, &e.Sensor, &sev, &e.PID, &e.Comm, &e.Image, &e.Rule, &tagsS); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(tagsS), &e.Tags)
		_ = idS
		_ = sev
		out = append(out, e)
	}
	return out, rows.Err()
}

// FileSize returns the on-disk size of the SQLite database file in
// bytes. Returns 0 with no error for the :memory: backend.
func (h *HotStore) FileSize() (int64, error) {
	if h.path == "" || h.path == ":memory:" {
		return 0, nil
	}
	st, err := os.Stat(h.path)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// PruneBySize enforces a maximum on-disk byte cap. When the file is
// over maxBytes, deletes the oldest 25% of events and runs VACUUM to
// reclaim space (SQLite does not return pages to the filesystem
// without VACUUM). Returns the number of rows deleted.
//
// The 25% chunk avoids running VACUUM on every tick under steady-state
// pressure — once we're back under the cap, we stay under it for a
// while before needing to prune again.
//
// Empty path / :memory: backend → no-op.
func (h *HotStore) PruneBySize(ctx context.Context, maxBytes int64) (int64, error) {
	if h.path == "" || h.path == ":memory:" || maxBytes <= 0 {
		return 0, nil
	}
	// One pass deletes the oldest quarter of the rows. A single pass per
	// tick only bounded the file at about four ticks of inflow, not at
	// maxBytes: on vps1 hot.db sat at 4.8 GB against a 2 GB limit
	// (2026-12-01). Repeat until the file is within the limit.
	var total int64
	last := int64(-1)
	for pass := 0; pass < maxSizePrunePasses; pass++ {
		n, done, err := h.pruneOldestQuarter(ctx, maxBytes)
		total += n
		if err != nil || done {
			return total, err
		}
		// Never keep deleting rows if deleting does not shrink the file
		// (e.g. the checkpoint is blocked by a long reader): that would
		// empty the store without freeing any space.
		size, err := h.FileSize()
		if err != nil {
			return total, err
		}
		if last >= 0 && size >= last {
			return total, nil
		}
		last = size
	}
	return total, nil
}

// incrementalVacuum returns every free page to the filesystem. The pragma
// frees ONE page per step, so it must be stepped to completion: running it
// with Exec stepped once and freed a single page, which is why hot.db (and
// the old cold.db) never shrank after a prune (measured 2026-12-01: Exec
// freed 1 of 577 free pages; stepping to completion freed all of them).
func incrementalVacuum(ctx context.Context, db *sql.DB) error {
	// Bounded chunks: a single PRAGMA over hundreds of thousands of free pages
	// outlived the caller's deadline and was rolled back, freeing nothing.
	// Each chunk commits, so a deadline keeps the pages already returned.
	for {
		var free int64
		if err := db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
			return err
		}
		if free <= 0 {
			return nil
		}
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
		// Let the freed tail leave the file now, not only when the caller
		// finishes: it is what actually moves the size.
		_, _ = db.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
		if vacuumHook != nil {
			vacuumHook()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// vacuumChunkPages is the free pages returned per incremental_vacuum step.
var (
	vacuumChunkPages = 4096
	vacuumHook       func() // tests only: runs after each committed chunk
)

// sizePruneBatch is the rows deleted per transaction by the size prune;
// sizePruneHook runs after each batch (tests only).
var (
	sizePruneBatch = 20000
	sizePruneHook  func()
)

// maxSizePrunePasses bounds one PruneBySize call: 0.75^16 leaves 1% of rows.
const maxSizePrunePasses = 16

// pruneOldestQuarter deletes the oldest 25% of events if the file is over
// maxBytes and returns the space to the filesystem. done reports that the
// file is within the limit (or that nothing more can be deleted).
func (h *HotStore) pruneOldestQuarter(ctx context.Context, maxBytes int64) (deleted int64, done bool, err error) {
	size, err := h.FileSize()
	if err != nil {
		return 0, true, err
	}
	if size <= maxBytes {
		return 0, true, nil
	}
	// Pick the 25th-percentile timestamp; delete everything below it.
	var cutoff int64
	row := h.db.QueryRowContext(ctx, `
		SELECT ts FROM events ORDER BY ts ASC
		LIMIT 1 OFFSET (SELECT COUNT(*) FROM events) / 4
	`)
	if err := row.Scan(&cutoff); err != nil {
		// Probably an empty table; nothing to do.
		if err == sql.ErrNoRows {
			return 0, true, nil
		}
		return 0, true, fmt.Errorf("size prune scan: %w", err)
	}
	// "<=" so a table whose rows share one timestamp still shrinks.
	// Delete in bounded batches, each its own transaction: one statement over
	// a quarter of a multi-GB table outlived its context, was rolled back, and
	// restarted every minute without ever freeing space.
	var n int64
	for {
		res, err := h.db.ExecContext(ctx, `DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE ts <= ? LIMIT ?)`, cutoff, sizePruneBatch)
		if err != nil {
			// Batches already committed stay deleted; report them with the error.
			return n, true, fmt.Errorf("size prune delete (after %d rows): %w", n, err)
		}
		k, _ := res.RowsAffected()
		n += k
		if sizePruneHook != nil {
			sizePruneHook()
		}
		if k < int64(sizePruneBatch) {
			break
		}
	}
	// Reclaim the pages the DELETE just freed. With auto_vacuum=
	// INCREMENTAL these sit on a freelist; incremental_vacuum moves them
	// to the end and truncates the file IN PLACE — no full rewrite, so
	// it holds the write lock only briefly instead of the tens-of-seconds
	// exclusive lock a full VACUUM took (which timed out and dropped
	// concurrent inserts, 2026-06-18). On a DB still in auto_vacuum=NONE
	// (pre-conversion) this is a cheap no-op rather than an error.
	if err := incrementalVacuum(ctx, h.db); err != nil {
		return n, true, fmt.Errorf("size prune incremental_vacuum: %w", err)
	}
	// In WAL mode the main file only shrinks once the freed pages are
	// checkpointed. Without this the file size never moved after a prune
	// (hot.db stayed at 4.8 GB on vps1). TRUNCATE also resets the WAL.
	// Best effort: a busy reader can make it a partial checkpoint.
	_, _ = h.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return n, n == 0, nil
}

// PruneStats is the result of a combined Prune + PruneBySize cycle.
type PruneStats struct {
	ByTimeRows int64
	BySizeRows int64
	FileBytes  int64
}

// schemaMigration is one forward-only schema step. addColumns are applied
// only when PRAGMA table_info shows the column absent (ALTER TABLE ADD
// COLUMN is not idempotent); sql must be idempotent DDL (IF NOT EXISTS).
type schemaMigration struct {
	addColumns []schemaColumn
	sql        string
}

type schemaColumn struct{ table, column, decl string }

// schemaMigrations is the ordered list of forward-only schema migrations.
// Element i moves the database from user_version i to user_version i+1. The
// current schema version is len(schemaMigrations).
//
// RULES: append only. Never edit, delete, or reorder an existing entry — a
// deployed daemon may already have applied it. A new column/index/table is a
// new element. Every step must be re-runnable: existing databases
// (pre-migration, user_version=0) safely re-run v1 because its DDL uses
// IF NOT EXISTS, and a column that already exists is skipped.
var schemaMigrations = []schemaMigration{
	// v0 -> v1: initial events table + query indexes.
	{sql: `CREATE TABLE IF NOT EXISTS events (
		id        TEXT PRIMARY KEY,
		ts        INTEGER NOT NULL,
		sensor    TEXT NOT NULL,
		severity  TEXT NOT NULL,
		host      TEXT,
		pid       INTEGER,
		comm      TEXT,
		image     TEXT,
		rule      TEXT,
		tags      TEXT
	);
	CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
	CREATE INDEX IF NOT EXISTS events_sensor_ts ON events(sensor, ts);
	CREATE INDEX IF NOT EXISTS events_pid_ts ON events(pid, ts);`},
	// v1 -> v2: indexed SP-2 workflow chain lookup. Additive only: a nullable
	// column (O(1) ALTER in SQLite) plus a PARTIAL index over non-NULL values.
	// Existing rows are not backfilled (they stay NULL and age out). Building
	// the index scans the existing table once at first open.
	{
		addColumns: []schemaColumn{{table: "events", column: "chain_id", decl: "TEXT"}},
		sql:        `CREATE INDEX IF NOT EXISTS events_chain_ts ON events(chain_id, ts) WHERE chain_id IS NOT NULL;`,
	},
}

// schemaLockWait bounds how long an opener waits for another opener's
// in-progress migration (e.g. a long index build) before giving up.
const schemaLockWait = 2 * time.Minute

// initSchema brings the database up to the current schema version by applying
// every migration newer than the stored PRAGMA user_version, in order. It is
// idempotent (a fully-migrated DB does nothing) and safe against a concurrent
// opener: each step runs in its own BEGIN IMMEDIATE transaction on one pinned
// connection, re-reads user_version under the write lock, skips columns that
// already exist, and ROLLBACKs explicitly on any error so the pooled
// connection never keeps an open transaction (and its write lock).
func initSchema(db *sql.DB) error {
	ctx := context.Background()
	for {
		var v int
		if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		if v >= len(schemaMigrations) {
			return nil
		}
		if err := applySchemaMigration(ctx, db, v); err != nil {
			return err
		}
	}
}

// applySchemaMigration applies step from→from+1, or nothing if another opener
// already moved user_version past from (the caller re-reads and continues).
func applySchemaMigration(ctx context.Context, db *sql.DB, from int) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("schema migration v%d: conn: %w", from, err)
	}
	defer conn.Close()
	if err := beginImmediate(ctx, conn); err != nil {
		return fmt.Errorf("schema migration v%d->v%d: begin: %w", from, from+1, err)
	}
	committed := false
	defer func() {
		if !committed {
			if _, rbErr := conn.ExecContext(ctx, `ROLLBACK`); rbErr != nil && err != nil {
				err = fmt.Errorf("%w (rollback: %v)", err, rbErr)
			}
		}
	}()
	var cur int
	if err := conn.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&cur); err != nil {
		return fmt.Errorf("schema migration v%d: re-read version: %w", from, err)
	}
	if cur != from {
		return nil // a concurrent opener migrated first
	}
	m := schemaMigrations[from]
	for _, c := range m.addColumns {
		has, err := columnExists(ctx, conn, c.table, c.column)
		if err != nil {
			return fmt.Errorf("schema migration v%d->v%d: inspect %s: %w", from, from+1, c.table, err)
		}
		if has {
			continue
		}
		// Identifiers come from the static schemaMigrations table only.
		if _, err := conn.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, c.table, c.column, c.decl)); err != nil {
			return fmt.Errorf("schema migration v%d->v%d: add column %s.%s: %w", from, from+1, c.table, c.column, err)
		}
	}
	start := time.Now()
	if m.sql != "" {
		if _, err := conn.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("apply schema migration v%d->v%d: %w", from, from+1, err)
		}
	}
	ddl := time.Since(start)
	// user_version cannot be parameterized; from+1 is an int we fully control.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, from+1)); err != nil {
		return fmt.Errorf("stamp schema version %d: %w", from+1, err)
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("schema migration v%d->v%d: commit: %w", from, from+1, err)
	}
	committed = true
	slog.Info("hot store schema migrated", "from", from, "to", from+1, "ddl_index_build", ddl.Round(time.Millisecond).String())
	return nil
}

// beginImmediate takes the write lock, retrying SQLITE_BUSY until
// schemaLockWait so an opener racing a long migration (index build longer
// than busy_timeout) waits instead of failing.
func beginImmediate(ctx context.Context, conn *sql.Conn) error {
	deadline := time.Now().Add(schemaLockWait)
	for {
		_, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`)
		if err == nil || !isSQLiteBusy(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func isSQLiteBusy(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

func columnExists(ctx context.Context, conn *sql.Conn, table, column string) (bool, error) {
	rows, err := conn.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}
