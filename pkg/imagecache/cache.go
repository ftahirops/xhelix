// Package imagecache computes complete bounded executable digests and keeps a
// memory + SQLite-backed cache keyed by path and stable filesystem identity.
package imagecache

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	_ "modernc.org/sqlite"
)

// Image is a record about a binary observed at execve time.
type Image struct {
	Path      string
	Mtime     time.Time
	Size      int64
	Device    int64
	Inode     int64
	ChangeNS  int64
	SHA256    string
	FirstSeen time.Time
	LastSeen  time.Time
	Package   string
	Verified  bool
}

// MaxHashSize caps the per-file hash work to a sane bound.
const MaxHashSize = 256 * 1024 * 1024 // 256 MB

// Cache is the public API.
type Cache struct {
	mu                     sync.RWMutex
	diskMu                 sync.Mutex
	processMu              sync.Mutex
	diskRows               atomic.Int64
	mem                    map[string]*Image
	processImages          map[ProcessIdentity]*processImageHistory
	processBootID          string
	processJournal         bool
	processJournalFailed   bool
	lastPruneBootNS        uint64
	pruneSweeps            uint64 // full idle-binding sweeps run (tests, health)
	processJournalMaxRows  int
	processJournalMaxBytes int
	resourceInventory      *budget.Inventory
	processBudgetRows      int
	processBudgetBytes     int
	db                     *sql.DB
}

// maxMemEntries bounds the in-memory (path|mtime)→Image accelerator. Without a
// cap it grew unbounded on hosts that churn binaries (package upgrades, CI, and
// especially many containers each with their own images) — a real RSS source
// found live on a 28-container box (2026-07-02). The map is a pure accelerator:
// evicting an entry only costs a recompute from the db/disk on the next lookup.
const maxMemEntries = 65536
const maxDiskEntries = 65536

// putMemLocked inserts an entry, evicting a batch when the cache is full.
// Caller must hold c.mu for writing.
func (c *Cache) putMemLocked(key string, img *Image) {
	if len(c.mem) >= maxMemEntries {
		// Drop ~1/8 (random map order) to amortize eviction cost.
		n := maxMemEntries / 8
		for k := range c.mem {
			delete(c.mem, k)
			if n--; n <= 0 {
				break
			}
		}
	}
	c.mem[key] = img
}

// Open opens (or creates) a SQLite-backed image cache with bounded retained
// identity history.
//
// path == ":memory:" works for tests.
func Open(path string) (*Cache, error) {
	return OpenWithInventory(path, nil)
}

// OpenWithInventory opens the cache and charges its durable process-identity
// journal against a shared conservative resource inventory. Other components
// may use the same inventory to enforce a combined estimated-state cap.
func OpenWithInventory(path string, inventory *budget.Inventory) (*Cache, error) {
	if inventory == nil {
		inventory = budget.NewInventory(8)
	}
	if err := registerProcessJournalBudgets(inventory); err != nil {
		return nil, err
	}
	if path == ":memory:" {
		return openForBootWithInventory(path, "", inventory)
	}
	bootID, err := readBootID()
	if err != nil {
		return nil, fmt.Errorf("open imagecache: current boot identity unavailable: %w", err)
	}
	return openForBootWithInventory(path, bootID, inventory)
}

func openForBoot(path, bootID string) (*Cache, error) {
	return openForBootWithInventory(path, bootID, nil)
}

func openForBootWithInventory(path, bootID string, inventory *budget.Inventory) (*Cache, error) {
	if inventory == nil {
		inventory = budget.NewInventory(8)
	}
	if err := registerProcessJournalBudgets(inventory); err != nil {
		return nil, err
	}
	if path != ":memory:" {
		if !validBootID(bootID) {
			return nil, errors.New("open imagecache: valid current boot identity required")
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		path = abs
		if err := prepareDatabasePath(path); err != nil {
			return nil, fmt.Errorf("open imagecache: untrusted database path: %w", err)
		}
	}
	dsn := path
	if path != ":memory:" {
		dsn = "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open imagecache: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS images (
			path        TEXT NOT NULL,
			mtime_ns    INTEGER NOT NULL,
			size        INTEGER,
			sha256      TEXT,
			first_seen  INTEGER,
			last_seen   INTEGER,
			package     TEXT,
			verified    INTEGER,
			PRIMARY KEY (path, mtime_ns)
		);
	`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	// v2 keys cached digests by filesystem object identity as well as path and
	// timestamps. The legacy table remains readable through Lookup for callers
	// that only need historical metadata; Compute never trusts it for identity.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS images_v2 (
		path TEXT NOT NULL, mtime_ns INTEGER NOT NULL, size INTEGER NOT NULL,
		device INTEGER NOT NULL, inode INTEGER NOT NULL, change_ns INTEGER NOT NULL,
		sha256 TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
		package TEXT NOT NULL, verified INTEGER NOT NULL,
		PRIMARY KEY(path, device, inode, change_ns, size, mtime_ns)
	);`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init image identity schema: %w", err)
	}
	// Bound legacy rows left by an older binary. Current Compute does not trust
	// them, but retaining an unlimited obsolete cache would still grow disk use.
	if _, err := db.Exec(`DELETE FROM images WHERE rowid NOT IN (SELECT rowid FROM images ORDER BY COALESCE(last_seen, 0) DESC, rowid DESC LIMIT ?)`, maxDiskEntries); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("bound legacy image cache records: %w", err)
	}
	c := &Cache{db: db, mem: make(map[string]*Image, 256), processImages: make(map[ProcessIdentity]*processImageHistory), processBootID: bootID, processJournal: path != ":memory:", processJournalMaxRows: maxProcessJournalRows, processJournalMaxBytes: maxProcessJournalBytes, resourceInventory: inventory}
	if c.processJournal {
		if err := c.initProcessJournal(); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("init process identity journal: %w", err)
		}
		if err := prepareDatabasePath(path); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("verify imagecache database trust: %w", err)
		}
	}
	if err := c.refreshDiskRows(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("count image cache records: %w", err)
	}
	if c.diskRows.Load() > maxDiskEntries {
		if err := c.pruneDisk(); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("bound image cache records: %w", err)
		}
	}
	return c, nil
}

func registerProcessJournalBudgets(inventory *budget.Inventory) error {
	for _, registration := range []struct {
		name, unit string
		limit      uint64
	}{
		{budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes},
		{processJournalRowsResource, "rows", maxProcessJournalRows},
		{processJournalBytesResource, "estimated_bytes", maxProcessJournalBytes},
	} {
		var err error
		if registration.name == budget.EngineEstimatedBytesResource {
			err = inventory.RegisterCeiling(registration.name, registration.unit, registration.limit)
		} else {
			err = inventory.Register(registration.name, registration.unit, registration.limit)
		}
		if err != nil {
			return fmt.Errorf("open imagecache: register %s: %w", registration.name, err)
		}
	}
	return nil
}

// Close releases the database handle.
func (c *Cache) Close() error { return c.db.Close() }

// Lookup returns a cached entry, if any, for (path, mtime).
func (c *Cache) Lookup(path string, mtime time.Time) (*Image, bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || !st.ModTime().Equal(mtime) {
		return nil, false
	}
	device, inode, changeNS, err := fileIdentity(st)
	if err != nil {
		return nil, false
	}
	return c.lookupIdentity(path, mtime, st.Size(), device, inode, changeNS)
}

// diskRefreshInterval bounds how stale a recorded image's last_seen may get
// before Compute rewrites its row. A variable so tests can force a rewrite.
var diskRefreshInterval = time.Hour

// Compute hashes the complete file when it is within MaxHashSize, verifies
// the object stayed stable during hashing, and inserts a fresh entry. It does
// not reuse a cached digest: filesystem timestamp/change tokens can be
// unchanged across in-place writes on some filesystems and virtualization
// layers, so cache identity alone cannot prove content freshness.
func (c *Cache) Compute(ctx context.Context, path string) (*Image, error) {
	if ctx == nil {
		return nil, errors.New("imagecache: context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("imagecache: path is a directory")
	}
	if st.Size() > MaxHashSize {
		return nil, fmt.Errorf("imagecache: executable size %d exceeds complete-hash limit %d", st.Size(), MaxHashSize)
	}
	device, inode, changeNS, err := fileIdentity(st)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, st.Size()+1)}); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	deviceAfter, inodeAfter, changeAfter, err := fileIdentity(after)
	if err != nil {
		return nil, err
	}
	pathAfter, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(st, pathAfter) || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) || device != deviceAfter || inode != inodeAfter || changeNS != changeAfter {
		return nil, errors.New("imagecache: executable changed while hashing")
	}
	img := &Image{
		Path:      path,
		Mtime:     st.ModTime(),
		Size:      st.Size(),
		Device:    device,
		Inode:     inode,
		ChangeNS:  changeNS,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		FirstSeen: time.Now().UTC(),
		LastSeen:  time.Now().UTC(),
		Verified:  true,
	}

	// The digest above was computed from the file's bytes on THIS call; that is
	// the security property and it is never skipped. What can be skipped is the
	// durable cache-row write: if this exact object identity is already
	// recorded with this exact digest, rewriting the row changes nothing but
	// costs a synchronous commit (an fsync) on the caller, which is the
	// dispatch goroutine. On a busy host that was ~84 blocking writes a second
	// and the main cause of dropped process events (live profile 2026-12-01).
	// The row's last_seen is still refreshed, at most once per
	// diskRefreshInterval, so pruning by last_seen keeps active images.
	key := imageKey(path, img.Mtime, img.Size, img.Device, img.Inode, img.ChangeNS)
	c.mu.RLock()
	prev := c.mem[key]
	c.mu.RUnlock()
	if prev != nil && prev.Verified && prev.SHA256 == img.SHA256 {
		img.FirstSeen, img.Package = prev.FirstSeen, prev.Package
		if img.LastSeen.Sub(prev.LastSeen) < diskRefreshInterval {
			img.LastSeen = prev.LastSeen
			return img, nil
		}
	}

	c.diskMu.Lock()
	var existingRecord int
	existsErr := c.db.QueryRowContext(ctx, `SELECT 1 FROM images_v2 WHERE path=? AND mtime_ns=? AND size=? AND device=? AND inode=? AND change_ns=?`, img.Path, img.Mtime.UnixNano(), img.Size, img.Device, img.Inode, img.ChangeNS).Scan(&existingRecord)
	newRecord := errors.Is(existsErr, sql.ErrNoRows)
	if existsErr != nil && !newRecord {
		c.diskMu.Unlock()
		return nil, fmt.Errorf("lookup image cache identity: %w", existsErr)
	}
	if _, err := c.db.ExecContext(ctx, `
		INSERT OR REPLACE INTO images_v2
		  (path, mtime_ns, size, device, inode, change_ns, sha256, first_seen, last_seen, package, verified)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, img.Path, img.Mtime.UnixNano(), img.Size, img.Device, img.Inode, img.ChangeNS, img.SHA256,
		img.FirstSeen.UnixNano(), img.LastSeen.UnixNano(), img.Package,
		boolToInt(img.Verified)); err != nil {
		c.diskMu.Unlock()
		return nil, fmt.Errorf("insert image: %w", err)
	}
	if newRecord && c.diskRows.Add(1) > maxDiskEntries {
		if err := c.pruneDiskLocked(maxDiskEntries); err != nil {
			c.diskMu.Unlock()
			return nil, fmt.Errorf("prune image cache: %w", err)
		}
	}
	c.diskMu.Unlock()

	c.mu.Lock()
	c.putMemLocked(key, img)
	c.mu.Unlock()
	return img, nil
}

func (c *Cache) refreshDiskRows() error {
	var rows int64
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM images_v2`).Scan(&rows); err != nil {
		return err
	}
	c.diskRows.Store(rows)
	return nil
}

func (c *Cache) pruneDisk() error {
	c.diskMu.Lock()
	defer c.diskMu.Unlock()
	return c.pruneDiskLocked(maxDiskEntries)
}

func (c *Cache) pruneDiskLocked(limit int64) error {
	if limit < 1 {
		return errors.New("imagecache: positive disk record limit required")
	}
	if _, err := c.db.Exec(`DELETE FROM images_v2 WHERE rowid NOT IN (SELECT rowid FROM images_v2 ORDER BY last_seen DESC, rowid DESC LIMIT ?)`, limit); err != nil {
		return err
	}
	return c.refreshDiskRows()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func imageKey(path string, mtime time.Time, size, device, inode, changeNS int64) string {
	return fmt.Sprintf("%s|%s|%d|%d|%d|%d", path, mtime.UTC().Format(time.RFC3339Nano), size, device, inode, changeNS)
}

func fileIdentity(info os.FileInfo) (int64, int64, int64, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, 0, errors.New("imagecache: filesystem identity unavailable")
	}
	return int64(st.Dev), int64(st.Ino), st.Ctim.Sec*int64(time.Second) + st.Ctim.Nsec, nil
}

func (c *Cache) lookupIdentity(path string, mtime time.Time, size, device, inode, changeNS int64) (*Image, bool) {
	key := imageKey(path, mtime, size, device, inode, changeNS)
	c.mu.RLock()
	if img, ok := c.mem[key]; ok && img.Verified {
		c.mu.RUnlock()
		return img, true
	}
	c.mu.RUnlock()
	var img Image
	var mt, first, last int64
	var verified int
	err := c.db.QueryRow(`SELECT path, mtime_ns, size, device, inode, change_ns, sha256, first_seen, last_seen, package, verified FROM images_v2 WHERE path=? AND mtime_ns=? AND size=? AND device=? AND inode=? AND change_ns=?`, path, mtime.UnixNano(), size, device, inode, changeNS).Scan(&img.Path, &mt, &img.Size, &img.Device, &img.Inode, &img.ChangeNS, &img.SHA256, &first, &last, &img.Package, &verified)
	if err != nil || verified != 1 || len(img.SHA256) != 64 {
		return nil, false
	}
	img.Mtime, img.FirstSeen, img.LastSeen = time.Unix(0, mt), time.Unix(0, first), time.Unix(0, last)
	img.Verified = true
	c.mu.Lock()
	c.putMemLocked(key, &img)
	c.mu.Unlock()
	return &img, true
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
