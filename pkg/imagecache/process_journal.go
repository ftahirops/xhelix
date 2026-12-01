package imagecache

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	processJournalVersion       = 1
	maxProcessJournalRows       = 65536
	maxProcessJournalBytes      = 16 * 1024 * 1024
	processJournalRowsResource  = "imagecache.process_journal.rows"
	processJournalBytesResource = "imagecache.process_journal.estimated_bytes"
)

var errProcessJournalCapacity = errors.New("imagecache: process journal capacity exceeded")

type processJournalRow struct {
	id         ProcessIdentity
	execBootNS uint64
	image      ProcessExecutable
	checksum   string
}

func readBootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if !validBootID(id) {
		return "", errors.New("invalid kernel boot ID")
	}
	return id, nil
}

func validBootID(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsAny(id, "\x00\r\n")
}

// prepareDatabasePath ensures the SQLite file cannot be supplied through a
// symlink or an untrusted writable parent, and creates/restricts the DB file
// before SQLite opens it. FULL sync is enforced through the DSN on every connection.
func prepareDatabasePath(path string) error {
	if path == "" || path == ":memory:" {
		return errors.New("database path required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	parent, err := os.Stat(filepath.Dir(abs))
	if err != nil {
		return err
	}
	if !parent.IsDir() || parent.Mode().Perm()&0o022 != 0 {
		return errors.New("database parent must be a non-group/world-writable directory")
	}
	if sys, ok := parent.Sys().(*syscall.Stat_t); ok && sys.Uid != uint32(os.Geteuid()) {
		return errors.New("database parent is owned by another user")
	}
	if st, err := os.Lstat(abs); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("database must be a regular non-symlink file")
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != uint32(os.Geteuid()) {
			return errors.New("database is owned by another user")
		}
		if err := os.Chmod(abs, 0o600); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		f, createErr := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if createErr != nil {
			return createErr
		}
		if closeErr := f.Close(); closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func (c *Cache) initProcessJournal() error {
	var journalExisted, metaExisted int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='process_journal'`).Scan(&journalExisted); err != nil {
		return err
	}
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='process_journal_meta'`).Scan(&metaExisted); err != nil {
		return err
	}
	if journalExisted != 0 && metaExisted == 0 {
		return errors.New("journal table exists without version metadata")
	}
	if journalExisted == 0 && metaExisted != 0 {
		return errors.New("journal version metadata exists without journal table")
	}
	var integrity string
	if err := c.db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return fmt.Errorf("SQLite integrity check failed: %s", integrity)
	}
	if _, err := c.db.Exec(`CREATE TABLE IF NOT EXISTS process_journal_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)`); err != nil {
		return err
	}
	if _, err := c.db.Exec(`CREATE TABLE IF NOT EXISTS process_journal (
		boot_id TEXT NOT NULL, pid INTEGER NOT NULL, start_ns TEXT NOT NULL,
		cgroup_id TEXT NOT NULL, exec_ns TEXT NOT NULL, path TEXT NOT NULL,
		sha256 TEXT NOT NULL, device INTEGER NOT NULL, inode INTEGER NOT NULL,
		size INTEGER NOT NULL, change_ns INTEGER NOT NULL, checksum TEXT NOT NULL,
		PRIMARY KEY(boot_id, pid, start_ns, cgroup_id, exec_ns)
	)`); err != nil {
		return err
	}
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	err = tx.QueryRow(`SELECT version FROM process_journal_meta WHERE id=1`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		if journalExisted != 0 || metaExisted != 0 {
			return errors.New("journal version metadata row missing")
		}
		if _, err = tx.Exec(`INSERT INTO process_journal_meta(id, version) VALUES(1, ?)`, processJournalVersion); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("read journal version: %w", err)
	} else if version != processJournalVersion {
		return fmt.Errorf("unsupported process journal version %d", version)
	}
	var metaRows int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM process_journal_meta`).Scan(&metaRows); err != nil {
		return err
	}
	if metaRows != 1 {
		return fmt.Errorf("invalid journal version metadata row count %d", metaRows)
	}
	if _, err := tx.Exec(`DELETE FROM process_journal WHERE boot_id <> ?`, c.processBootID); err != nil {
		return err
	}
	var count, byteCount int
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(length(boot_id)+length(start_ns)+length(cgroup_id)+length(exec_ns)+length(path)+length(sha256)+length(checksum)+160),0) FROM process_journal`).Scan(&count, &byteCount); err != nil {
		return err
	}
	if count > c.processJournalMaxRows || byteCount > c.processJournalMaxBytes {
		return fmt.Errorf("journal limits exceeded on startup: rows=%d bytes=%d", count, byteCount)
	}
	rows, err := tx.Query(`SELECT boot_id,pid,start_ns,cgroup_id,exec_ns,path,sha256,device,inode,size,change_ns,checksum FROM process_journal WHERE boot_id=?`, c.processBootID)
	if err != nil {
		return err
	}
	loaded := make(map[ProcessIdentity][]ProcessExecutable)
	for rows.Next() {
		var r processJournalRow
		var pid int64
		var start, cg, exec string
		if err := rows.Scan(&r.id.BootID, &pid, &start, &cg, &exec, &r.image.Path, &r.image.SHA256, &r.image.Device, &r.image.Inode, &r.image.Size, &r.image.ChangeNS, &r.checksum); err != nil {
			rows.Close()
			return err
		}
		var convErr error
		r.id.PID, convErr = positiveUint32(pid)
		if convErr == nil {
			r.id.StartBootNS, convErr = strconv.ParseUint(start, 10, 64)
		}
		if convErr == nil {
			r.id.CGroupID, convErr = strconv.ParseUint(cg, 10, 64)
		}
		if convErr == nil {
			r.execBootNS, convErr = strconv.ParseUint(exec, 10, 64)
		}
		if convErr != nil {
			rows.Close()
			return fmt.Errorf("invalid process journal identity: %w", convErr)
		}
		r.image.ExecBootNS = r.execBootNS
		if err := validateJournalRow(r); err != nil {
			rows.Close()
			return err
		}
		loaded[r.id] = append(loaded[r.id], r.image)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for id, entries := range loaded {
		if len(entries) > maxProcessExecutions {
			return fmt.Errorf("process journal history cap exceeded for PID %d", id.PID)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].ExecBootNS < entries[j].ExecBootNS })
		h := &processImageHistory{entries: entries}
		for _, e := range entries {
			if e.ExecBootNS > h.lastSeenBootNS {
				h.lastSeenBootNS = e.ExecBootNS
			}
		}
		c.processImages[id] = h
	}
	undoBudget, err := c.adjustProcessJournalBudget(count, byteCount)
	if err != nil {
		return fmt.Errorf("reserve process journal inventory: %w", err)
	}
	if err := tx.Commit(); err != nil {
		if rollbackErr := undoBudget(); rollbackErr != nil {
			return fmt.Errorf("commit process journal and rollback inventory: commit: %v; rollback: %w", err, rollbackErr)
		}
		return err
	}
	c.processBudgetRows, c.processBudgetBytes = count, byteCount
	return nil
}

func journalBudgetAmounts(rows, bytes int) map[string]uint64 {
	amounts := make(map[string]uint64, 3)
	if rows > 0 {
		amounts[processJournalRowsResource] = uint64(rows)
	}
	if bytes > 0 {
		amounts[processJournalBytesResource] = uint64(bytes)
		// Account both the durable row and its decoded process-history copy
		// in the aggregate resident-state estimate.
		amounts[budget.EngineEstimatedBytesResource] = uint64(bytes) * 2
	}
	return amounts
}

// adjustProcessJournalBudget reserves this cache's new durable journal totals
// against both its component limit and the shared engine estimate. It returns
// a compensation closure for a later failed SQLite commit.
func (c *Cache) adjustProcessJournalBudget(rows, bytes int) (func() error, error) {
	if c.resourceInventory == nil || rows < 0 || bytes < 0 {
		return nil, errors.New("process journal inventory unavailable or invalid")
	}
	oldAmounts := journalBudgetAmounts(c.processBudgetRows, c.processBudgetBytes)
	newAmounts := journalBudgetAmounts(rows, bytes)
	if len(oldAmounts) == 0 && len(newAmounts) == 0 {
		return func() error { return nil }, nil
	}
	if err := c.resourceInventory.Adjust(oldAmounts, newAmounts); err != nil {
		return nil, err
	}
	return func() error { return c.resourceInventory.Adjust(newAmounts, oldAmounts) }, nil
}

func positiveUint32(n int64) (uint32, error) {
	if n <= 0 || n > int64(^uint32(0)) {
		return 0, errors.New("invalid PID")
	}
	return uint32(n), nil
}

func validateJournalRow(r processJournalRow) error {
	if !r.id.valid() || r.execBootNS < r.id.StartBootNS || r.image.Path == "" || len(r.image.Path) > 4096 || strings.ContainsRune(r.image.Path, '\x00') || r.image.Size < 0 || r.image.Size > MaxHashSize || !sha256HexPattern.MatchString(r.image.SHA256) {
		return errors.New("invalid process journal row")
	}
	if r.checksum != journalChecksum(r) {
		return errors.New("process journal checksum mismatch")
	}
	return nil
}

func journalChecksum(r processJournalRow) string {
	canonical := fmt.Sprintf("%s\x00%d\x00%d\x00%d\x00%d\x00%s\x00%s\x00%d\x00%d\x00%d\x00%d", r.id.BootID, r.id.PID, r.id.StartBootNS, r.id.CGroupID, r.execBootNS, r.image.Path, r.image.SHA256, r.image.Device, r.image.Inode, r.image.Size, r.image.ChangeNS)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// journalIdentityTotals returns the row count and estimated bytes of one
// process identity's journal rows (primary-key prefix scan, at most
// maxProcessExecutions rows). The journal totals are then maintained as
// before/after deltas of this scoped aggregate: a full-table COUNT/SUM per exec
// and per exit made every dispatch-goroutine event O(journal rows) and was the
// dominant cost under load (VM profile 2026-12-01). The SQL expression is the
// same one initProcessJournal uses for the full total, so the two cannot drift.
func journalIdentityTotals(tx *sql.Tx, id ProcessIdentity) (rows, bytes int, err error) {
	err = tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(length(boot_id)+length(start_ns)+length(cgroup_id)+length(exec_ns)+length(path)+length(sha256)+length(checksum)+160),0) FROM process_journal WHERE boot_id=? AND pid=? AND start_ns=? AND cgroup_id=?`, id.BootID, id.PID, strconv.FormatUint(id.StartBootNS, 10), strconv.FormatUint(id.CGroupID, 10)).Scan(&rows, &bytes)
	return rows, bytes, err
}

func (c *Cache) persistProcessExecutable(id ProcessIdentity, execBootNS uint64, image *Image) error {
	if !c.processJournal {
		return nil
	}
	if c.processJournalFailed {
		return errors.New("imagecache: process journal unavailable")
	}
	if id.BootID != c.processBootID {
		return errors.New("imagecache: process identity belongs to another boot")
	}
	r := processJournalRow{id: id, execBootNS: execBootNS, image: ProcessExecutable{SHA256: image.SHA256, Path: image.Path, ExecBootNS: execBootNS, Device: image.Device, Inode: image.Inode, Size: image.Size, ChangeNS: image.ChangeNS}}
	r.checksum = journalChecksum(r)
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	beforeRows, beforeBytes, err := journalIdentityTotals(tx, id)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO process_journal(boot_id,pid,start_ns,cgroup_id,exec_ns,path,sha256,device,inode,size,change_ns,checksum) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id.BootID, id.PID, strconv.FormatUint(id.StartBootNS, 10), strconv.FormatUint(id.CGroupID, 10), strconv.FormatUint(execBootNS, 10), r.image.Path, r.image.SHA256, r.image.Device, r.image.Inode, r.image.Size, r.image.ChangeNS, r.checksum)
	if err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT exec_ns FROM process_journal WHERE boot_id=? AND pid=? AND start_ns=? AND cgroup_id=?`, id.BootID, id.PID, strconv.FormatUint(id.StartBootNS, 10), strconv.FormatUint(id.CGroupID, 10))
	if err != nil {
		return err
	}
	var times []uint64
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return err
		}
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			rows.Close()
			return err
		}
		times = append(times, n)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	for len(times) > maxProcessExecutions {
		old := strconv.FormatUint(times[0], 10)
		times = times[1:]
		if _, err := tx.Exec(`DELETE FROM process_journal WHERE boot_id=? AND pid=? AND start_ns=? AND cgroup_id=? AND exec_ns=?`, id.BootID, id.PID, strconv.FormatUint(id.StartBootNS, 10), strconv.FormatUint(id.CGroupID, 10), old); err != nil {
			return err
		}
	}
	afterRows, afterBytes, err := journalIdentityTotals(tx, id)
	if err != nil {
		return err
	}
	count, byteCount := c.processBudgetRows+afterRows-beforeRows, c.processBudgetBytes+afterBytes-beforeBytes
	if count > c.processJournalMaxRows || byteCount > c.processJournalMaxBytes {
		return errProcessJournalCapacity
	}
	undoBudget, err := c.adjustProcessJournalBudget(count, byteCount)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		if rollbackErr := undoBudget(); rollbackErr != nil {
			return fmt.Errorf("commit process journal and rollback inventory: commit: %v; rollback: %w", err, rollbackErr)
		}
		return err
	}
	c.processBudgetRows, c.processBudgetBytes = count, byteCount
	return nil
}

func (c *Cache) deleteProcessJournalIdentity(id ProcessIdentity) error {
	if !c.processJournal {
		return nil
	}
	if c.processJournalFailed {
		return errors.New("imagecache: process journal unavailable")
	}
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	beforeRows, beforeBytes, err := journalIdentityTotals(tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM process_journal WHERE boot_id=? AND pid=? AND start_ns=? AND cgroup_id=?`, id.BootID, id.PID, strconv.FormatUint(id.StartBootNS, 10), strconv.FormatUint(id.CGroupID, 10)); err != nil {
		return err
	}
	count, byteCount := c.processBudgetRows-beforeRows, c.processBudgetBytes-beforeBytes
	undoBudget, err := c.adjustProcessJournalBudget(count, byteCount)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		if rollbackErr := undoBudget(); rollbackErr != nil {
			return fmt.Errorf("commit process journal delete and rollback inventory: commit: %v; rollback: %w", err, rollbackErr)
		}
		return err
	}
	c.processBudgetRows, c.processBudgetBytes = count, byteCount
	return nil
}
