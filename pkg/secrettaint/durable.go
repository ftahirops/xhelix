package secrettaint

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	_ "modernc.org/sqlite"
)

const (
	maxGenerationJournalBytes = 16 << 20
	secretTaintSchemaVersion  = 1
)

type generationDB struct {
	db         *sql.DB
	maxEntries int
	puts       atomic.Uint64 // journal write attempts (each committed one is an fsync)
}

type generationDiskEntry struct {
	Generation ProcessGeneration `json:"generation"`
	State      TaintState        `json:"state"`
	Classes    []SecretClass     `json:"classes"`
	LastSeenNS uint64            `json:"last_seen_ns"`
	Checksum   string            `json:"checksum"`
}

// NewPersistentStore opens a bounded, private SQLite journal for secret-taint
// metadata. It stores only exact process-generation identity, state, classes,
// and boottime timestamps; it never writes paths, request data, or secret
// values. On restart, entries are used only after an event presents the exact
// kernel-observed generation. Unmatched generations older than this daemon's
// startup boundary remain uncertain rather than clean.
func NewPersistentStore(path string, maxAge time.Duration, maxEntries int) (Store, error) {
	bootID, err := readSecretBootID()
	if err != nil {
		return nil, fmt.Errorf("secrettaint: read boot identity: %w", err)
	}
	boundary, err := runtimecontext.BootNS()
	if err != nil || boundary == 0 {
		return nil, fmt.Errorf("secrettaint: startup boottime unavailable: %w", err)
	}
	return openPersistentStore(path, maxAge, maxEntries, bootID, boundary)
}

func openPersistentStore(path string, maxAge time.Duration, maxEntries int, bootID string, startupBootNS uint64) (*memStore, error) {
	if path == "" || path == ":memory:" || !validBootID(bootID) || startupBootNS == 0 {
		return nil, errors.New("secrettaint: persistent path, current boot identity, and startup boottime required")
	}
	if maxEntries <= 0 || maxEntries > DefaultMaxLineages {
		maxEntries = DefaultMaxLineages
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := prepareSecretTaintDBPath(abs); err != nil {
		return nil, fmt.Errorf("secrettaint: unsafe journal path: %w", err)
	}
	dsn := (&url.URL{Scheme: "file", Path: abs}).String() + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	closeOnError := func(err error) (*memStore, error) { _ = db.Close(); return nil, err }
	if err := db.Ping(); err != nil {
		return closeOnError(fmt.Errorf("open taint journal: %w", err))
	}
	if err := initGenerationDB(db); err != nil {
		return closeOnError(fmt.Errorf("initialize taint journal: %w", err))
	}
	if err := validateSecretTaintDBFile(abs); err != nil {
		return closeOnError(fmt.Errorf("validate taint journal custody: %w", err))
	}

	s := NewStoreWithCapacity(maxAge, maxEntries).(*memStore)
	s.durable = &generationDB{db: db, maxEntries: maxEntries}
	s.currentBootID = bootID
	s.startupBootNS = startupBootNS
	if err := s.loadGenerationEntries(startupBootNS); err != nil {
		return closeOnError(fmt.Errorf("load taint journal: %w", err))
	}
	return s, nil
}

func initGenerationDB(db *sql.DB) error {
	var integrity string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&integrity); err != nil || integrity != "ok" {
		if err != nil {
			return err
		}
		return fmt.Errorf("taint journal integrity check: %s", integrity)
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS secret_taint_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS secret_taint_generation (
		boot_id TEXT NOT NULL,
		pid INTEGER NOT NULL,
		start_ns TEXT NOT NULL,
		pidns TEXT NOT NULL,
		cgroup_id TEXT NOT NULL,
		state INTEGER NOT NULL,
		classes TEXT NOT NULL,
		last_seen_ns TEXT NOT NULL,
		checksum TEXT NOT NULL,
		PRIMARY KEY(boot_id,pid,start_ns,pidns,cgroup_id)
	)`); err != nil {
		return err
	}
	var version int
	err = tx.QueryRow(`SELECT version FROM secret_taint_meta WHERE id=1`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.Exec(`INSERT INTO secret_taint_meta(id, version) VALUES(1, ?)`, secretTaintSchemaVersion); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if version != secretTaintSchemaVersion {
		return fmt.Errorf("unsupported secret-taint schema version %d", version)
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM secret_taint_meta`).Scan(&n); err != nil || n != 1 {
		return fmt.Errorf("invalid secret-taint schema metadata")
	}
	return tx.Commit()
}

func (s *memStore) loadGenerationEntries(nowBootNS uint64) error {
	if s.durable == nil || s.durable.db == nil {
		return errors.New("secret-taint journal unavailable")
	}
	tx, err := s.durable.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM secret_taint_generation WHERE boot_id <> ?`, s.currentBootID); err != nil {
		return err
	}
	var count, byteCount int
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(length(boot_id)+length(start_ns)+length(pidns)+length(cgroup_id)+length(classes)+length(checksum)+128),0) FROM secret_taint_generation`).Scan(&count, &byteCount); err != nil {
		return err
	}
	if count > s.maxEntries || byteCount > maxGenerationJournalBytes {
		return fmt.Errorf("taint journal bounds exceeded: entries=%d bytes=%d", count, byteCount)
	}
	rows, err := tx.Query(`SELECT boot_id,pid,start_ns,pidns,cgroup_id,state,classes,last_seen_ns,checksum FROM secret_taint_generation WHERE boot_id=?`, s.currentBootID)
	if err != nil {
		return err
	}
	expired := make([]ProcessGeneration, 0)
	for rows.Next() {
		var g ProcessGeneration
		var pid, state int64
		var start, pidns, cgroup, classesRaw, lastSeen string
		var checksum string
		if err := rows.Scan(&g.BootID, &pid, &start, &pidns, &cgroup, &state, &classesRaw, &lastSeen, &checksum); err != nil {
			_ = rows.Close()
			return err
		}
		if pid <= 0 || pid > int64(^uint32(0)) || state < int64(TaintSecretTouched) || state > int64(TaintTrackingOverflow) {
			_ = rows.Close()
			return errors.New("invalid process generation or state in taint journal")
		}
		g.PID = uint32(pid)
		if g.StartBootNS, err = strconv.ParseUint(start, 10, 64); err != nil {
			_ = rows.Close()
			return err
		}
		if g.PIDNamespaceID, err = strconv.ParseUint(pidns, 10, 64); err != nil {
			_ = rows.Close()
			return err
		}
		if g.CGroupID, err = strconv.ParseUint(cgroup, 10, 64); err != nil {
			_ = rows.Close()
			return err
		}
		if !g.valid() {
			_ = rows.Close()
			return errors.New("invalid process generation in taint journal")
		}
		last, parseErr := strconv.ParseUint(lastSeen, 10, 64)
		if parseErr != nil || last == 0 || last > nowBootNS {
			_ = rows.Close()
			return errors.New("invalid boottime in taint journal")
		}
		var classes []SecretClass
		if err := json.Unmarshal([]byte(classesRaw), &classes); err != nil || !canonicalClassesForState(classes, TaintState(state)) {
			_ = rows.Close()
			return errors.New("invalid secret classes in taint journal")
		}
		e := &generationEntry{state: TaintState(state), classes: make(map[SecretClass]struct{}, len(classes)), lastSeen: last, persistedSeen: last}
		for _, class := range classes {
			e.classes[class] = struct{}{}
		}
		if checksum != generationChecksum(g, e) {
			_ = rows.Close()
			return errors.New("secret-taint journal checksum mismatch")
		}
		if s.maxAge > 0 && nowBootNS-last > uint64(s.maxAge) {
			e.state = TaintTrackingOverflow
			e.lastSeen = nowBootNS
			expired = append(expired, g)
		}
		s.generations[g] = e
		s.indexGenerationLocked(g)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, g := range expired {
		e := s.generations[g]
		classesJSON, _ := json.Marshal(sortedClasses(e.classes))
		if _, err := tx.Exec(`UPDATE secret_taint_generation SET state=?,classes=?,last_seen_ns=?,checksum=? WHERE boot_id=? AND pid=? AND start_ns=? AND pidns=? AND cgroup_id=?`, int(e.state), string(classesJSON), strconv.FormatUint(e.lastSeen, 10), generationChecksum(g, e), g.BootID, g.PID, strconv.FormatUint(g.StartBootNS, 10), strconv.FormatUint(g.PIDNamespaceID, 10), strconv.FormatUint(g.CGroupID, 10)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *generationDB) put(g ProcessGeneration, e *generationEntry) error {
	if d == nil || d.db == nil || !g.valid() || e == nil || len(e.classes) > 16 || e.state < TaintSecretTouched || e.state > TaintTrackingOverflow || e.lastSeen == 0 {
		return errors.New("invalid secret-taint generation record")
	}
	classes := sortedClasses(e.classes)
	if !canonicalClassesForState(classes, e.state) {
		return errors.New("invalid secret-taint classes")
	}
	d.puts.Add(1)
	classJSON, err := json.Marshal(classes)
	if err != nil {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT OR REPLACE INTO secret_taint_generation(boot_id,pid,start_ns,pidns,cgroup_id,state,classes,last_seen_ns,checksum) VALUES(?,?,?,?,?,?,?,?,?)`,
		g.BootID, g.PID, strconv.FormatUint(g.StartBootNS, 10), strconv.FormatUint(g.PIDNamespaceID, 10), strconv.FormatUint(g.CGroupID, 10), int(e.state), string(classJSON), strconv.FormatUint(e.lastSeen, 10), generationChecksum(g, e))
	if err != nil {
		return err
	}
	var count, byteCount int
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(length(boot_id)+length(start_ns)+length(pidns)+length(cgroup_id)+length(classes)+length(checksum)+128),0) FROM secret_taint_generation`).Scan(&count, &byteCount); err != nil {
		return err
	}
	if count > d.maxEntries || byteCount > maxGenerationJournalBytes {
		return errors.New("secret-taint generation journal capacity exceeded")
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	e.persistedSeen = e.lastSeen
	return nil
}

func (d *generationDB) delete(g ProcessGeneration) error {
	if d == nil || d.db == nil || !g.valid() {
		return errors.New("invalid secret-taint generation delete")
	}
	_, err := d.db.Exec(`DELETE FROM secret_taint_generation WHERE boot_id=? AND pid=? AND start_ns=? AND pidns=? AND cgroup_id=?`, g.BootID, g.PID, strconv.FormatUint(g.StartBootNS, 10), strconv.FormatUint(g.PIDNamespaceID, 10), strconv.FormatUint(g.CGroupID, 10))
	return err
}

func generationChecksum(g ProcessGeneration, e *generationEntry) string {
	classes := sortedClasses(e.classes)
	items := make([]string, len(classes))
	for i, class := range classes {
		items[i] = string(class)
	}
	canonical := fmt.Sprintf("%s\x00%d\x00%d\x00%d\x00%d\x00%d\x00%s", g.BootID, g.PID, g.StartBootNS, g.PIDNamespaceID, g.CGroupID, e.state, strings.Join(items, ","))
	canonical += fmt.Sprintf("\x00%d", e.lastSeen)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func canonicalClasses(classes []SecretClass) bool {
	return canonicalClassesForState(classes, TaintSecretTouched)
}

func canonicalClassesForState(classes []SecretClass, state TaintState) bool {
	if len(classes) > 16 || len(classes) == 0 && state != TaintTrackingOverflow {
		return false
	}
	for i, class := range classes {
		if !validClass(class) || i > 0 && classes[i-1] >= class {
			return false
		}
	}
	return true
}

func (s *memStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.durable == nil || s.durable.db == nil {
		return nil
	}
	err := s.durable.db.Close()
	s.durable.db = nil
	return err
}

// SetStartupBoundary advances the fail-closed identity fence to the point at
// which event dispatch is ready. The earlier store-open time is conservative,
// but using this later boundary also covers processes that started while
// sensors and the pipeline were still being initialized.
func (s *memStore) SetStartupBoundary() error {
	if s.durable == nil {
		return nil
	}
	now, err := secretBootNS()
	if err != nil || now == 0 {
		return fmt.Errorf("secret-taint observation boundary unavailable: %w", err)
	}
	s.mu.Lock()
	if now > s.startupBootNS {
		s.startupBootNS = now
	}
	s.mu.Unlock()
	return nil
}

func readSecretBootID() (string, error) {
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

func secretBootNS() (uint64, error) { return runtimecontext.BootNS() }

func prepareSecretTaintDBPath(path string) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o022 != 0 {
		return errors.New("taint journal parent must be daemon-owned and not group/world writable")
	}
	if info, err := os.Lstat(path); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 || info.Size() > maxGenerationJournalBytes {
			return errors.New("taint journal must be daemon-owned regular file")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

func validateSecretTaintDBFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 || info.Size() > maxGenerationJournalBytes {
		return errors.New("taint journal file has unsafe owner, type, mode, or size")
	}
	return nil
}

func (s *memStore) persistentGenerationStats() (int, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.generations), s.persistenceErr != nil
}

func boottimeAge(now, then uint64) time.Duration {
	if now < then {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(now - then)
}

func generationDiskBytes(rows []generationDiskEntry) int {
	sort.Slice(rows, func(i, j int) bool { return rows[i].Generation.PID < rows[j].Generation.PID })
	b, _ := json.Marshal(rows)
	return len(b)
}
