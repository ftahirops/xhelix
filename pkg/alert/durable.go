package alert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/oklog/ulid/v2"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	_ "modernc.org/sqlite"
)

type DurableConfig struct {
	Path       string
	MaxRecords int
	MaxBytes   int64
}
type DurableRecord struct {
	ID         string          `json:"id"`
	AcceptedAt time.Time       `json:"accepted_at"`
	Alert      json.RawMessage `json:"alert"`
}
type DurableStats struct {
	Records   int64  `json:"records"`
	Bytes     int64  `json:"bytes"`
	Errors    uint64 `json:"errors"`
	LastError string `json:"last_error,omitempty"`
}

// DurableJournal is a bounded local inbox. It acknowledges only a FULL-sync
// SQLite commit plus directory synchronization, never downstream sink delivery.
type DurableJournal struct {
	mu        sync.Mutex
	db        *sql.DB
	cfg       DurableConfig
	closed    bool
	errors    uint64
	lastError string
	syncDir   func(string) error
}

func OpenDurableJournal(cfg DurableConfig) (*DurableJournal, error) {
	if cfg.MaxRecords <= 0 {
		cfg.MaxRecords = 16384
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 20
	}
	if cfg.Path == "" || cfg.MaxRecords > 100000 || cfg.MaxBytes > 256<<20 {
		return nil, fmt.Errorf("bounded durable alert journal required")
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Path), 0700); err != nil {
		return nil, err
	}
	if err := prepareDurableJournal(cfg.Path); err != nil {
		return nil, err
	}
	uri := (&url.URL{Scheme: "file", Path: cfg.Path}).String() + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(1000)&_pragma=journal_size_limit(16777216)"
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	fail := func(err error) (*DurableJournal, error) { db.Close(); return nil, err }
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS durable_alerts(id TEXT PRIMARY KEY, accepted_ns INTEGER NOT NULL, digest TEXT NOT NULL, body BLOB NOT NULL);CREATE TABLE IF NOT EXISTS durable_alert_meta(id INTEGER PRIMARY KEY CHECK(id=1), records INTEGER NOT NULL, bytes INTEGER NOT NULL, max_records INTEGER NOT NULL,max_bytes INTEGER NOT NULL);CREATE INDEX IF NOT EXISTS durable_alerts_recent ON durable_alerts(accepted_ns DESC,id);`); err != nil {
		return fail(err)
	}
	if _, err := db.Exec("INSERT OR IGNORE INTO durable_alert_meta VALUES(1,0,0,?,?)", cfg.MaxRecords, cfg.MaxBytes); err != nil {
		return fail(err)
	}
	j := &DurableJournal{cfg: cfg, db: db, syncDir: syncDurableDirectory}
	if err := j.Check(context.Background()); err != nil {
		return fail(err)
	}
	if err := syncDurableDirectory(filepath.Dir(cfg.Path)); err != nil {
		return fail(err)
	}
	return j, nil
}
func validDurableID(id string) bool {
	if len(id) != 64 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// lockContext bounds admission behind another journal operation. An operation
// already in an uninterruptible filesystem call retains its custody until it
// actually returns; a timed-out waiter neither replaces it nor starts a worker.
// Stats and Close keep their synchronous joined lifecycle semantics.
func (j *DurableJournal) lockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if j.mu.TryLock() {
		if err := ctx.Err(); err != nil {
			j.mu.Unlock()
			return err
		}
		return nil
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			if j.mu.TryLock() {
				if err := ctx.Err(); err != nil {
					j.mu.Unlock()
					return err
				}
				return nil
			}
		}
	}
}

// Accept returns inserted=false for an identical already committed record.
// ID/body conflicts fail closed; a duplicate is never counted twice.
func (j *DurableJournal) Accept(ctx context.Context, id string, a model.Alert) (inserted bool, err error) {
	return j.accept(ctx, id, a, true)
}

// AcceptFirst preserves the first committed receipt for an immutable logical
// identity. A verified existing body returns inserted=false even if the new
// observation differs; the first body is never overwritten. This is suitable
// for a prevalidated single-use capability whose nonce identity remains stable
// across fresh process observations. Callers must establish that identity and
// authorization themselves. Ordinary evidence delivery should use Accept's
// stricter ID/body conflict semantics.
func (j *DurableJournal) AcceptFirst(ctx context.Context, id string, a model.Alert) (inserted bool, err error) {
	return j.accept(ctx, id, a, false)
}

func (j *DurableJournal) accept(ctx context.Context, id string, a model.Alert, requireSameBody bool) (inserted bool, err error) {
	if ctx == nil {
		return false, fmt.Errorf("durable alert context required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	if !validDurableID(id) || len(body) > 256<<10 || a.Event.ID == (ulid.ULID{}) || a.RuleID == "" || len(a.RuleID) > 256 || a.Event.Tags["durable_alert_id"] != id {
		return false, fmt.Errorf("bounded identified durable alert required")
	}
	digest := sha256.Sum256(body)
	hash := hex.EncodeToString(digest[:])
	if err := j.lockContext(ctx); err != nil {
		return false, err
	}
	defer j.mu.Unlock()
	defer func() {
		if err != nil {
			j.errors++
			j.lastError = err.Error()
		} else {
			j.lastError = ""
		}
	}()
	if j.closed {
		return false, fmt.Errorf("durable alert journal closed")
	}
	conn, err := j.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return false, err
	}
	defer func() {
		rollback, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = conn.ExecContext(rollback, "ROLLBACK")
	}()
	var previous string
	var previousBody []byte
	err = conn.QueryRowContext(ctx, "SELECT digest,body FROM durable_alerts WHERE id=?", id).Scan(&previous, &previousBody)
	if err == nil {
		storedHash := sha256.Sum256(previousBody)
		if len(previousBody) > 256<<10 || !json.Valid(previousBody) || previous != hex.EncodeToString(storedHash[:]) {
			return false, fmt.Errorf("invalid stored durable alert body or checksum")
		}
		if requireSameBody && (previous != hash || !bytes.Equal(previousBody, body)) {
			return false, fmt.Errorf("durable alert ID/body conflict")
		}
	} else if err == sql.ErrNoRows {
		var records, bytes int64
		if err := conn.QueryRowContext(ctx, "SELECT records,bytes FROM durable_alert_meta WHERE id=1").Scan(&records, &bytes); err != nil {
			return false, err
		}
		if records >= int64(j.cfg.MaxRecords) || bytes+int64(len(body)) > j.cfg.MaxBytes {
			return false, fmt.Errorf("durable alert journal full; retain producer outbox")
		}
		if _, err := conn.ExecContext(ctx, "INSERT INTO durable_alerts(id,accepted_ns,digest,body) VALUES(?,?,?,?)", id, time.Now().UTC().UnixNano(), hash, body); err != nil {
			return false, err
		}
		if _, err := conn.ExecContext(ctx, "UPDATE durable_alert_meta SET records=records+1,bytes=bytes+? WHERE id=1", len(body)); err != nil {
			return false, err
		}
		inserted = true
	} else {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return false, err
	}
	if err := j.syncDir(filepath.Dir(j.cfg.Path)); err != nil {
		return false, fmt.Errorf("durable alert commit directory confirmation failed: %w", err)
	}
	return inserted, nil
}
func (j *DurableJournal) Recent(ctx context.Context, limit int) (result []DurableRecord, err error) {
	if ctx == nil {
		return nil, fmt.Errorf("durable alert context required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := j.lockContext(ctx); err != nil {
		return nil, err
	}
	defer j.mu.Unlock()
	defer func() {
		if err != nil {
			j.errors++
			j.lastError = err.Error()
		}
	}()
	if j.closed {
		return nil, fmt.Errorf("durable alert journal closed")
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := j.db.QueryContext(ctx, "SELECT id,accepted_ns,body,digest FROM durable_alerts ORDER BY accepted_ns DESC,id LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DurableRecord{}
	responseBytes := 0
	for rows.Next() {
		var r DurableRecord
		var ns int64
		var digest string
		if err := rows.Scan(&r.ID, &ns, &r.Alert, &digest); err != nil {
			return nil, err
		}
		h := sha256.Sum256(r.Alert)
		if hex.EncodeToString(h[:]) != digest {
			return nil, fmt.Errorf("durable alert body checksum mismatch")
		}
		if responseBytes+len(r.Alert)+256 > 8<<20 {
			break
		}
		responseBytes += len(r.Alert) + 256
		r.AcceptedAt = time.Unix(0, ns).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}
func (j *DurableJournal) Stats() DurableStats {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := DurableStats{Errors: j.errors, LastError: j.lastError}
	if !j.closed {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := j.db.QueryRowContext(ctx, "SELECT records,bytes FROM durable_alert_meta WHERE id=1").Scan(&s.Records, &s.Bytes); err != nil {
			s.LastError = err.Error()
		}
	}
	return s
}
func (j *DurableJournal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	return j.db.Close()
}
func syncDurableDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Check validates the bounded local receipt set before promotion or startup.
// Checksums detect corruption; privileged tamper/rollback needs external anchors.
func (j *DurableJournal) Check(ctx context.Context) (err error) {
	if ctx == nil {
		return fmt.Errorf("durable alert context required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := j.lockContext(ctx); err != nil {
		return err
	}
	defer j.mu.Unlock()
	defer func() {
		if err != nil {
			j.errors++
			j.lastError = err.Error()
		}
	}()
	if j.closed {
		return fmt.Errorf("durable alert journal closed")
	}
	var integrity string
	if err := j.db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return fmt.Errorf("durable alert SQLite integrity check failed")
	}
	var records, bytes, maxRecords, maxBytes, actualRecords, actualBytes int64
	if err := j.db.QueryRowContext(ctx, "SELECT records,bytes,max_records,max_bytes FROM durable_alert_meta WHERE id=1").Scan(&records, &bytes, &maxRecords, &maxBytes); err != nil {
		return err
	}
	if err := j.db.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(length(body)),0) FROM durable_alerts").Scan(&actualRecords, &actualBytes); err != nil {
		return err
	}
	if maxRecords != int64(j.cfg.MaxRecords) || maxBytes != j.cfg.MaxBytes || records != actualRecords || bytes != actualBytes || records < 0 || records > maxRecords || bytes < 0 || bytes > maxBytes {
		return fmt.Errorf("durable alert bounds/accounting mismatch")
	}
	rows, err := j.db.QueryContext(ctx, "SELECT id,digest,body FROM durable_alerts")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, digest string
		var body []byte
		if err := rows.Scan(&id, &digest, &body); err != nil {
			return err
		}
		hash := sha256.Sum256(body)
		if !validDurableID(id) || len(body) > 256<<10 || !json.Valid(body) || hex.EncodeToString(hash[:]) != digest {
			return fmt.Errorf("invalid durable alert checkpoint record")
		}
	}
	return rows.Err()
}
