//go:build linux

package alert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func durableAlert(seed string) (string, model.Alert) {
	h := sha256.Sum256([]byte(seed))
	id := hex.EncodeToString(h[:])
	e := model.NewEvent("test.durable", model.SeverityHigh)
	e.Tags["durable_alert_id"] = id
	e.Raw = map[string]uint64{"exact_integer": 9007199254740993}
	return id, model.Alert{Event: e, RuleID: "test.durable", Reason: "initial", Mode: model.ModeDetect, Action: "log"}
}
func TestDurableInboxRestartIdempotencyConflictBoundsAndPrecision(t *testing.T) {
	cfg := DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite"), MaxRecords: 1, MaxBytes: 1 << 20}
	j, err := OpenDurableJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	id, a := durableAlert("first")
	if inserted, err := j.Accept(context.Background(), id, a); err != nil || !inserted {
		t.Fatal(inserted, err)
	}
	if inserted, err := j.Accept(context.Background(), id, a); err != nil || inserted {
		t.Fatal("duplicate was not idempotent", inserted, err)
	}
	rows, err := j.Recent(context.Background(), 10)
	if err != nil || len(rows) != 1 || !strings.Contains(string(rows[0].Alert), "9007199254740993") {
		t.Fatal("durable raw evidence lost precision", err)
	}
	changed := a
	changed.Reason = "changed"
	if _, err := j.Accept(context.Background(), id, changed); err == nil {
		t.Fatal("ID/body conflict overwritten")
	}
	second, b := durableAlert("second")
	if _, err := j.Accept(context.Background(), second, b); err == nil {
		t.Fatal("capacity silently evicted accepted alert")
	}
	if j.Stats().Records != 1 {
		t.Fatal(j.Stats())
	}
	j.Close()
	j, err = OpenDurableJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if inserted, err := j.Accept(context.Background(), id, a); err != nil || inserted {
		t.Fatal("restart lost idempotency", inserted, err)
	}
}
func TestDurableInboxFailedCommitRollsBackOwnedConnection(t *testing.T) {
	j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if _, err := j.db.Exec(`PRAGMA foreign_keys=ON;CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER fail_commit AFTER INSERT ON durable_alerts BEGIN INSERT INTO child VALUES(1); END;`); err != nil {
		t.Fatal(err)
	}
	id, a := durableAlert("commit-failure")
	if _, err := j.Accept(context.Background(), id, a); err == nil {
		t.Fatal("deferred commit failure accepted")
	}
	if j.Stats().Records != 0 {
		t.Fatal("failed commit changed durable accounting", j.Stats())
	}
	if _, err := j.db.Exec("DROP TRIGGER fail_commit"); err != nil {
		t.Fatal(err)
	}
	if inserted, err := j.Accept(context.Background(), id, a); err != nil || !inserted {
		t.Fatal("failed commit left pooled connection in transaction", inserted, err)
	}
	var children int
	if err := j.db.QueryRow("SELECT COUNT(*) FROM child").Scan(&children); err != nil || children != 0 {
		t.Fatal("failed commit retained child mutation", children, err)
	}
}
func TestDurableInboxAmbiguousConfirmationAndCorruption(t *testing.T) {
	cfg := DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")}
	j, err := OpenDurableJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	id, a := durableAlert("ambiguous")
	j.syncDir = func(string) error { return fmt.Errorf("directory sync unavailable") }
	if inserted, err := j.Accept(context.Background(), id, a); err == nil || inserted {
		t.Fatal("ambiguous acceptance asserted success")
	}
	j.syncDir = syncDurableDirectory
	if inserted, err := j.Accept(context.Background(), id, a); err != nil || inserted {
		t.Fatal("retry did not verify committed record", inserted, err)
	}
	if _, err := j.db.Exec("UPDATE durable_alerts SET body=replace(CAST(body AS TEXT),'initial','corrupt')"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Accept(context.Background(), id, a); err == nil {
		t.Fatal("corrupt prior body falsely acknowledged")
	}
	j.Close()
	if reopened, err := OpenDurableJournal(cfg); err == nil {
		reopened.Close()
		t.Fatal("corrupt accepted evidence silently reopened")
	}
}

func TestDurableInboxUsesFullSyncAndBoundsAPIResponse(t *testing.T) {
	j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var syncMode int
	if err := j.db.QueryRow("PRAGMA synchronous").Scan(&syncMode); err != nil || syncMode != 2 {
		t.Fatal("durable inbox is not configured FULL sync", syncMode, err)
	}
	for i := 0; i < 45; i++ {
		id, a := durableAlert(fmt.Sprint(i))
		a.Event.Raw = strings.Repeat("x", 200<<10)
		if _, err := j.Accept(context.Background(), id, a); err != nil {
			t.Fatal(err)
		}
	}
	records, err := j.Recent(context.Background(), 100)
	if err != nil || len(records) == 0 || len(records) >= 45 {
		t.Fatal("response byte cap not applied", len(records), err)
	}
	raw, err := json.Marshal(map[string]any{"records": records, "stats": j.Stats()})
	if err != nil || len(raw) >= 16<<20 {
		t.Fatal("durable response exceeds local API frame", len(raw), err)
	}
}

func TestDurableRecentDoesNotSortEvidenceBodies(t *testing.T) {
	j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "indexed.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	rows, err := j.db.Query("EXPLAIN QUERY PLAN SELECT id,accepted_ns,body,digest FROM durable_alerts ORDER BY accepted_ns DESC,id LIMIT ?", 100)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	indexed := false
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "TEMP B-TREE") {
			t.Fatal("recent query sorts evidence bodies", detail)
		}
		if strings.Contains(detail, "USING INDEX") {
			indexed = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !indexed {
		t.Fatal("recent evidence query has no ordered index")
	}
}
