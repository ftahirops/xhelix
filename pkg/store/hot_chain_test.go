package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/xhelix/xhelix/pkg/model"
)

func chainEvent(chain string, pid uint32, ts time.Time) model.Event {
	e := model.NewEvent("ebpf.proc", model.SeverityNotice)
	e.PID = pid
	e.Time = ts
	if chain != "" {
		e.Tags["chain_id"] = chain
	}
	return e
}

// RecentByChain returns only rows stamped with that chain, newest first, from
// both the synchronous and the async write-behind insert paths; unrooted rows
// (no chain_id) are never returned, even for an empty query.
func TestHotStoreRecentByChain(t *testing.T) {
	h, err := OpenHot(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base := time.Unix(1_700_000_000, 0)
	for i, ev := range []model.Event{
		chainEvent("aaaa", 1, base.Add(1*time.Second)),
		chainEvent("bbbb", 2, base.Add(2*time.Second)),
		chainEvent("", 3, base.Add(3*time.Second)),
		chainEvent("aaaa", 4, base.Add(4*time.Second)),
	} {
		if err := h.Insert(ctx, ev); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	// Async batch path must populate the column too.
	if err := h.writeBatch([]model.Event{chainEvent("aaaa", 5, base.Add(5*time.Second))}); err != nil {
		t.Fatal(err)
	}

	got, err := h.RecentByChain(ctx, "aaaa", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].PID != 5 || got[1].PID != 4 || got[2].PID != 1 {
		t.Fatalf("RecentByChain(aaaa) = %+v; want pids [5 4 1]", pids(got))
	}
	if !got[0].Time.Equal(base.Add(5*time.Second)) || got[0].Tags["chain_id"] != "aaaa" {
		t.Fatalf("row not fully decoded: %+v", got[0])
	}
	if got, _ := h.RecentByChain(ctx, "aaaa", 1); len(got) != 1 || got[0].PID != 5 {
		t.Fatalf("limit not applied: %v", pids(got))
	}
	if got, _ := h.RecentByChain(ctx, "", 10); len(got) != 0 {
		t.Fatalf("empty chain must not match unrooted rows: %v", pids(got))
	}
	var nulls int
	if err := h.db.QueryRow(`SELECT COUNT(*) FROM events WHERE chain_id IS NULL`).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("unrooted rows stored as NULL = %d (%v), want 1", nulls, err)
	}
	// The lookup must be served by the partial chain index.
	var plan string
	rows, err := h.db.Query(`EXPLAIN QUERY PLAN SELECT id FROM events WHERE chain_id = ? ORDER BY ts DESC LIMIT 5`, "aaaa")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + ";"
	}
	rows.Close()
	if !containsStr(plan, "events_chain_ts") {
		t.Fatalf("chain lookup not using events_chain_ts: %s", plan)
	}
	_ = h.Close()
}

// A database created by the v1 schema (live hot.db before this change) is
// migrated additively: existing rows survive with NULL chain_id, new rows are
// queryable by chain, and reopening is a no-op.
func TestHotStoreMigratesV1ToChainColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaMigrations[0].sql); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events (id, ts, sensor, severity, pid, tags) VALUES ('old', 1, 'ebpf.proc', 'info', 9, '{"chain_id":"aaaa"}')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	for round := 0; round < 2; round++ {
		h, err := OpenHot(path)
		if err != nil {
			t.Fatalf("open round %d: %v", round, err)
		}
		var v, n int
		if err := h.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != len(schemaMigrations) {
			t.Fatalf("user_version = %d (%v), want %d", v, err, len(schemaMigrations))
		}
		if err := h.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&n); err != nil || n != round+1 {
			t.Fatalf("round %d row count = %d (%v)", round, n, err)
		}
		if round == 0 {
			got, _ := h.RecentByChain(context.Background(), "aaaa", 10)
			if len(got) != 0 {
				t.Fatalf("pre-migration rows are not backfilled; got %v", pids(got))
			}
			if err := h.Insert(context.Background(), chainEvent("aaaa", 10, time.Unix(2, 0))); err != nil {
				t.Fatal(err)
			}
			got, _ = h.RecentByChain(context.Background(), "aaaa", 10)
			if len(got) != 1 || got[0].PID != 10 {
				t.Fatalf("post-migration insert not queryable: %v", pids(got))
			}
		}
		_ = h.Close()
	}
}

func pids(evs []model.Event) []uint32 {
	out := make([]uint32, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.PID)
	}
	return out
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
