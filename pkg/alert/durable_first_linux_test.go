//go:build linux

package alert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
)

func TestDurableFirstReceiptConcurrentWritersPreserveWinnerAtCapacity(t *testing.T) {
	j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite"), MaxRecords: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	type result struct {
		inserted bool
		err      error
		body     []byte
	}
	results := make(chan result, 16)
	id, base := durableAlert("one-consumable-nonce")
	for i := 0; i < 16; i++ {
		candidate := base
		candidate.Reason = fmt.Sprintf("fresh-observation-%d", i)
		go func() {
			body, _ := json.Marshal(candidate)
			inserted, err := j.AcceptFirst(context.Background(), id, candidate)
			results <- result{inserted, err, body}
		}()
	}
	var winner []byte
	for i := 0; i < 16; i++ {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.inserted {
			if winner != nil {
				t.Fatal("two nonce writers won")
			}
			winner = r.body
		}
	}
	rows, err := j.Recent(context.Background(), 10)
	if err != nil || winner == nil || len(rows) != 1 || string(rows[0].Alert) != string(winner) {
		t.Fatal("first evidence changed or lost", err)
	}
	if stats := j.Stats(); stats.Records != 1 || stats.Errors != 0 {
		t.Fatalf("duplicate nonce was a capacity/storage failure: %+v", stats)
	}
	changed := base
	changed.Reason = "strict-body-conflict"
	if _, err := j.Accept(context.Background(), id, changed); err == nil {
		t.Fatal("first-receipt API weakened strict evidence delivery")
	}
	other, a := durableAlert("another-nonce-at-capacity")
	if _, err := j.AcceptFirst(context.Background(), other, a); err == nil {
		t.Fatal("new nonce exceeded journal capacity")
	}
}

func TestDurableFirstReceiptRejectsCorruptionInsteadOfCallingItConsumed(t *testing.T) {
	for _, mode := range []string{"checksum", "invalid-json"} {
		t.Run(mode, func(t *testing.T) {
			j, err := OpenDurableJournal(DurableConfig{Path: filepath.Join(t.TempDir(), "alerts.sqlite")})
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			id, a := durableAlert("stored-consumption")
			if _, err := j.AcceptFirst(context.Background(), id, a); err != nil {
				t.Fatal(err)
			}
			bad := []byte("corrupt")
			if mode == "checksum" {
				_, err = j.db.Exec("UPDATE durable_alerts SET body=? WHERE id=?", bad, id)
			} else {
				sum := sha256.Sum256(bad)
				_, err = j.db.Exec("UPDATE durable_alerts SET body=?,digest=? WHERE id=?", bad, hex.EncodeToString(sum[:]), id)
			}
			if err != nil {
				t.Fatal(err)
			}
			if inserted, err := j.AcceptFirst(context.Background(), id, a); err == nil || inserted {
				t.Fatal("corruption was downgraded to consumed/idempotent receipt")
			}
			if j.Stats().Errors == 0 {
				t.Fatal("corrupt evidence did not surface an error")
			}
		})
	}
}
