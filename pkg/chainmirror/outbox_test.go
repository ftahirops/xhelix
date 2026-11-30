package chainmirror

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/xhelix/xhelix/pkg/chain"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

func outboxFixture(t *testing.T, seq uint64) (Manifest, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prev := make([]byte, 32)
	body := sha256.Sum256([]byte{byte(seq), 9})
	sig := ed25519.Sign(priv, append(append([]byte(nil), prev...), body[:]...))
	id := sha256.Sum256(pub)
	return Manifest{Version: 2, HostID: "node", Sequence: seq, BatchID: seq - 1, EventCount: 1, StartTime: time.Now().Add(-time.Minute).UTC(), EndTime: time.Now().UTC(), PrevHashHex: hex.EncodeToString(prev), BodyHashHex: hex.EncodeToString(body[:]), HashHex: hex.EncodeToString(bytesOf(byte(seq), 32)), HostKeyIDHex: hex.EncodeToString(id[:16]), SignatureHex: hex.EncodeToString(sig), PubKeyHex: hex.EncodeToString(pub), FlushedAt: time.Now().UTC()}, priv
}

func TestDurableOutboxReopensAndRejectsTamper(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	m, priv := outboxFixture(t, 1)
	o, err := OpenOutbox(dir, priv, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Put(m); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenOutbox(dir, priv, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	p := reopened.Pending()
	if len(p) != 1 || p[0].HashHex != m.HashHex {
		t.Fatalf("restart lost durable manifest: %+v", p)
	}
	path := filepath.Join(dir, "pending-00000000000000000001.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenOutbox(dir, priv, 4, 1<<20); err == nil {
		t.Fatal("tampered signed outbox record accepted")
	}
	boundedDir := filepath.Join(t.TempDir(), "bounded")
	bounded, err := OpenOutbox(boundedDir, priv, 4, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err = bounded.Put(m); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(boundedDir, "pending-00000000000000000001.json"), bytesOf(0x41, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenOutbox(boundedDir, priv, 4, 4096); err == nil {
		t.Fatal("oversized persisted outbox file was read")
	}
}

func TestDurableOutboxAckCheckpointAndOutOfOrderRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	m1, priv := outboxFixture(t, 1)
	m2 := m1
	m2.Sequence = 2
	m2.BatchID = 1
	m2.HashHex = hex.EncodeToString(bytesOf(0x44, 32))
	m2.FlushedAt = time.Now().UTC()
	o, err := OpenOutbox(dir, priv, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Put(m1); err != nil {
		t.Fatal(err)
	}
	if err = o.Put(m2); err != nil {
		t.Fatal(err)
	}
	r2 := Receipt{Sequence: 2, TailHashHex: m2.HashHex, StoredAt: time.Now().UTC()}
	if err = o.Ack(m2, r2); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenOutbox(dir, priv, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if cp, _ := reopened.Checkpoint(); cp != 0 {
		t.Fatalf("checkpoint advanced over missing sequence: %d", cp)
	}
	r1 := Receipt{Sequence: 1, TailHashHex: m1.HashHex, StoredAt: time.Now().UTC()}
	if err = reopened.Ack(m1, r1); err != nil {
		t.Fatal(err)
	}
	if cp, hash := reopened.Checkpoint(); cp != 2 || hash != m2.HashHex {
		t.Fatalf("checkpoint did not advance across contiguous receipts: seq=%d hash=%s", cp, hash)
	}
	if p := reopened.Pending(); len(p) != 0 {
		t.Fatalf("acked manifests remain pending: %d", len(p))
	}
	final, err := OpenOutbox(dir, priv, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if cp, _ := final.Checkpoint(); cp != 2 {
		t.Fatalf("checkpoint lost on restart: %d", cp)
	}
	if err = final.Put(m1); err != nil {
		t.Fatalf("old checkpointed batch was not idempotent: %v", err)
	}
	if len(final.Pending()) != 0 {
		t.Fatal("checkpointed manifest replayed")
	}
}

func TestDurableOutboxEnforcesCapacityAndPrivateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	m, priv := outboxFixture(t, 1)
	o, err := OpenOutbox(dir, priv, 1, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Put(m); err != nil {
		t.Fatal(err)
	}
	m2 := m
	m2.Sequence = 2
	m2.BatchID = 1
	m2.HashHex = hex.EncodeToString(bytesOf(0x45, 32))
	if err = o.Put(m2); err == nil {
		t.Fatal("outbox exceeded record budget")
	}
	wide := filepath.Join(t.TempDir(), "wide")
	if err = os.Mkdir(wide, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenOutbox(wide, priv, 2, 4096); err == nil {
		t.Fatal("world-writable outbox directory accepted")
	}
}

func TestDurableOutboxInventoryRestoreAndMutations(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	m, priv := outboxFixture(t, 1)
	inventory := budget.NewInventory(8)
	o, err := OpenOutboxWithInventory(dir, priv, 4, 1<<20, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Put(m); err != nil {
		t.Fatal(err)
	}
	assertOutboxInventory(t, inventory, 1, fileSize(t, filepath.Join(dir, "pending-00000000000000000001.json")))
	r := Receipt{Sequence: 1, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()}
	if err := o.Ack(m, r); err != nil {
		t.Fatal(err)
	}
	cpPath := filepath.Join(dir, "checkpoint.json")
	assertOutboxInventory(t, inventory, 1, fileSize(t, cpPath))

	restoredInventory := budget.NewInventory(8)
	if _, err := OpenOutboxWithInventory(dir, priv, 4, 1<<20, restoredInventory); err != nil {
		t.Fatal(err)
	}
	assertOutboxInventory(t, restoredInventory, 1, fileSize(t, cpPath))
}

func TestDurableOutboxInventoryAdmissionAndFailedWriteCompensation(t *testing.T) {
	t.Run("capacity", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "outbox")
		m, priv := outboxFixture(t, 1)
		inventory := budget.NewInventory(8)
		if err := inventory.Register(budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, 128); err != nil {
			t.Fatal(err)
		}
		o, err := OpenOutboxWithInventory(dir, priv, 4, 1<<20, inventory)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.Put(m); err == nil {
			t.Fatal("over-budget durable record was admitted")
		}
		if _, err := os.Stat(filepath.Join(dir, "pending-00000000000000000001.json")); !os.IsNotExist(err) {
			t.Fatalf("capacity failure persisted a record: %v", err)
		}
		assertOutboxInventory(t, inventory, 0, 0)
	})

	t.Run("write failure rolls back reservation", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "outbox")
		m, priv := outboxFixture(t, 1)
		inventory := budget.NewInventory(8)
		o, err := OpenOutboxWithInventory(dir, priv, 4, 1<<20, inventory)
		if err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "pending-00000000000000000001.json.tmp")
		if err := os.WriteFile(tmp, []byte("occupied"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := o.Put(m); err == nil {
			t.Fatal("write unexpectedly succeeded over an existing temporary file")
		}
		assertOutboxInventory(t, inventory, 0, 0)
		if err := o.checkInventory(); err != nil {
			t.Fatalf("successful compensation made inventory fail-closed: %v", err)
		}
	})
}

func TestDurableOutboxInventoryCompensationFailureIsSticky(t *testing.T) {
	m, priv := outboxFixture(t, 1)
	inventory := budget.NewInventory(8)
	o, err := OpenOutboxWithInventory(filepath.Join(t.TempDir(), "outbox"), priv, 4, 1<<20, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.setInventory(10, 1); err != nil {
		t.Fatal(err)
	}
	if err := inventory.Release(budget.EngineEstimatedBytesResource, 10); err != nil {
		t.Fatal(err)
	}
	if err := inventory.Release(outboxInventoryRecordsResource, 1); err != nil {
		t.Fatal(err)
	}
	if err := o.compensateInventory(0, 0); err == nil {
		t.Fatal("broken compensation unexpectedly succeeded")
	}
	if err := o.checkInventory(); err == nil {
		t.Fatal("inventory compensation failure was not sticky")
	}
	if err := o.Put(m); err == nil {
		t.Fatal("mutation proceeded after sticky inventory failure")
	}
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func assertOutboxInventory(t *testing.T, inventory *budget.Inventory, records uint64, bytes int64) {
	t.Helper()
	for _, resource := range inventory.Snapshot() {
		switch resource.Name {
		case outboxInventoryRecordsResource:
			if resource.Used != records {
				t.Fatalf("record accounting used=%d want=%d", resource.Used, records)
			}
		case budget.EngineEstimatedBytesResource:
			if resource.Used != uint64(bytes) {
				t.Fatalf("byte accounting used=%d want=%d", resource.Used, bytes)
			}
		}
	}
}

func TestEmptyLocalRangeWithPersistedMirrorHistoryIsDetectable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	m, priv := outboxFixture(t, 1)
	local, err := chain.New(filepath.Join(t.TempDir(), "chain"), priv)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := local.RetainedBatches()
	if err != nil {
		t.Fatal(err)
	}
	if len(retained) != 0 {
		t.Fatalf("fresh local chain unexpectedly has batches: %d", len(retained))
	}
	o, err := OpenOutbox(dir, priv, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if o.HasDurableHistory() {
		t.Fatal("fresh outbox unexpectedly has history")
	}
	if err = o.Put(m); err != nil {
		t.Fatal(err)
	}
	if len(retained) == 0 && !o.HasDurableHistory() {
		t.Fatal("empty local range with durable remote history was not detectable")
	}
	if !o.HasDurableHistory() {
		t.Fatal("pending sequence not reported as durable history")
	}
	r := Receipt{Sequence: 1, TailHashHex: m.HashHex, StoredAt: time.Now().UTC()}
	if err = o.Ack(m, r); err != nil {
		t.Fatal(err)
	}
	if !o.HasDurableHistory() {
		t.Fatal("receipt checkpoint not reported as durable history")
	}
}

func TestPusherReplaysDurableRetryAfterRestart(t *testing.T) {
	var calls atomic.Int32
	server, cfg := testMirrorTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n <= 2 {
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		var m Manifest
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "bad manifest", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(Receipt{Sequence: m.Sequence, TailHashHex: m.HashHex, StoredAt: time.Now().UTC(), WarningGap: 2})
	}))
	cfg.URL = server.URL
	m, priv := outboxFixture(t, 1)
	m.HostID = cfg.HostID
	dir := filepath.Join(t.TempDir(), "outbox")
	open := func() (*Pusher, error) {
		p, err := New(cfg, nil)
		if err != nil {
			return nil, err
		}
		o, err := OpenOutbox(dir, priv, 8, 1<<20)
		if err == nil {
			err = p.EnableOutbox(o)
		}
		return p, err
	}
	p, err := open()
	if err != nil {
		t.Fatal(err)
	}
	p.Push(context.Background(), m)
	deadline := time.Now().Add(2 * time.Second)
	for p.Stats().Failed == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err = p.Close(ctx); err == nil {
		t.Fatal("shutdown reported healthy while retry remained pending")
	}
	second, err := open()
	if err != nil {
		t.Fatal(err)
	}
	if err = second.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := second.Stats(); got.QueueLen != 0 || got.Pushed != 1 || got.WarningGaps != 2 || calls.Load() != 3 {
		t.Fatalf("restart replay did not drain outbox: stats=%+v requests=%d", got, calls.Load())
	}
	if err := second.Close(context.Background()); err == nil {
		t.Fatal("persisted remote warning gap was reported healthy on shutdown")
	}
}
