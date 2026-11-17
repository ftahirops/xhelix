package chain

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestChainRoundTrip(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 3 // force finalisation after 3 events

	for i := 0; i < 7; i++ {
		ev := model.NewEvent("test", model.SeverityInfo)
		ev.Time = time.Now().Add(time.Duration(i) * time.Millisecond)
		ev.Tags["i"] = string(rune('0' + i))
		if err := c.Add(ev); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	if err := c.Tick(); err != nil {
		t.Fatal(err)
	}

	// Should have 3 batches: 3+3+1.
	files, err := batchFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Errorf("batch files = %d, want 3", len(files))
	}

	verified, err := Verify(dir, pub)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verified != 3 {
		t.Errorf("verified = %d, want 3", verified)
	}
}

func TestFinalizedCallbackExposesOnlyPersistedVerifiedMetadata(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	var batches []FinalizedBatch
	c.OnFinalized = func(batch FinalizedBatch) { batches = append(batches, batch) }
	for i := 0; i < 2; i++ {
		if err := c.Add(model.NewEvent("test", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
	}
	if len(batches) != 2 {
		t.Fatalf("callback count=%d want 2", len(batches))
	}
	for i, batch := range batches {
		if batch.Header.BatchID != uint64(i) || batch.PublicKey == nil || !batch.FinalizedAt.After(time.Time{}) {
			t.Fatalf("invalid callback metadata: %+v", batch)
		}
		path := filepath.Join(dir, fmt.Sprintf("%016x.bin", batch.Header.BatchID))
		hdr, body, err := readBatch(path)
		if err != nil {
			t.Fatal(err)
		}
		if hdr.BatchID != batch.Header.BatchID || !hdr.StartTime.Equal(batch.Header.StartTime) || !hdr.EndTime.Equal(batch.Header.EndTime) || hdr.EventCount != batch.Header.EventCount || hdr.PrevHash != batch.Header.PrevHash || hdr.BodyHash != batch.Header.BodyHash || hdr.Signature != batch.Header.Signature || hdr.HostKeyID != batch.Header.HostKeyID {
			t.Fatalf("callback header differs from persisted header: got=%+v want=%+v", batch.Header, hdr)
		}
		hash := sha256.Sum256(append(headerBytes(hdr), body...))
		if hash != batch.Hash {
			t.Fatalf("callback chain hash does not match persisted bytes")
		}
		signed := append(hdr.PrevHash[:], hdr.BodyHash[:]...)
		if !ed25519.Verify(pub, signed, hdr.Signature[:]) || string(batch.PublicKey) != string(pub) {
			t.Fatal("callback metadata failed signature verification")
		}
	}
	resumed, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	resumed.OnFinalized = func(FinalizedBatch) { called = true }
	if err := resumed.Close(); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("resume incorrectly replayed old batches as newly finalized")
	}
}

func TestAddAndFinalizeReturnsExactBatchUnderConcurrentProducers(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	const count = 16
	type result struct {
		id    string
		batch FinalizedBatch
		err   error
	}
	results := make(chan result, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("approval-%02d", i)
		go func(id string) {
			event := model.NewEvent("behavior.approval.prepare", model.SeverityNotice)
			event.Tags["approval_id"] = id
			batch, err := c.AddAndFinalize(event)
			results <- result{id: id, batch: batch, err: err}
		}(id)
	}
	seen := map[uint64]string{}
	for i := 0; i < count; i++ {
		result := <-results
		if result.err != nil || result.batch.Header.EventCount != 1 || result.batch.Header.BatchID >= count {
			t.Fatalf("AddAndFinalize failed to return a singleton finalized batch: %+v", result)
		}
		if old, exists := seen[result.batch.Header.BatchID]; exists {
			t.Fatalf("batch %d returned to both %q and %q", result.batch.Header.BatchID, old, result.id)
		}
		seen[result.batch.Header.BatchID] = result.id
		if result.batch.Hash == ([32]byte{}) || len(result.batch.PublicKey) != ed25519.PublicKeySize {
			t.Fatalf("finalized receipt metadata incomplete: %+v", result.batch)
		}
	}
	if len(seen) != count {
		t.Fatalf("got %d exact batches, want %d", len(seen), count)
	}
	if _, err := Verify(dir, priv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("concurrent finalized chain failed verification: %v", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c, _ := New(dir, priv)
	c.BatchCap = 2

	for i := 0; i < 4; i++ {
		ev := model.NewEvent("test", model.SeverityInfo)
		ev.Time = time.Now().Add(time.Duration(i) * time.Millisecond)
		_ = c.Add(ev)
	}
	_ = c.Tick()

	files, _ := batchFiles(dir)
	if len(files) < 2 {
		t.Fatalf("not enough batches to test")
	}

	// Corrupt the first batch body by appending a byte.
	body, _ := os.ReadFile(files[0])
	body[len(body)-1] ^= 0xFF
	_ = os.WriteFile(files[0], body, 0o600)

	if _, err := Verify(dir, pub); err == nil {
		t.Error("expected verification failure after tampering")
	}
}

func TestChainResumes(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	// First run: write 2 batches.
	c, _ := New(dir, priv)
	c.BatchCap = 2
	for i := 0; i < 4; i++ {
		ev := model.NewEvent("test", model.SeverityInfo)
		_ = c.Add(ev)
	}
	_ = c.Close()

	// Second run: open the same dir; nextBatchID should pick up.
	c2, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	if c2.nextBatchID != 2 {
		t.Errorf("nextBatchID = %d, want 2", c2.nextBatchID)
	}

	// Add another batch and verify the whole chain.
	c2.BatchCap = 2
	for i := 0; i < 2; i++ {
		_ = c2.Add(model.NewEvent("test", model.SeverityInfo))
	}
	_ = c2.Close()

	files, _ := batchFiles(dir)
	if len(files) != 3 {
		t.Errorf("files = %d, want 3", len(files))
	}
	verified, err := Verify(dir, pub)
	if err != nil {
		t.Fatalf("verify after resume: %v", err)
	}
	if verified != 3 {
		t.Errorf("verified = %d, want 3", verified)
	}

	// Tidy.
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		return nil
	})
}

func TestRetainedBatchesVerifiesRotatedRange(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	c.MaxBatches = 2
	for i := 0; i < 4; i++ {
		if err := c.Add(model.NewEvent("retained", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
	}
	batches, err := c.RetainedBatches()
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].Header.BatchID != 2 || batches[1].Header.BatchID != 3 {
		t.Fatalf("unexpected retained sequence: %+v", batches)
	}
	if batches[1].Header.PrevHash != batches[0].Hash {
		t.Fatal("retained range predecessor hash was not checked")
	}
}
