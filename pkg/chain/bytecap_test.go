package chain

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func dirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	files, err := batchFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		n += st.Size()
	}
	return n
}

func TestByteCapHoldsAndVerifiesAfterPruning(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	c.MaxBatches = 1000
	c.MaxBytes = 6000
	for i := 0; i < 40; i++ {
		if err := c.Add(model.NewEvent("test", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
		if got := dirBytes(t, dir); got > c.MaxBytes {
			t.Fatalf("after batch %d: %d bytes > cap %d", i, got, c.MaxBytes)
		}
	}
	files, _ := batchFiles(dir)
	if len(files) == 0 || len(files) >= 40 {
		t.Fatalf("expected pruning, have %d files", len(files))
	}
	n, err := Verify(dir, pub)
	if err != nil || n != len(files) {
		t.Fatalf("verify after pruning: n=%d err=%v", n, err)
	}
	// Tamper with a middle batch: it is still named exactly.
	mid := files[len(files)/2]
	hdr, body, err := readBatch(mid)
	if err != nil {
		t.Fatal(err)
	}
	body[0] ^= 0xff
	if err := writeBatch(mid, hdr, body); err != nil {
		t.Fatal(err)
	}
	_, err = Verify(dir, pub)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("batch %d: body_hash mismatch", hdr.BatchID)) {
		t.Fatalf("tamper not named exactly: %v", err)
	}
}

func TestVerifyDetectsInnerGapAfterPruning(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	c, _ := New(dir, priv)
	c.BatchCap = 1
	c.MaxBatches = 6
	for i := 0; i < 10; i++ {
		if err := c.Add(model.NewEvent("test", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := batchFiles(dir)
	if err := os.Remove(files[2]); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, pub); err == nil {
		t.Fatal("inner gap went undetected")
	}
}

func TestByteCapKeepsNewestBatch(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(nil)
	c, _ := New(dir, priv)
	c.BatchCap = 1
	c.MaxBytes = 1 // smaller than any batch
	for i := 0; i < 3; i++ {
		if err := c.Add(model.NewEvent("test", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
	}
	if files, _ := batchFiles(dir); len(files) != 1 {
		t.Fatalf("want newest batch only, got %d", len(files))
	}
}
