package chain

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const coveredMsg = "no valid signed checkpoint covers it"

func addN(t *testing.T, c *Chain, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := c.Add(model.NewEvent("test", model.SeverityInfo)); err != nil {
			t.Fatal(err)
		}
	}
}

// prunedChain builds a chain of n one-event batches pruned to max batches.
func prunedChain(t *testing.T, n, max int) (string, ed25519.PublicKey, ed25519.PrivateKey, *Chain) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	c, err := New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	c.MaxBatches = max
	addN(t, c, n)
	return dir, pub, priv, c
}

func wantCovered(t *testing.T, dir string, pub ed25519.PublicKey) {
	t.Helper()
	if _, err := Verify(dir, pub); err == nil || !strings.Contains(err.Error(), coveredMsg) || !strings.Contains(err.Error(), "batch ") {
		t.Fatalf("want checkpoint failure naming a batch, got %v", err)
	}
}

func TestPruningByMaxBatchesVerifiesAndWritesCheckpoint(t *testing.T) {
	dir, pub, _, _ := prunedChain(t, 10, 4)
	n, err := Verify(dir, pub)
	if err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	st, err := os.Stat(filepath.Join(dir, CheckpointFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint stat %v err %v", st, err)
	}
}

func TestPruningByMaxBytesVerifies(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	c, _ := New(dir, priv)
	c.BatchCap = 1
	c.MaxBytes = 6000
	addN(t, c, 30)
	files, _ := batchFiles(dir)
	if len(files) >= 30 {
		t.Fatal("expected pruning")
	}
	if n, err := Verify(dir, pub); err != nil || n != len(files) {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestUnprunedChainNeedsNoCheckpoint(t *testing.T) {
	dir, pub, _, _ := prunedChain(t, 5, 0)
	if _, err := os.Stat(filepath.Join(dir, CheckpointFile)); !os.IsNotExist(err) {
		t.Fatalf("unpruned chain wrote a checkpoint: %v", err)
	}
	if n, err := Verify(dir, pub); err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestExtraPrefixRemovalBeyondCheckpointDetected(t *testing.T) {
	dir, pub, _, _ := prunedChain(t, 10, 4)
	files, _ := batchFiles(dir)
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, dir, pub)
}

func TestDeletedCheckpointDetected(t *testing.T) {
	dir, pub, _, _ := prunedChain(t, 10, 4)
	if err := os.Remove(filepath.Join(dir, CheckpointFile)); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, dir, pub)
}

func TestCheckpointSignedByOtherKeyDetected(t *testing.T) {
	dir, pub, _, _ := prunedChain(t, 10, 4)
	files, _ := batchFiles(dir)
	first, _, _ := readBatch(files[0])
	_, other, _ := ed25519.GenerateKey(nil)
	if err := writeCheckpoint(dir, other, first.PrevHash, first.BatchID, time.Now()); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, dir, pub)
}

func TestReplayedOlderCheckpointDetected(t *testing.T) {
	dir, pub, _, c := prunedChain(t, 8, 4)
	cp := filepath.Join(dir, CheckpointFile)
	old, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	addN(t, c, 3)
	if err := os.WriteFile(cp, old, 0o600); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, dir, pub)
}

func TestModifiedCheckpointFieldsDetected(t *testing.T) {
	for _, field := range []string{"anchor", "pruned"} {
		dir, pub, _, _ := prunedChain(t, 10, 4)
		cp := filepath.Join(dir, CheckpointFile)
		raw, _ := os.ReadFile(cp)
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if field == "anchor" {
			a := []byte(m["anchor"].(string))
			if a[0] == '0' {
				a[0] = '1'
			} else {
				a[0] = '0'
			}
			m["anchor"] = string(a)
		} else {
			m["pruned"] = m["pruned"].(float64) + 1
		}
		out, _ := json.Marshal(m)
		os.WriteFile(cp, out, 0o600)
		wantCovered(t, dir, pub)
	}
}

func TestMalformedCheckpointRejected(t *testing.T) {
	good, _, _, _ := prunedChain(t, 10, 4)
	raw, _ := os.ReadFile(filepath.Join(good, CheckpointFile))
	cases := map[string][]byte{
		"unknown field": []byte(strings.Replace(string(raw), `"version":1`, `"version":1,"extra":1`, 1)),
		"trailing":      append(append([]byte(nil), raw...), []byte(`{}`)...),
		"oversized":     []byte(strings.Repeat(" ", 5000) + string(raw)),
		"garbage":       []byte("nope"),
	}
	for name, body := range cases {
		dir, pub, _, _ := prunedChain(t, 10, 4)
		os.WriteFile(filepath.Join(dir, CheckpointFile), body, 0o600)
		t.Run(name, func(t *testing.T) { wantCovered(t, dir, pub) })
	}
	// A symlink to a valid checkpoint is refused.
	dir, pub, _, _ := prunedChain(t, 10, 4)
	real := filepath.Join(t.TempDir(), "real.json")
	os.Rename(filepath.Join(dir, CheckpointFile), real)
	os.Symlink(real, filepath.Join(dir, CheckpointFile))
	wantCovered(t, dir, pub)
}

// A crash after the checkpoint is written but before (or part way through)
// deleting the pruned batches must still verify: the checkpoint is written for
// the new anchor FIRST, so missing batches are never seen without cover.
func TestCrashBetweenCheckpointAndDeleteStillVerifies(t *testing.T) {
	for _, after := range []int{0, 1} { // crash before removing file 0 / file 1
		dir, pub, _, c := prunedChain(t, 4, 0)
		boom := errors.New("injected crash")
		c.pruneHook = func(i int) error {
			if i == after {
				return boom
			}
			return nil
		}
		c.MaxBatches = 2
		if err := c.rotateLocked(); !errors.Is(err, boom) {
			t.Fatalf("hook did not fire: %v", err)
		}
		files, _ := batchFiles(dir)
		if len(files) != 4-after {
			t.Fatalf("after=%d files=%d", after, len(files))
		}
		if _, err := Verify(dir, pub); err != nil {
			t.Fatalf("crash state (after=%d) does not verify: %v", after, err)
		}
	}
}

// If the checkpoint cannot be written, nothing is deleted (fail closed).
func TestCheckpointWriteFailureDeletesNothing(t *testing.T) {
	dir, pub, _, c := prunedChain(t, 4, 0)
	// A directory squatting on the temp name makes the write fail.
	if err := os.Mkdir(filepath.Join(dir, CheckpointFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	c.MaxBatches = 2
	if err := c.rotateLocked(); err == nil {
		t.Fatal("rotate reported success")
	}
	if files, _ := batchFiles(dir); len(files) != 4 {
		t.Fatalf("deleted despite failed checkpoint: %d files", len(files))
	}
	if _, err := Verify(dir, pub); err != nil {
		t.Fatal(err)
	}
}

// A failed prune must be VISIBLE. rotateLocked's error used to be discarded, so a
// failing checkpoint write silently stopped pruning and the chain grew without
// bound (the same shape as the disk-full incidents).
func TestPruneFailureIsRecordedNotDiscarded(t *testing.T) {
	_, _, _, c := prunedChain(t, 2, 0)
	if msg, at := c.LastPruneError(); msg != "" || !at.IsZero() {
		t.Fatalf("a healthy chain reports a prune error: %q", msg)
	}
	boom := errors.New("injected prune failure")
	c.pruneHook = func(int) error { return boom }
	c.MaxBatches = 1
	addN(t, c, 2) // each finalized batch triggers a prune attempt that fails
	msg, at := c.LastPruneError()
	if !strings.Contains(msg, "injected prune failure") || at.IsZero() {
		t.Fatalf("the prune failure was discarded: %q", msg)
	}
}
