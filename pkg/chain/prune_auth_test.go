package chain

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Independent review finding (2026-12-24). The daemon used to read whatever was
// the first retained batch on disk and sign a checkpoint over its PrevHash.
// Someone with file access (no key needed) could delete the oldest batches, wait
// for the next prune, and the daemon would turn that deletion into a signed,
// legitimate-looking state. The range being certified must be authenticated first.

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	files, err := batchFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

func TestPruneRefusesToCertifyADeletedPrefix(t *testing.T) {
	dir, pub, _, c := prunedChain(t, 6, 0)
	files, _ := batchFiles(dir)
	for _, f := range files[:2] { // attacker removes the two oldest batches
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	before := countFiles(t, dir)
	c.MaxBatches = 2
	err := c.rotateLocked()
	if err == nil || !strings.Contains(err.Error(), "refusing to certify") {
		t.Fatalf("the prune certified a chain with a deleted prefix: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, CheckpointFile)); serr == nil {
		t.Fatal("a checkpoint was written over a chain that does not verify")
	}
	if got := countFiles(t, dir); got != before {
		t.Fatalf("files were deleted (%d -> %d) although certification was refused", before, got)
	}
	if _, verr := Verify(dir, pub); verr == nil {
		t.Fatal("the deleted prefix is no longer detected")
	}
}

func TestPruneRefusesToCertifyATamperedBatch(t *testing.T) {
	dir, _, _, c := prunedChain(t, 6, 0)
	files, _ := batchFiles(dir)
	raw, err := os.ReadFile(files[1])
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-3] ^= 0xff // flip a body byte of a batch inside the range to be pruned
	if err := os.WriteFile(files[1], raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c.MaxBatches = 3
	if err := c.rotateLocked(); err == nil || !strings.Contains(err.Error(), "refusing to certify") {
		t.Fatalf("a tampered batch was certified: %v", err)
	}
	if got := countFiles(t, dir); got != 6 {
		t.Fatalf("files deleted: %d left", got)
	}
}

// A chain pruned by an older build has no checkpoint: that can be legacy OR a
// deletion plus a deleted checkpoint, which no code can tell apart. So the daemon
// NEVER adopts it (there is no standing flag any more); the operator runs the
// offline Adopt once.
func TestLegacyPrunedChainIsAdoptedOnlyOffline(t *testing.T) {
	dir, pub, priv, c := prunedChain(t, 8, 0)
	files, _ := batchFiles(dir)
	for _, f := range files[:3] { // what an old build's pruning left behind
		os.Remove(f)
	}
	c.MaxBatches = 3
	if err := c.rotateLocked(); err == nil {
		t.Fatal("the daemon certified a chain with an unanchored prefix")
	}
	if err := Adopt(dir, priv); err != nil {
		t.Fatalf("offline adoption failed: %v", err)
	}
	if err := c.rotateLocked(); err != nil {
		t.Fatalf("prune after adoption: %v", err)
	}
	if n, err := Verify(dir, pub); err != nil || n != 3 {
		t.Fatalf("after adoption: n=%d err=%v", n, err)
	}
	if err := Adopt(dir, priv); err == nil {
		t.Fatal("a second adopt must find nothing to adopt")
	}
}

// F8: an attacker who deletes the prefix AND checkpoint.json is not laundered by
// the daemon's next prune, whatever config the daemon runs with.
func TestDeletedPrefixAndCheckpointIsNotLaundered(t *testing.T) {
	dir, pub, _, c := prunedChain(t, 10, 4)
	files, _ := batchFiles(dir)
	os.Remove(files[0])
	os.Remove(filepath.Join(dir, CheckpointFile))
	addN(t, c, 6) // triggers prunes
	if _, err := Verify(dir, pub); err == nil {
		t.Fatal("deletion of prefix + checkpoint was laundered into a verifying chain")
	}
	if _, err := os.Stat(filepath.Join(dir, CheckpointFile)); err == nil {
		t.Fatal("daemon signed a new checkpoint over an unauthenticated prefix")
	}
}

// A checkpoint that does not match the chain on disk (here a later-looking one, signed with the real key) is never signed over: the prune is refused.
func TestPruneRefusesAnUnreconcilableCheckpoint(t *testing.T) {
	dir, _, priv, c := prunedChain(t, 8, 4)
	cur, _ := os.ReadFile(filepath.Join(dir, CheckpointFile))
	if len(cur) == 0 {
		t.Fatal("setup: no checkpoint")
	}
	// a LATER-looking checkpoint, signed with the real key
	if err := writeCheckpoint(dir, priv, [32]byte{9}, 99, time.Now()); err != nil {
		t.Fatal(err)
	}
	addN(t, c, 2)
	files, _ := batchFiles(dir)
	if len(files) <= 4 {
		t.Fatalf("pruning went ahead over a checkpoint it cannot reconcile: %d files", len(files))
	}
	_ = ed25519.PublicKey(nil)
}
