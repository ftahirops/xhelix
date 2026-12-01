package imagecache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func diskRow(t *testing.T, c *Cache, path string) (sha string, first, last int64, rows int) {
	t.Helper()
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM images_v2 WHERE path=?`, path).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows == 1 {
		if err := c.db.QueryRow(`SELECT sha256, first_seen, last_seen FROM images_v2 WHERE path=?`, path).Scan(&sha, &first, &last); err != nil {
			t.Fatal(err)
		}
	}
	return
}

// Re-executing an unchanged binary must not rewrite its cache row (each
// rewrite is a synchronous commit on the dispatch goroutine), while the digest
// is still computed from the file's bytes every time.
func TestComputeDoesNotRewriteUnchangedImageRow(t *testing.T) {
	c, err := Open(filepath.Join(t.TempDir(), "images.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bin := filepath.Join(t.TempDir(), "app")
	content := []byte("#!/bin/true\nfirst build\n")
	if err := os.WriteFile(bin, content, 0o755); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(content)
	img1, err := c.Compute(context.Background(), bin)
	if err != nil {
		t.Fatal(err)
	}
	sha, first, last, rows := diskRow(t, c, bin)
	if rows != 1 || sha != hex.EncodeToString(want[:]) || img1.SHA256 != sha || !img1.Verified {
		t.Fatalf("first Compute: rows=%d sha=%s img=%+v", rows, sha, img1)
	}
	for i := 0; i < 50; i++ {
		time.Sleep(time.Millisecond)
		img, err := c.Compute(context.Background(), bin)
		if err != nil {
			t.Fatal(err)
		}
		if img.SHA256 != sha || !img.Verified || img.Path != bin {
			t.Fatalf("repeat %d returned %+v", i, img)
		}
	}
	sha2, first2, last2, rows2 := diskRow(t, c, bin)
	if rows2 != 1 || sha2 != sha || first2 != first || last2 != last {
		t.Fatalf("unchanged image row was rewritten: first %d->%d last %d->%d rows=%d", first, first2, last, last2, rows2)
	}

	// A stale last_seen IS refreshed, and first_seen is preserved.
	old := diskRefreshInterval
	diskRefreshInterval = 0
	defer func() { diskRefreshInterval = old }()
	time.Sleep(2 * time.Millisecond)
	if _, err := c.Compute(context.Background(), bin); err != nil {
		t.Fatal(err)
	}
	_, first3, last3, rows3 := diskRow(t, c, bin)
	if rows3 != 1 || last3 <= last || first3 != first {
		t.Fatalf("refresh: first %d->%d last %d->%d rows=%d (want last advanced, first kept)", first, first3, last, last3, rows3)
	}
}

// The digest is never taken from the cache: if the bytes change, the new
// digest is returned and recorded, even when the cached identity tokens are
// forced to look identical.
func TestComputeAlwaysHashesAndRecordsChangedContent(t *testing.T) {
	c, err := Open(filepath.Join(t.TempDir(), "images.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bin := filepath.Join(t.TempDir(), "app")
	if err := os.WriteFile(bin, []byte("version one"), 0o755); err != nil {
		t.Fatal(err)
	}
	img1, err := c.Compute(context.Background(), bin)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a filesystem whose identity tokens did not move across an
	// in-place rewrite: make the cached entry for the CURRENT identity carry
	// the old digest, then change the content and restore mtime.
	st, _ := os.Stat(bin)
	if err := os.WriteFile(bin, []byte("version TWO"), 0o755); err != nil { // same size
		t.Fatal(err)
	}
	if err := os.Chtimes(bin, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	st2, _ := os.Stat(bin)
	dev, ino, chg, err := fileIdentity(st2)
	if err != nil {
		t.Fatal(err)
	}
	stale := *img1
	stale.ChangeNS = chg
	c.mu.Lock()
	c.putMemLocked(imageKey(bin, st2.ModTime(), st2.Size(), dev, ino, chg), &stale)
	c.mu.Unlock()

	img2, err := c.Compute(context.Background(), bin)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("version TWO"))
	if img2.SHA256 != hex.EncodeToString(want[:]) || img2.SHA256 == img1.SHA256 {
		t.Fatalf("Compute returned a cached digest for changed content: %s", img2.SHA256)
	}
	var recorded string
	if err := c.db.QueryRow(`SELECT sha256 FROM images_v2 WHERE path=? AND change_ns=?`, bin, chg).Scan(&recorded); err != nil || recorded != img2.SHA256 {
		t.Fatalf("changed content was not recorded: %q %v", recorded, err)
	}
}
