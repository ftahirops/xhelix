package imagecache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestComputeHashesAndCaches(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	dir := t.TempDir()
	bin := filepath.Join(dir, "test-bin")
	if err := os.WriteFile(bin, []byte("hello world\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	img, err := c.Compute(ctx, bin)
	if err != nil {
		t.Fatal(err)
	}
	// "hello world\n" -> known sha256
	want := "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"
	if img.SHA256 != want {
		t.Errorf("sha = %q, want %q", img.SHA256, want)
	}

	// Second compute (no mtime change) should hit the cache.
	img2, err := c.Compute(ctx, bin)
	if err != nil {
		t.Fatal(err)
	}
	if img2.SHA256 != want {
		t.Errorf("cached sha = %q", img2.SHA256)
	}

	// Lookup should also find it.
	st, _ := os.Stat(bin)
	got, ok := c.Lookup(bin, st.ModTime())
	if !ok {
		t.Fatal("Lookup miss")
	}
	if got.SHA256 != want {
		t.Errorf("lookup sha = %q", got.SHA256)
	}
}

func TestComputeRehashesSamePathAndMtimeAfterInPlaceReplacement(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("first version"), 0o755); err != nil {
		t.Fatal(err)
	}
	firstInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.Compute(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Verified {
		t.Fatal("complete digest was not marked verified")
	}
	beforeContent, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("other version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, firstInfo.ModTime(), firstInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	afterDevice, afterInode, afterChangeNS, err := fileIdentity(afterInfo)
	if err != nil {
		t.Fatal(err)
	}
	afterContent, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("filesystem identity/content: before dev=%d ino=%d size=%d mtime_ns=%d ctime_ns=%d content=%q; after dev=%d ino=%d size=%d mtime_ns=%d ctime_ns=%d content=%q", first.Device, first.Inode, first.Size, first.Mtime.UnixNano(), first.ChangeNS, beforeContent, afterDevice, afterInode, afterInfo.Size(), afterInfo.ModTime().UnixNano(), afterChangeNS, afterContent)
	second, err := c.Compute(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("other version"))
	if second.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("digest reused stale executable content: got %s want %x; before dev=%d ino=%d size=%d mtime_ns=%d ctime_ns=%d content=%q; after dev=%d ino=%d size=%d mtime_ns=%d ctime_ns=%d content=%q", second.SHA256, want, first.Device, first.Inode, first.Size, first.Mtime.UnixNano(), first.ChangeNS, beforeContent, afterDevice, afterInode, afterInfo.Size(), afterInfo.ModTime().UnixNano(), afterChangeNS, afterContent)
	}
}

func TestComputeRejectsOversizeInsteadOfEmittingPrefixDigest(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	path := filepath.Join(t.TempDir(), "large-program")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxHashSize + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Compute(context.Background(), path); err == nil {
		t.Fatal("oversize executable received a misleading prefix digest")
	}
}

func TestComputeHonorsCanceledContext(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Compute(ctx, path); err == nil {
		t.Fatal("canceled hash unexpectedly succeeded")
	}
}

func TestDiskCachePruningRetainsNewestBoundedHistory(t *testing.T) {
	c, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := int64(1); i <= 3; i++ {
		_, err := c.db.Exec(`INSERT INTO images_v2(path,mtime_ns,size,device,inode,change_ns,sha256,first_seen,last_seen,package,verified) VALUES(?,?,?,?,?,?,?,?,?,?,1)`,
			filepath.Join("/bin", string(rune('a'+i))), i, 10, 1, i, i, fmt.Sprintf("%064x", i), i, i, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	c.diskMu.Lock()
	err = c.pruneDiskLocked(2)
	c.diskMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM images_v2`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 || c.diskRows.Load() != 2 {
		t.Fatalf("disk cache rows are not bounded: count=%d tracked=%d", count, c.diskRows.Load())
	}
	var old int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM images_v2 WHERE last_seen=1`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old != 0 {
		t.Fatal("oldest image identity was retained over newer records")
	}
}
