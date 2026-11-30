package imagecache

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Bootstrap bindings are memory-only (never journaled) and carry their
// source; ComputeProcessExe hashes the running image of a live pid.
func TestBootstrapBindingIsMemoryOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, "images.db")
	c, err := openForBoot(db, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	img, err := c.ComputeProcessExe(context.Background(), uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("hash own image: %v", err)
	}
	id := ProcessIdentity{BootID: "boot-a", PID: 77, StartBootNS: 10, CGroupID: 3}
	if err := c.BindProcessExecutableBootstrap(id, 20, img); err != nil {
		t.Fatal(err)
	}
	got, ok := c.ProcessExecutableAt(id, 25)
	if !ok || got.SHA256 != img.SHA256 || got.Source != SourceProcBootstrap {
		t.Fatalf("binding %+v %v", got, ok)
	}
	if _, ok := c.ProcessExecutableAt(id, 15); ok {
		t.Fatal("bootstrap binding applied before the event it was made at")
	}
	c.Close()
	c2, err := openForBoot(db, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, ok := c2.ProcessExecutableAt(id, 25); ok {
		t.Fatal("bootstrap binding was journaled")
	}
}
