//go:build linux

package egressguard

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A cgroup that is "gone" from the dedicated root but still exists elsewhere
// must NOT be pruned: pruning would uncage a live workload.
func TestVanishedForSure(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	err := vanishedForSure(root, uint64(st.Ino))
	if err == nil || !strings.Contains(err.Error(), "still exists") {
		t.Fatalf("an id that exists under the system root was declared vanished: %v", err)
	}
	if err := vanishedForSure(root, 1<<62); err != nil {
		t.Fatalf("an id that exists nowhere must be prunable: %v", err)
	}
	// uncertainty refuses: a root that cannot be read is not 'gone'
	if err := vanishedForSure(filepath.Join(root, "missing"), 7); err == nil {
		t.Fatal("an unreadable system root was treated as 'gone'")
	}
}

func TestRequireCgroup2RefusesAnOrdinaryDirectory(t *testing.T) {
	if err := requireCgroup2(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a cgroup2 mount") {
		t.Fatalf("a plain directory passed as the dedicated cgroup root: %v", err)
	}
	if err := requireCgroup2("/sys/fs/cgroup"); err != nil {
		t.Skipf("this host does not mount cgroup2 at /sys/fs/cgroup: %v", err)
	}
}
