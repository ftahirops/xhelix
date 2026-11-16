//go:build linux

package baseline

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateEvidenceDirectoryRejectsUnsafeExistingPaths(t *testing.T) {
	for _, mode := range []string{"safe", "group-write", "world-write", "sticky-leaf", "setgid-leaf", "symlink-leaf", "symlink-ancestor", "file", "writable-ancestor", "relative", "unclean", "root"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			leaf := filepath.Join(root, "evidence")
			if err := os.Mkdir(leaf, 0700); err != nil {
				t.Fatal(err)
			}
			path := leaf
			switch mode {
			case "group-write":
				if err := os.Chmod(leaf, 0770); err != nil {
					t.Fatal(err)
				}
			case "world-write":
				if err := os.Chmod(leaf, 0702); err != nil {
					t.Fatal(err)
				}
			case "sticky-leaf":
				if err := os.Chmod(leaf, 0700|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
			case "setgid-leaf":
				if err := os.Chmod(leaf, 0700|os.ModeSetgid); err != nil {
					t.Fatal(err)
				}
			case "symlink-leaf":
				path = filepath.Join(root, "alias")
				if err := os.Symlink(leaf, path); err != nil {
					t.Fatal(err)
				}
			case "symlink-ancestor":
				path = filepath.Join(root, "alias", "nested")
				if err := os.Mkdir(filepath.Join(leaf, "nested"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(leaf, filepath.Join(root, "alias")); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.Remove(leaf); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(leaf, []byte("not a directory"), 0600); err != nil {
					t.Fatal(err)
				}
			case "writable-ancestor":
				if err := os.Chmod(root, 0777); err != nil {
					t.Fatal(err)
				}
			case "relative":
				path = "evidence"
			case "unclean":
				path = leaf + "/../evidence"
			case "root":
				path = "/"
			}
			err := ValidateEvidenceDirectory(path)
			if (err == nil) != (mode == "safe") {
				t.Fatalf("%s custody result: %v", mode, err)
			}
			if mode != "safe" {
				if store, err := NewStore(path, nil); err == nil {
					store.Stop()
					t.Fatal("unsafe existing path accepted by store")
				}
			}
		})
	}
}

func TestNewEvidenceDirectoryCreationDoesNotTraverseUnsafeParents(t *testing.T) {
	for _, mode := range []string{"safe", "writable", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "parent")
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(parent, "one", "two")
			switch mode {
			case "writable":
				if err := os.Chmod(parent, 0777); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				alias := filepath.Join(root, "alias")
				if err := os.Symlink(parent, alias); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(alias, "one", "two")
			}
			store, err := NewStore(path, nil)
			if mode == "safe" {
				if err != nil {
					t.Fatal(err)
				}
				store.Stop()
				if err := ValidateEvidenceDirectory(path); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0700 {
					t.Fatal("created evidence permissions invalid", info, err)
				}
			} else {
				if err == nil {
					store.Stop()
					t.Fatal("unsafe creation succeeded")
				}
				if _, err := os.Stat(filepath.Join(parent, "one")); !os.IsNotExist(err) {
					t.Fatal("unsafe parent was modified before validation", err)
				}
			}
		})
	}
}

func TestValidationDoesNotCreateMissingEvidenceDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	if err := ValidateEvidenceDirectory(path); !os.IsNotExist(err) {
		t.Fatal("missing directory should remain unavailable", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("read-only validation created evidence directory", err)
	}
}

func TestRootOwnedStickyAncestorPermitsProtectedChildButNotLeaf(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("constructing a root-owned sticky fixture requires root")
	}
	root := t.TempDir()
	shared := filepath.Join(root, "sticky")
	if err := os.Mkdir(shared, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(shared, "private", "history")
	store, err := NewStore(path, nil)
	if err != nil {
		t.Fatal("root sticky ancestor rejected protected child", err)
	}
	store.Stop()
	if err := ValidateEvidenceDirectory(path); err != nil {
		t.Fatal(err)
	}
	if err := ValidateEvidenceDirectory(shared); err == nil {
		t.Fatal("sticky writable evidence leaf accepted")
	}
}

func TestForeignOwnedLeafAndAncestorRejected(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("foreign ownership fixtures require root")
	}
	for _, mode := range []string{"leaf", "ancestor"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "parent")
			leaf := filepath.Join(parent, "evidence")
			if err := os.MkdirAll(leaf, 0700); err != nil {
				t.Fatal(err)
			}
			changed := leaf
			if mode == "ancestor" {
				changed = parent
			}
			if err := os.Chown(changed, 65534, -1); err != nil {
				t.Skipf("foreign ownership fixture unavailable: %v", err)
			}
			defer func() {
				if err := os.Chown(changed, 0, -1); err != nil {
					t.Error(err)
				}
			}()
			if err := ValidateEvidenceDirectory(leaf); err == nil {
				t.Fatal("foreign-owned evidence custody accepted")
			}
			if store, err := NewStore(leaf, nil); err == nil {
				store.Stop()
				t.Fatal("store accepted foreign owner")
			}
		})
	}
}
