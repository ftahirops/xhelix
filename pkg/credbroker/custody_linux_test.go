//go:build linux

package credbroker

import (
	"bytes"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentMasterKeyPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	const n = 16
	keys := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func(i int) { defer wg.Done(); keys[i], errs[i] = LoadOrCreateMasterKey(path) }(i)
	}
	wg.Wait()
	for i := range keys {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if !bytes.Equal(keys[0], keys[i]) {
			t.Fatal("competing key replaced published key")
		}
	}
	read, err := ReadMasterKey(path)
	if err != nil || !bytes.Equal(read, keys[0]) {
		t.Fatal("published key mismatch", err)
	}
}
func TestMasterKeyCustodyRejectsInvalidFiles(t *testing.T) {
	for _, kind := range []string{"zero", "short", "public", "symlink", "fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "key")
			key := bytes.Repeat([]byte{7}, 32)
			switch kind {
			case "zero":
				key = make([]byte, 32)
			case "short":
				key = key[:31]
			case "symlink":
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, key, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "zero" || kind == "short" || kind == "public" {
				if err := os.WriteFile(path, key, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "public" {
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadOrCreateMasterKey(path); err == nil {
				t.Fatal("invalid custody accepted")
			}
		})
	}
}
