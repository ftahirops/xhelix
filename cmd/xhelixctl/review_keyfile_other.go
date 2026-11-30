//go:build !linux

package main

import (
	"fmt"
	"os"
)

// openKeyFile: non-Linux builds only keep go build green; refuse symlinks
// by Lstat before opening.
func openKeyFile(path string) (*os.File, error) {
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("key file must be a regular file, not a symlink or device")
	}
	return os.Open(path)
}

// checkKeyOwner is Linux-only (the daemon and its operators are Linux-only);
// non-Linux builds exist to keep go build green.
func checkKeyOwner(os.FileInfo) error { return nil }
