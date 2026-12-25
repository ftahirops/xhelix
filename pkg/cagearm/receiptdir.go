package cagearm

import (
	"fmt"
	"os"
	"syscall"
)

// CheckReceiptDir refuses a receipt directory that anyone but root (or the
// current effective user, for tests and rootless use) could modify: whoever can
// delete a receipt turns the plain start gate's "no receipt = never caged" into
// an open door. A directory that does not exist returns an error satisfying
// errors.Is(err, os.ErrNotExist) (nothing was ever armed); the caller decides
// what that means.
func CheckReceiptDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("receipt directory %s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("receipt directory %s has mode %o: must be 0700", dir, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("receipt directory %s is owned by uid %d: must be root", dir, st.Uid)
	}
	return nil
}
