//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openKeyFile opens the key once, refusing to follow a symlink and never
// blocking on a FIFO; all further checks are made on the returned descriptor.
func openKeyFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("key file must be a regular file, not a symlink or device")
		}
		return nil, err
	}
	return f, nil
}

// checkKeyOwner refuses a key file not owned by the invoking user.
func checkKeyOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine key file owner")
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("key file is owned by uid %d, not by you (uid %d)", st.Uid, os.Geteuid())
	}
	return nil
}
