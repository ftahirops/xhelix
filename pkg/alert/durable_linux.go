//go:build linux

package alert

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

func prepareDurableJournal(path string) error {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	var parent unix.Stat_t
	if err := unix.Lstat(filepath.Dir(path), &parent); err != nil {
		return err
	}
	if !dir.IsDir() || parent.Uid != uint32(os.Geteuid()) || dir.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("durable alert directory must not be writable by group/world")
	}
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return fmt.Errorf("durable alert journal must be daemon-owned regular protected file")
	}
	return nil
}
