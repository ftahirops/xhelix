//go:build linux

package baseline

import (
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
)

func databaseVolumeFile(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, fmt.Errorf("database-volume state must be daemon-owned regular private-writer file")
	}
	return f, nil
}
func lockDatabaseVolume(path string) (func(), error) {
	f, err := databaseVolumeFile(path, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
func readDatabaseVolume(path string, max int) ([]byte, error) {
	f, err := databaseVolumeFile(path, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, fmt.Errorf("database-volume state exceeds byte budget")
	}
	return raw, nil
}
