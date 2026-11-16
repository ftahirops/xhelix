//go:build linux

package baseline

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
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

func readDatabaseFastJournal(path string) ([]byte, error) {
	f, err := databaseVolumeFile(path, unix.O_RDONLY)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > databaseFastJournalBytes {
		return nil, fmt.Errorf("database-volume fast journal exceeds byte cap")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(databaseFastJournalBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > databaseFastJournalBytes {
		return nil, fmt.Errorf("database-volume fast journal exceeds byte cap")
	}
	return raw, nil
}

func appendDatabaseFastJournal(path string, raw []byte, maxBytes int) (bool, error) {
	_, statErr := os.Lstat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return false, statErr
	}
	f, err := databaseVolumeFile(path, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if info.Size()+int64(len(raw)) > int64(maxBytes) {
		return false, errDatabaseFastJournalFull
	}
	n, err := f.Write(raw)
	if err != nil {
		return false, err
	}
	if n != len(raw) {
		return false, io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		return false, err
	}
	if created {
		if err := syncCheckpointDir(filepath.Dir(path)); err != nil {
			return false, err
		}
	}
	return true, nil
}

func resetDatabaseFastJournal(path string) error { return replaceDurable(path, nil) }
