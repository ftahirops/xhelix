//go:build linux

package credbroker

import (
	"bytes"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
)

func protectedParent(path string) error {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Dir(path), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return fmt.Errorf("credential parent must be daemon/operator owned and not group/world writable")
	}
	return nil
}
func protectedRead(path string, max int, private bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("regular credential file required")
	}
	if private && (st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0) {
		return nil, fmt.Errorf("master key must be owner-private and owned by current daemon/operator")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, fmt.Errorf("credential file exceeds size budget")
	}
	return raw, nil
}
func ReadMasterKey(path string) ([]byte, error) {
	if err := protectedParent(path); err != nil {
		return nil, err
	}
	raw, err := protectedRead(path, 32, true)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) {
		return nil, fmt.Errorf("invalid/zero master key; explicit recovery required")
	}
	return raw, nil
}
func loadOrCreateMasterKey(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	existing, err := ReadMasterKey(path)
	if err == nil {
		return existing, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := GenerateMasterKey()
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".credbroker-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(key); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Link publishes exactly once, never overwriting another process's key.
	if err := os.Link(tmp.Name(), path); err != nil {
		clear(key)
		if os.IsExist(err) {
			return ReadMasterKey(path)
		}
		return nil, err
	}
	if err := syncCredentialDir(filepath.Dir(path)); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}
func readSealedBytes(path string) ([]byte, error) { return protectedRead(path, MaxSealedBytes, false) }
func syncCredentialDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
