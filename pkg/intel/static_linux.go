//go:build linux

package intel

import (
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
)

func readStaticPolicy(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("absolute clean IOC policy path required")
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	parent := filepath.Dir(path)
	relative := parent[1:]
	if relative == "" {
		relative = "."
	}
	dir, err := unix.Openat2(root, relative, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, &os.PathError{Op: "open IOC policy directory", Path: parent, Err: err}
	}
	defer unix.Close(dir)
	var directory unix.Stat_t
	if unix.Fstat(dir, &directory) != nil || directory.Mode&0022 != 0 || (directory.Uid != 0 && directory.Uid != uint32(os.Geteuid())) {
		return nil, fmt.Errorf("untrusted IOC policy directory")
	}
	fd, err := unix.Openat2(dir, filepath.Base(path), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, &os.PathError{Op: "open IOC policy", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), "ioc-policy")
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Mode&07000 != 0 || st.Nlink != 1 || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) || st.Size < 0 || st.Size > 4<<20 {
		return nil, fmt.Errorf("untrusted or oversized IOC policy file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return nil, fmt.Errorf("IOC policy read unavailable or oversized")
	}
	return raw, nil
}
