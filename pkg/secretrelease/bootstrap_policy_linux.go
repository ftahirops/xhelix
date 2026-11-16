//go:build linux

package secretrelease

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// readBootstrapArtifact pins each checked ancestor and the final regular inode.
// A root-owned sticky ancestor (e.g. /tmp) is allowed, never a writable policy
// parent. Trusted/root mutation of an already opened inode remains possible;
// this is bounded local custody, not immutable or rollback-proof provenance.
func readBootstrapArtifact(path string, limit int, private bool) ([]byte, error) {
	if !bootstrapPath(path) || limit < 1 || limit > 32<<20 {
		return nil, fmt.Errorf("bounded absolute bootstrap artifact path required")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			return nil, err
		}
		lastParent := i == len(parts)-1
		trusted := st.Uid == 0 || st.Uid == uint32(os.Geteuid())
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || !trusted || st.Mode&07000&^uint32(unix.S_ISVTX) != 0 || st.Mode&0022 != 0 && !(st.Uid == 0 && st.Mode&unix.S_ISVTX != 0 && !lastParent) {
			return nil, fmt.Errorf("unsafe bootstrap ancestor custody")
		}
		flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if !lastParent {
			flags |= unix.O_DIRECTORY
		}
		next, e := unix.Openat(fd, part, flags, 0)
		if e != nil {
			return nil, e
		}
		unix.Close(fd)
		fd = next
	}
	var before unix.Stat_t
	if err = unix.Fstat(fd, &before); err != nil {
		return nil, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 && before.Uid != uint32(os.Geteuid()) || before.Mode&0022 != 0 || before.Mode&07000 != 0 || before.Nlink != 1 || before.Size < 0 || before.Size > int64(limit) || private && before.Mode&0077 != 0 {
		return nil, fmt.Errorf("unsafe bootstrap regular artifact")
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err = unix.Fstatfs(proc, &fs); err != nil {
		return nil, err
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, fmt.Errorf("bootstrap descriptor reopen requires procfs")
	}
	readable, err := unix.Openat(proc, strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(readable), filepath.Base(path))
	defer file.Close()
	var actual unix.Stat_t
	if err = unix.Fstat(readable, &actual); err != nil {
		return nil, err
	}
	if !sameBootstrapStamp(actual, before) {
		return nil, fmt.Errorf("bootstrap artifact changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("bootstrap artifact exceeds byte budget")
	}
	var after unix.Stat_t
	if err = unix.Fstat(readable, &after); err != nil {
		return nil, err
	}
	if !sameBootstrapStamp(before, after) {
		return nil, fmt.Errorf("bootstrap artifact changed during read")
	}
	return raw, nil
}

func sameBootstrapStamp(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
