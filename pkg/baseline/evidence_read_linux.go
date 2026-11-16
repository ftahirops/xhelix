//go:build linux

package baseline

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// openEvidenceFile pins a regular file beneath a descriptor-walked evidence
// directory. Metadata is checked on both the O_PATH object and actual readable
// descriptor. O_PATH rejects FIFO/device/symlink inputs before opening for I/O.
// Reopening the retained descriptor through real procfs binds the same object
// even if a trusted writer renames its pathname during open.
//
// This establishes local file custody, not signatures, immutable contents,
// independent mount provenance, all-file snapshot isolation or rollback safety.
// Existing write-capable descriptors or trusted writers can still modify the
// opened inode after checking; custody does not establish exclusive access.
func openEvidenceFile(dir, name string, limit int64) (*evidenceFile, error) {
	if limit <= 0 || limit > maxEvidenceFileBytes || name == "" || name == "." || name == ".." || len(name) > 255 || filepath.Base(name) != name || strings.ContainsRune(name, '\x00') {
		return nil, fmt.Errorf("bounded baseline evidence filename required")
	}
	root, err := openEvidenceRoot(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	pinned, err := unix.Openat(root, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "pin baseline evidence", Path: filepath.Join(dir, name), Err: err}
	}
	defer unix.Close(pinned)
	var before unix.Stat_t
	if err := unix.Fstat(pinned, &before); err != nil {
		return nil, err
	}
	if err := validateEvidenceFileStat(&before, limit); err != nil {
		return nil, err
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("baseline evidence descriptor reopen unavailable: %w", err)
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(proc, &fs); err != nil {
		return nil, err
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, fmt.Errorf("baseline evidence descriptor reopen requires procfs")
	}
	// The only followed link is this kernel descriptor link, never the evidence
	// entry or an application-supplied pathname.
	readable, err := unix.Openat(proc, strconv.Itoa(pinned), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var actual unix.Stat_t
	if err := unix.Fstat(readable, &actual); err != nil {
		unix.Close(readable)
		return nil, err
	}
	if err := validateEvidenceFileStat(&actual, limit); err != nil {
		unix.Close(readable)
		return nil, err
	}
	if before.Dev != actual.Dev || before.Ino != actual.Ino {
		unix.Close(readable)
		return nil, fmt.Errorf("baseline evidence descriptor identity changed")
	}
	file := os.NewFile(uintptr(readable), filepath.Join(dir, name))
	if file == nil {
		unix.Close(readable)
		return nil, fmt.Errorf("baseline evidence descriptor unavailable")
	}
	return &evidenceFile{file: file, reader: boundedEvidenceReader(file, limit)}, nil
}
func validateEvidenceFileStat(st *unix.Stat_t, limit int64) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("baseline evidence is not a regular file")
	}
	if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("baseline evidence has foreign ownership")
	}
	if st.Mode&0022 != 0 || st.Mode&07000 != 0 {
		return fmt.Errorf("baseline evidence has unsafe file permissions")
	}
	if st.Nlink != 1 {
		return fmt.Errorf("baseline evidence must have exactly one link")
	}
	if st.Size < 0 || st.Size > limit {
		return errEvidenceReadBudget
	}
	return nil
}

// openEvidenceRoot retains each checked directory object through traversal.
// This repeats custody validation on the opened descriptors instead of doing
// ValidateEvidenceDirectory followed by an unrelated absolute-path open.
func openEvidenceRoot(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 || strings.ContainsRune(path, '\x00') {
		return -1, fmt.Errorf("absolute clean non-root baseline evidence directory required")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	closeOnError := func(err error) (int, error) { unix.Close(fd); return -1, err }
	check := func(leaf bool) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		own := st.Uid == uint32(os.Geteuid())
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return fmt.Errorf("baseline evidence component is not a directory")
		}
		if leaf {
			if !own || st.Mode&0022 != 0 || st.Mode&07000 != 0 {
				return fmt.Errorf("baseline evidence leaf has unsafe custody")
			}
			return nil
		}
		if !own && st.Uid != 0 {
			return fmt.Errorf("baseline evidence ancestor has foreign ownership")
		}
		if st.Mode&0022 != 0 && !(st.Uid == 0 && st.Mode&unix.S_ISVTX != 0) {
			return fmt.Errorf("baseline evidence ancestor is writable by unrelated users")
		}
		return nil
	}
	if err := check(false); err != nil {
		return closeOnError(err)
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return closeOnError(err)
		}
		unix.Close(fd)
		fd = next
		if err := check(i == len(parts)-1); err != nil {
			return closeOnError(err)
		}
	}
	return fd, nil
}
