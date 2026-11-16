//go:build linux

package baseline

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ValidateEvidenceDirectory checks point-in-time directory custody. The leaf
// must belong to the daemon euid, with no group/other write or special mode bits.
// Every ancestor must belong to root/the daemon and disallow group/other writes,
// except root-owned sticky ancestors (e.g. /tmp), whose owned child names cannot
// be replaced by unrelated unprivileged users. The leaf has no sticky exception.
//
// Component traversal never follows symlinks. This does NOT retain descriptors
// for later history opens or attest file ownership, contents, signatures, mount
// provenance, or independent rollback. A trusted writer/root can change custody
// after this check; pinned-descriptor storage is still required to close that
// TOCTOU boundary. History callers must not represent this as authentication.
func ValidateEvidenceDirectory(path string) error {
	return walkEvidenceDirectory(path, false)
}

// Creation uses the same checked component traversal, rather than MkdirAll
// following an unsafe existing ancestor before custody validation can run.
func ensureEvidenceDirectory(path string) error { return walkEvidenceDirectory(path, true) }

func walkEvidenceDirectory(path string, create bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 || strings.ContainsRune(path, '\x00') {
		return fmt.Errorf("absolute clean non-root baseline evidence directory required")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open baseline evidence root", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	check := func(leaf bool) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return fmt.Errorf("baseline evidence component is not a directory")
		}
		own := st.Uid == uint32(os.Geteuid())
		if leaf {
			if !own || st.Mode&0022 != 0 || st.Mode&07000 != 0 {
				return fmt.Errorf("baseline evidence leaf has unsafe ownership or permissions")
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
		return &os.PathError{Op: "validate baseline evidence root", Path: path, Err: err}
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) && create {
			if err = unix.Mkdirat(fd, part, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				return &os.PathError{Op: "create baseline evidence directory", Path: path, Err: err}
			}
			next, err = unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			return &os.PathError{Op: "open baseline evidence directory", Path: path, Err: err}
		}
		_ = unix.Close(fd)
		fd = next
		if err := check(i == len(parts)-1); err != nil {
			return &os.PathError{Op: "validate baseline evidence directory", Path: path, Err: err}
		}
	}
	return nil
}
