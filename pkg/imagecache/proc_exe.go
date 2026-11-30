package imagecache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// ComputeProcessExe hashes the executable image a live process is running,
// through an fd opened on /proc/<pid>/exe — the kernel's reference to the
// mapped file itself — never by re-resolving its path. A path swapped after
// exec (rename over, symlink flip) therefore cannot change what is hashed;
// an unlinked image ("<path> (deleted)") is still hashed from its inode.
//
// The returned Image.Path is the kernel's link text with any " (deleted)"
// suffix removed (display/comparison only). The result is NOT written to the
// path-keyed cache: the path may no longer refer to the hashed inode. A
// cached digest is reused only on an exact (path, mtime, size, dev, inode,
// ctime) identity match taken from the fd's own fstat.
//
// The caller is responsible for binding the result to the right process
// generation (start time + cgroup) — the pid may have been reused.
func (c *Cache) ComputeProcessExe(ctx context.Context, pid uint32) (*Image, error) {
	if c == nil {
		return nil, errors.New("imagecache: nil cache")
	}
	if ctx == nil {
		return nil, errors.New("imagecache: context required")
	}
	if pid == 0 {
		return nil, errors.New("imagecache: pid required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	link := "/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe"
	target, err := os.Readlink(link)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(link)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Re-read the link after open: an exec between Readlink and Open would
	// make the fd and the reported path disagree.
	if again, err := os.Readlink(link); err != nil || again != target {
		return nil, errors.New("imagecache: process image changed while opening")
	}
	path := strings.TrimSuffix(target, " (deleted)")
	if path == "" || !strings.HasPrefix(path, "/") || strings.ContainsRune(path, '\x00') {
		return nil, errors.New("imagecache: process image path unavailable")
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("imagecache: process image is not a regular file")
	}
	if st.Size() > MaxHashSize {
		return nil, fmt.Errorf("imagecache: executable size %d exceeds complete-hash limit %d", st.Size(), MaxHashSize)
	}
	device, inode, changeNS, err := fileIdentity(st)
	if err != nil {
		return nil, err
	}
	if img, ok := c.lookupIdentity(path, st.ModTime(), st.Size(), device, inode, changeNS); ok {
		cp := *img
		return &cp, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, st.Size()+1)}); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	deviceAfter, inodeAfter, changeAfter, err := fileIdentity(after)
	if err != nil {
		return nil, err
	}
	if st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) || device != deviceAfter || inode != inodeAfter || changeNS != changeAfter {
		return nil, errors.New("imagecache: executable changed while hashing")
	}
	now := time.Now().UTC()
	return &Image{Path: path, Mtime: st.ModTime(), Size: st.Size(), Device: device, Inode: inode, ChangeNS: changeNS, SHA256: hex.EncodeToString(h.Sum(nil)), FirstSeen: now, LastSeen: now, Verified: true}, nil
}
