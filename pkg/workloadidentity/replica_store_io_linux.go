//go:build linux

package workloadidentity

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const replicaStoreByteLimit = 16 << 20
const replicaStoreFile = "replica-ledger-v2.json"
const replicaStoreMarker = "xhelix.replica.ledger.v2\n"

type replicaDisk struct {
	dir, lock                        int
	stamp                            unix.Stat_t
	hasState, active, failed, closed bool
}

// The directory must already exist. All I/O after this traversal is relative to
// retained descriptors. This protects against unprivileged path substitution;
// it does not defend against a privileged writer replacing the entire store.
func openReplicaDirectory(path string) (int, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 {
		return -1, fmt.Errorf("replica store requires an existing absolute protected root directory")
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		next, e := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, fmt.Errorf("replica directory traversal: %w", e)
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&06000 != 0 {
			unix.Close(fd)
			return -1, fmt.Errorf("replica directory ancestry is not protected")
		}
		leaf := index == len(parts)-1
		stickyAncestor := !leaf && st.Mode&unix.S_ISVTX != 0
		if (leaf && st.Mode&01077 != 0) || (!leaf && st.Mode&0022 != 0 && !stickyAncestor) {
			unix.Close(fd)
			return -1, fmt.Errorf("replica directory permissions are unsafe (mode %o, leaf %t)", st.Mode, leaf)
		}
	}
	return fd, nil
}
func replicaFileSafe(st unix.Stat_t, limit int64) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == 0 && st.Mode&07077 == 0 && st.Nlink == 1 && st.Size >= 0 && st.Size <= limit
}
func replicaSameStamp(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func (d *replicaDisk) sync() error {
	fd, e := unix.Openat(d.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}
func (d *replicaDisk) read(name string, limit int64) ([]byte, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, e := unix.Openat(d.dir, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, st, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if unix.Fstat(fd, &st) != nil || !replicaFileSafe(st, limit) {
		return nil, st, fmt.Errorf("replica file custody invalid")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, st, fmt.Errorf("replica file unreadable or oversized")
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || !replicaSameStamp(st, after) {
		return nil, st, fmt.Errorf("replica file changed during read")
	}
	return raw, st, nil
}
func (d *replicaDisk) marker(name string) (bool, error) {
	raw, _, e := d.read(name, 128)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if string(raw) != replicaStoreMarker {
		return false, fmt.Errorf("replica marker invalid")
	}
	return true, nil
}
func (d *replicaDisk) createMarker(name string) error {
	fd, e := unix.Openat(d.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	_, e = f.Write([]byte(replicaStoreMarker))
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = d.sync()
	}
	return e
}
func openReplicaDisk(path string) (*replicaDisk, []byte, error) {
	d := &replicaDisk{dir: -1, lock: -1}
	fail := func(e error) (*replicaDisk, []byte, error) { d.failed = true; d.release(); return nil, nil, e }
	var e error
	d.dir, e = openReplicaDirectory(path)
	if e != nil {
		return fail(e)
	}
	d.lock, e = unix.Openat(d.dir, ".replica-v2.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if e != nil {
		return fail(e)
	}
	var lock unix.Stat_t
	if unix.Fstat(d.lock, &lock) != nil || !replicaFileSafe(lock, 128) {
		return fail(fmt.Errorf("replica lock custody invalid"))
	}
	if e = unix.Flock(d.lock, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return fail(fmt.Errorf("replica store already owned: %w", e))
	}
	if e = d.createMarker(".replica-v2.active"); e != nil {
		return fail(fmt.Errorf("replica store session unclean or unavailable: %w", e))
	}
	d.active = true
	initialized, e := d.marker(".replica-v2.initialized")
	if e != nil {
		return fail(e)
	}
	raw, stamp, e := d.read(replicaStoreFile, replicaStoreByteLimit)
	exists := e == nil
	if e != nil && !os.IsNotExist(e) {
		return fail(e)
	}
	if initialized != exists {
		return fail(fmt.Errorf("replica ledger disappeared or initialization incomplete"))
	}
	d.hasState = exists
	d.stamp = stamp
	return d, raw, nil
}
func (d *replicaDisk) check() error {
	if d.closed || d.failed {
		return fmt.Errorf("replica disk unavailable")
	}
	var st unix.Stat_t
	if unix.Fstat(d.dir, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07077 != 0 || st.Nlink < 1 {
		return fmt.Errorf("replica directory custody changed")
	}
	if unix.Fstat(d.lock, &st) != nil || !replicaFileSafe(st, 128) {
		return fmt.Errorf("replica lock custody changed")
	}
	for _, name := range []string{".replica-v2.active", ".replica-v2.initialized"} {
		ok, e := d.marker(name)
		if e != nil || !ok {
			return fmt.Errorf("replica lifecycle marker missing or invalid")
		}
	}
	_, st, e := d.read(replicaStoreFile, replicaStoreByteLimit)
	if e != nil || !replicaSameStamp(st, d.stamp) {
		return fmt.Errorf("replica checkpoint changed outside owner")
	}
	return nil
}
func (d *replicaDisk) write(raw []byte) (err error) {
	if d.closed || d.failed || len(raw) == 0 || len(raw) > replicaStoreByteLimit {
		return fmt.Errorf("replica write unavailable or exceeds budget")
	}
	defer func() {
		if err != nil {
			d.failed = true
		}
	}()
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := ".replica-" + hex.EncodeToString(nonce[:]) + ".tmp"
	fd, err := unix.Openat(d.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(d.dir, name, 0)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	if err = unix.Renameat(d.dir, name, d.dir, replicaStoreFile); err != nil {
		return err
	}
	if err = d.sync(); err != nil {
		return fmt.Errorf("replica commit durability uncertain: %w", err)
	}
	_, stamp, err := d.read(replicaStoreFile, replicaStoreByteLimit)
	if err != nil {
		return err
	}
	d.stamp = stamp
	if !d.hasState {
		if err = d.createMarker(".replica-v2.initialized"); err != nil {
			return err
		}
		d.hasState = true
	}
	return nil
}
func (d *replicaDisk) release() {
	if d.lock >= 0 {
		unix.Close(d.lock)
		d.lock = -1
	}
	if d.dir >= 0 {
		unix.Close(d.dir)
		d.dir = -1
	}
	d.closed = true
}
func (d *replicaDisk) closeClean() error {
	if d.closed {
		return fmt.Errorf("replica disk already closed")
	}
	defer d.release()
	if d.failed {
		return fmt.Errorf("replica disk failed; active marker retained")
	}
	if e := d.check(); e != nil {
		d.failed = true
		return e
	}
	if e := unix.Unlinkat(d.dir, ".replica-v2.active", 0); e != nil {
		d.failed = true
		return e
	}
	if e := d.sync(); e != nil {
		d.failed = true
		_ = d.createMarker(".replica-v2.active")
		return fmt.Errorf("replica clean close durability uncertain: %w", e)
	}
	d.active = false
	return nil
}
