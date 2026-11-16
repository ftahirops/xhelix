//go:build linux

package secretrelease

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const replicaOriginStateFile = "replica-origins-v3.json"
const replicaOriginActiveFile = ".replica-origins-v3.active"
const replicaOriginInitializedFile = ".replica-origins-v3.initialized"
const replicaOriginLockFile = ".replica-origins-v3.lock"
const replicaOriginMarker = "xhelix.replica.origin-store.v3\n"

type replicaOriginLinuxDisk struct {
	dir, lock                                         int
	path                                              string
	directory, lockStamp, stateStamp                  unix.Stat_t
	initialized, ownsActive, hasState, failed, closed bool
}

func openReplicaOriginDisk(path string) (replicaOriginDisk, []byte, bool, error) {
	d := &replicaOriginLinuxDisk{dir: -1, lock: -1, path: path}
	fail := func(e error) (replicaOriginDisk, []byte, bool, error) { _ = d.close(false); return nil, nil, false, e }
	var e error
	d.dir, e = openConfinementReceiptDirectory(path)
	if e != nil {
		return fail(e)
	}
	if unix.Fstat(d.dir, &d.directory) != nil || d.directory.Mode&0077 != 0 {
		return fail(fmt.Errorf("private root-owned native origin directory required"))
	}
	d.lock, e = unix.Openat(d.dir, replicaOriginLockFile, unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_RDWR, 0600)
	if e != nil {
		return fail(e)
	}
	if unix.Fstat(d.lock, &d.lockStamp) != nil || !replicaOriginProtectedFile(d.lockStamp) {
		return fail(fmt.Errorf("protected native origin lock required"))
	}
	if e = unix.Flock(d.lock, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return fail(fmt.Errorf("native origin writer custody already owned: %w", e))
	}
	if e = d.createMarker(replicaOriginActiveFile); e != nil {
		return fail(fmt.Errorf("native origin session unclean or unavailable: %w", e))
	}
	d.ownsActive = true
	d.initialized, e = d.markerExists(replicaOriginInitializedFile)
	if e != nil {
		return fail(e)
	}
	raw, stamp, e := d.readState()
	exists := e == nil
	if e != nil && !os.IsNotExist(e) {
		return fail(e)
	}
	if exists != d.initialized {
		return fail(fmt.Errorf("native origin initialization/state missing or incomplete"))
	}
	if exists {
		d.stateStamp = stamp
		d.hasState = true
	}
	return d, raw, !exists, nil
}
func replicaOriginProtectedFile(s unix.Stat_t) bool {
	return s.Uid == 0 && s.Mode&unix.S_IFMT == unix.S_IFREG && s.Mode&0077 == 0 && s.Mode&07000 == 0 && s.Nlink == 1
}
func (d *replicaOriginLinuxDisk) syncDir() error {
	fd, e := unix.Openat(d.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}
func (d *replicaOriginLinuxDisk) createMarker(name string) error {
	fd, e := unix.Openat(d.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	n, e := f.Write([]byte(replicaOriginMarker))
	if e == nil && n != len(replicaOriginMarker) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e == nil {
		e = d.syncDir()
	}
	return e
}
func (d *replicaOriginLinuxDisk) markerExists(name string) (bool, error) {
	raw, e := readConfinementAt(d.dir, name, 128, true)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if string(raw) != replicaOriginMarker {
		return false, fmt.Errorf("invalid native origin marker")
	}
	return true, nil
}
func (d *replicaOriginLinuxDisk) initialize() error {
	if d.closed || d.failed || d.initialized {
		return fmt.Errorf("native origin initialization unavailable")
	}
	if e := d.createMarker(replicaOriginInitializedFile); e != nil {
		d.failed = true
		return e
	}
	d.initialized = true
	return nil
}
func (d *replicaOriginLinuxDisk) readState() ([]byte, unix.Stat_t, error) {
	var stamp unix.Stat_t
	pin, e := unix.Openat(d.dir, replicaOriginStateFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, stamp, e
	}
	defer unix.Close(pin)
	if unix.Fstat(pin, &stamp) != nil || !replicaOriginProtectedFile(stamp) || stamp.Size < 0 || stamp.Size > maxReplicaOriginStoreBytes {
		return nil, stamp, fmt.Errorf("unsafe native origin state")
	}
	proc, e := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, stamp, e
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, stamp, fmt.Errorf("pinned origin read requires actual procfs")
	}
	fd, e := unix.Openat(proc, fmt.Sprint(pin), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, stamp, e
	}
	f := os.NewFile(uintptr(fd), replicaOriginStateFile)
	defer f.Close()
	var actual unix.Stat_t
	if unix.Fstat(fd, &actual) != nil || !sameBootstrapStamp(stamp, actual) {
		return nil, stamp, fmt.Errorf("origin state changed during open")
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxReplicaOriginStoreBytes+1))
	if e != nil || len(raw) > maxReplicaOriginStoreBytes {
		return nil, stamp, fmt.Errorf("origin state unreadable or oversized")
	}
	if unix.Fstat(fd, &actual) != nil || !sameBootstrapStamp(stamp, actual) {
		return nil, stamp, fmt.Errorf("origin state changed during read")
	}
	return raw, stamp, nil
}
func (d *replicaOriginLinuxDisk) check() error {
	if d.closed || d.failed || !d.initialized || !d.ownsActive {
		return fmt.Errorf("native origin custody closed or uncertain")
	}
	if e := d.checkDirectoryAndLock(); e != nil {
		return e
	}
	for _, name := range []string{replicaOriginActiveFile, replicaOriginInitializedFile} {
		ok, e := d.markerExists(name)
		if e != nil || !ok {
			return fmt.Errorf("native origin lifecycle marker unavailable")
		}
	}
	fd, e := unix.Openat(d.dir, replicaOriginStateFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !replicaOriginProtectedFile(st) || !sameBootstrapStamp(st, d.stateStamp) {
		return fmt.Errorf("origin checkpoint custody changed")
	}
	return nil
}
func (d *replicaOriginLinuxDisk) checkDirectoryAndLock() error {
	var dir, lock unix.Stat_t
	if unix.Fstat(d.dir, &dir) != nil || dir.Dev != d.directory.Dev || dir.Ino != d.directory.Ino || dir.Nlink == 0 || dir.Uid != 0 || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Mode&0077 != 0 || dir.Mode&07000 != 0 || unix.Fstat(d.lock, &lock) != nil || !replicaOriginProtectedFile(lock) || !sameBootstrapStamp(lock, d.lockStamp) {
		return fmt.Errorf("native origin directory/held-lock custody changed")
	}
	actual, e := openConfinementReceiptDirectory(d.path)
	if e != nil {
		return e
	}
	var path unix.Stat_t
	e = unix.Fstat(actual, &path)
	unix.Close(actual)
	if e != nil || path.Dev != dir.Dev || path.Ino != dir.Ino {
		return fmt.Errorf("native origin directory path replaced")
	}
	fd, e := unix.Openat(d.dir, replicaOriginLockFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var pathLock unix.Stat_t
	if unix.Fstat(fd, &pathLock) != nil || !sameBootstrapStamp(pathLock, lock) {
		return fmt.Errorf("native origin lock name replaced")
	}
	return nil
}
func (d *replicaOriginLinuxDisk) write(raw []byte) (result error) {
	if d.closed || d.failed || len(raw) == 0 || len(raw) > maxReplicaOriginStoreBytes {
		return fmt.Errorf("native origin write unavailable or oversized")
	}
	defer func() {
		if result != nil {
			d.failed = true
		}
	}()
	if e := d.checkDirectoryAndLock(); e != nil {
		return e
	}
	if d.initialized {
		if e := d.check(); e != nil {
			return e
		}
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	name := ".replica-origin-" + hex.EncodeToString(nonce[:]) + ".tmp"
	fd, e := unix.Openat(d.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(d.dir, name, 0)
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = unix.Renameat(d.dir, name, d.dir, replicaOriginStateFile); e != nil {
		return e
	}
	if e = d.syncDir(); e != nil {
		return e
	}
	fd, e = unix.Openat(d.dir, replicaOriginStateFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = unix.Fstat(fd, &d.stateStamp); e != nil {
		return e
	}
	if !replicaOriginProtectedFile(d.stateStamp) {
		return fmt.Errorf("origin replacement file custody invalid")
	}
	d.hasState = true
	return nil
}
func (d *replicaOriginLinuxDisk) close(clean bool) error {
	if d.closed {
		return nil
	}
	d.closed = true
	var result error
	if clean && !d.failed && d.ownsActive {
		if e := unix.Unlinkat(d.dir, replicaOriginActiveFile, 0); e != nil {
			result = e
		} else if e = d.syncDir(); e != nil {
			// Uncertain clean close must leave a durable refusal marker before unlock.
			restore := d.createMarker(replicaOriginActiveFile)
			result = errors.Join(e, restore)
		}
	}
	if d.lock >= 0 {
		result = errors.Join(result, unix.Flock(d.lock, unix.LOCK_UN), unix.Close(d.lock))
		d.lock = -1
	}
	if d.dir >= 0 {
		result = errors.Join(result, unix.Close(d.dir))
		d.dir = -1
	}
	return result
}
