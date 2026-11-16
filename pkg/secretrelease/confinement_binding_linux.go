//go:build linux

package secretrelease

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const confinementBindingStateBudget = 4 << 20
const confinementBindingStateFile = "bindings-v2.json"

type confinementBindingStore struct {
	dir, lock                  int
	stamp                      unix.Stat_t
	failed, closed, ownsActive bool
}

func openConfinementBindingDisk(cfg AppArmorConfinementConfig) (confinementBindingDisk, ConfinementBindingState, error) {
	d := &confinementBindingStore{dir: -1, lock: -1}
	var empty ConfinementBindingState
	fail := func(err error) (confinementBindingDisk, ConfinementBindingState, error) {
		d.failed = true
		d.close()
		return nil, empty, err
	}
	var err error
	d.dir, err = openConfinementReceiptDirectory(cfg.BindingStoreDirectory)
	if err != nil {
		return fail(err)
	}
	var privateDir unix.Stat_t
	if unix.Fstat(d.dir, &privateDir) != nil || privateDir.Mode&0077 != 0 {
		return fail(fmt.Errorf("private root-owned binding directory required"))
	}
	d.lock, err = unix.Openat(d.dir, ".bindings-v2.lock", unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_RDWR, 0600)
	if err != nil {
		return fail(err)
	}
	var lockst unix.Stat_t
	if unix.Fstat(d.lock, &lockst) != nil || lockst.Uid != 0 || lockst.Mode&unix.S_IFMT != unix.S_IFREG || lockst.Mode&0077 != 0 || lockst.Mode&07000 != 0 || lockst.Nlink != 1 {
		return fail(fmt.Errorf("protected binding lock required"))
	}
	if err = unix.Flock(d.lock, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(fmt.Errorf("binding custody already owned: %w", err))
	}
	// Mark ownership before trusting retained state. A crash/ambiguous write
	// leaves this marker and requires independent archive/reprovisioning rather
	// than silently resuming a possibly rolled-back retirement.
	if err = d.createMarker(".bindings-v2.active"); err != nil {
		return fail(fmt.Errorf("binding session unclean or unavailable: %w", err))
	}
	d.ownsActive = true
	initialized, err := d.markerExists(".bindings-v2.initialized")
	if err != nil {
		return fail(err)
	}
	raw, stamp, err := d.readState()
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return fail(err)
	}
	if initialized != exists {
		return fail(fmt.Errorf("binding initialization/state disappeared or incomplete"))
	}
	state := ConfinementBindingState{Version: 2, NodeID: cfg.NodeID, BootID: cfg.BootID, Revision: 1, Records: []ConfinementBindingRecord{}}
	if !exists {
		var instance [32]byte
		if _, err = rand.Read(instance[:]); err != nil {
			return fail(err)
		}
		state.Instance = hex.EncodeToString(instance[:])
	}
	state.Hash = bindingStateHash(state)
	if exists {
		if err = strictBootstrapJSON(raw, &state); err != nil {
			return fail(err)
		}
		c := &AppArmorConfinement{cfg: cfg}
		if err = c.validateBindingState(state); err != nil {
			return fail(err)
		}
		d.stamp = stamp
	} else {
		if err = d.write(state); err != nil {
			return fail(err)
		}
		if err = d.createMarker(".bindings-v2.initialized"); err != nil {
			return fail(err)
		}
	}
	return d, state, nil
}
func (d *confinementBindingStore) syncDir() error {
	fd, err := unix.Openat(d.dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}
func (d *confinementBindingStore) createMarker(name string) error {
	fd, err := unix.Openat(d.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	_, err = f.Write([]byte("xhelix.confinement.binding.v2\n"))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = d.syncDir()
	}
	return err
}
func (d *confinementBindingStore) markerExists(name string) (bool, error) {
	raw, err := readConfinementAt(d.dir, name, 128, true)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if string(raw) != "xhelix.confinement.binding.v2\n" {
		return false, fmt.Errorf("invalid binding custody marker")
	}
	return true, nil
}
func (d *confinementBindingStore) readState() ([]byte, unix.Stat_t, error) {
	var before unix.Stat_t
	pin, err := unix.Openat(d.dir, confinementBindingStateFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, before, err
	}
	defer unix.Close(pin)
	if unix.Fstat(pin, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&0077 != 0 || before.Mode&07000 != 0 || before.Nlink != 1 || before.Size < 0 || before.Size > confinementBindingStateBudget {
		return nil, before, fmt.Errorf("unsafe binding state custody")
	}
	// Reopen the pinned regular inode, not a second traversal of the state name.
	proc, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, before, err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, before, fmt.Errorf("binding descriptor reopen requires procfs")
	}
	fd, err := unix.Openat(proc, fmt.Sprint(pin), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, before, err
	}
	f := os.NewFile(uintptr(fd), confinementBindingStateFile)
	defer f.Close()
	var actual unix.Stat_t
	if unix.Fstat(fd, &actual) != nil || !sameBootstrapStamp(before, actual) {
		return nil, before, fmt.Errorf("binding state changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, confinementBindingStateBudget+1))
	if err != nil || len(raw) > confinementBindingStateBudget {
		return nil, before, fmt.Errorf("binding state unreadable or oversized")
	}
	if unix.Fstat(fd, &actual) != nil || !sameBootstrapStamp(before, actual) {
		return nil, before, fmt.Errorf("binding state changed during read")
	}
	return raw, before, nil
}
func (d *confinementBindingStore) check() error {
	if d.closed || d.failed {
		return fmt.Errorf("binding custody closed or failed")
	}
	var dir, lock unix.Stat_t
	if unix.Fstat(d.dir, &dir) != nil || dir.Uid != 0 || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Mode&0077 != 0 || dir.Mode&07000 != 0 || unix.Fstat(d.lock, &lock) != nil || lock.Nlink != 1 || lock.Uid != 0 || lock.Mode&unix.S_IFMT != unix.S_IFREG || lock.Mode&0077 != 0 || lock.Mode&07000 != 0 {
		return fmt.Errorf("binding directory/lock custody changed")
	}
	for _, name := range []string{".bindings-v2.active", ".bindings-v2.initialized"} {
		ok, err := d.markerExists(name)
		if err != nil || !ok {
			return fmt.Errorf("binding lifecycle marker unavailable")
		}
	}
	fd, err := unix.Openat(d.dir, confinementBindingStateFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !sameBootstrapStamp(st, d.stamp) {
		return fmt.Errorf("binding state custody changed outside owner")
	}
	return nil
}
func (d *confinementBindingStore) write(state ConfinementBindingState) (err error) {
	if d.closed || d.failed {
		return fmt.Errorf("binding custody unavailable")
	}
	defer func() {
		if err != nil {
			d.failed = true
		}
	}()
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > confinementBindingStateBudget {
		return fmt.Errorf("binding state exceeds durable budget")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := ".bindings-" + hex.EncodeToString(nonce[:]) + ".tmp"
	fd, err := unix.Openat(d.dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(d.dir, name, 0)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = unix.Renameat(d.dir, name, d.dir, confinementBindingStateFile); err != nil {
		return err
	}
	if err = d.syncDir(); err != nil {
		return err
	}
	var st unix.Stat_t
	fd, err = unix.Openat(d.dir, confinementBindingStateFile, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	err = unix.Fstat(fd, &st)
	unix.Close(fd)
	if err != nil {
		return err
	}
	d.stamp = st
	return nil
}
func (d *confinementBindingStore) close() error {
	if d.closed {
		return nil
	}
	d.closed = true
	var result error
	if d.ownsActive && !d.failed {
		if err := unix.Unlinkat(d.dir, ".bindings-v2.active", 0); err != nil {
			result = err
		} else {
			result = d.syncDir()
		}
	}
	if d.lock >= 0 {
		unix.Flock(d.lock, unix.LOCK_UN)
		if err := unix.Close(d.lock); result == nil {
			result = err
		}
		d.lock = -1
	}
	if d.dir >= 0 {
		if err := unix.Close(d.dir); result == nil {
			result = err
		}
		d.dir = -1
	}
	return result
}

func (d *confinementBindingStore) fail() { d.failed = true }
