//go:build linux

package workloadidentity

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type legacyReplicaCustody struct {
	disk *replicaDisk
	name string
	lock int
	// Close-only syscall fault seam; marker creation always uses actual disk.sync.
	syncDirectory                 func() error
	dirStamp, lockStamp           unix.Stat_t
	initialized, hasState, failed bool
	stamp, activeStamp            unix.Stat_t
}

func refuseLegacyReplicaMarkers(path string) error {
	for _, suffix := range []string{".replica-v2", ".replica-active"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			return fmt.Errorf("replica migration custody requires explicit protected trust configuration")
		}
	}
	return nil
}

func openLegacyReplicaCustody(path string, lockFD int) (*legacyReplicaCustody, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(filepath.Base(path)) > 200 {
		return nil, fmt.Errorf("absolute canonical bounded legacy checkpoint required")
	}
	fd, err := openReplicaDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	c := &legacyReplicaCustody{disk: &replicaDisk{dir: fd, lock: -1}, name: filepath.Base(path), lock: lockFD}
	c.syncDirectory = c.disk.sync
	fail := func(err error) (*legacyReplicaCustody, error) { _ = unix.Close(fd); return nil, err }
	if unix.Fstat(fd, &c.dirStamp) != nil || unix.Fstat(lockFD, &c.lockStamp) != nil || !replicaFileSafe(c.lockStamp, 128) {
		return fail(fmt.Errorf("actual legacy directory/lock custody unavailable"))
	}
	if _, stamp, err := c.disk.read(c.name+".lock", 128); err != nil || !replicaSameStamp(stamp, c.lockStamp) {
		return fail(fmt.Errorf("legacy held lock differs from named lock"))
	}
	c.initialized, err = c.disk.marker(c.name + ".replica-v2")
	if err != nil {
		return fail(err)
	}
	active, err := c.disk.marker(c.name + ".replica-active")
	if err != nil || active {
		return fail(fmt.Errorf("unclean legacy replica migration session requires reviewed recovery"))
	}
	if err := c.disk.createMarker(c.name + ".replica-active"); err != nil {
		return fail(err)
	}
	_, c.activeStamp, err = c.disk.read(c.name+".replica-active", 128)
	if err != nil {
		return fail(err)
	}
	return c, nil
}

func (c *legacyReplicaCustody) read() ([]byte, error) {
	raw, st, err := c.disk.read(c.name, maxStateBytes)
	if os.IsNotExist(err) && !c.initialized {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.hasState, c.stamp = true, st
	return raw, nil
}

func (c *legacyReplicaCustody) check() error {
	if c.failed {
		return fmt.Errorf("legacy replica custody failed")
	}
	var dir, held unix.Stat_t
	if unix.Fstat(c.disk.dir, &dir) != nil || dir.Dev != c.dirStamp.Dev || dir.Ino != c.dirStamp.Ino || dir.Mode != c.dirStamp.Mode || dir.Uid != c.dirStamp.Uid || dir.Gid != c.dirStamp.Gid || dir.Nlink != c.dirStamp.Nlink {
		return fmt.Errorf("legacy directory custody changed")
	}
	if unix.Fstat(c.lock, &held) != nil || !replicaSameStamp(held, c.lockStamp) {
		return fmt.Errorf("legacy held lock custody changed")
	}
	if _, named, err := c.disk.read(c.name+".lock", 128); err != nil || !replicaSameStamp(named, held) {
		return fmt.Errorf("legacy lock path no longer names actual held lock")
	}
	_, stamp, err := c.disk.read(c.name+".replica-active", 128)
	if err != nil || !replicaSameStamp(stamp, c.activeStamp) {
		return fmt.Errorf("legacy migration session custody changed")
	}
	marked, err := c.disk.marker(c.name + ".replica-v2")
	if err != nil || marked != c.initialized {
		return fmt.Errorf("legacy replica schema fence changed")
	}
	fd, err := unix.Openat(c.disk.dir, c.name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if !c.hasState && os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &stamp) != nil || !replicaFileSafe(stamp, maxStateBytes) || !c.hasState || !replicaSameStamp(stamp, c.stamp) {
		return fmt.Errorf("legacy checkpoint custody changed")
	}
	return nil
}

func (c *legacyReplicaCustody) write(raw []byte, upgrade bool) (err error) {
	defer func() {
		if err != nil {
			c.failed = true
		}
	}()
	if err = c.check(); err != nil {
		return err
	}
	if upgrade && !c.initialized {
		if err = c.disk.createMarker(c.name + ".replica-v2"); err != nil {
			return err
		}
		c.initialized = true
	}
	var token [16]byte
	if _, err = rand.Read(token[:]); err != nil {
		return err
	}
	tmp := ".legacy-replica-" + hex.EncodeToString(token[:])
	fd, err := unix.Openat(c.disk.dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer f.Close()
	defer unix.Unlinkat(c.disk.dir, tmp, 0)
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Renameat(c.disk.dir, tmp, c.disk.dir, c.name); err != nil {
		return err
	}
	if err = c.disk.sync(); err != nil {
		return err
	}
	written, stamp, err := c.disk.read(c.name, maxStateBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(written, raw) {
		return fmt.Errorf("legacy migration checkpoint confirmation failed")
	}
	c.hasState, c.stamp = true, stamp
	return nil
}

func (c *legacyReplicaCustody) close(clean bool) (err error) {
	if !clean || c.failed {
		err = fmt.Errorf("unclean legacy replica session retained; reviewed recovery required")
	}
	if clean && !c.failed {
		if err = c.check(); err == nil {
			err = unix.Unlinkat(c.disk.dir, c.name+".replica-active", 0)
			if err == nil {
				syncDirectory := c.syncDirectory
				if syncDirectory == nil {
					syncDirectory = c.disk.sync
				}
				if syncErr := syncDirectory(); syncErr != nil {
					// The absence of the marker is not a proven clean shutdown when its
					// directory sync failed. Restore it while the actual writer lock and
					// pinned directory remain owned. Failure to restore is also uncertainty;
					// do not overwrite an unexpected entry or hide the original sync error.
					c.failed = true
					err = fmt.Errorf("legacy clean close durability uncertain: %w", syncErr)
					if restoreErr := c.disk.createMarker(c.name + ".replica-active"); restoreErr != nil {
						err = errors.Join(err, fmt.Errorf("legacy active marker restoration failed: %w", restoreErr))
					}
				}
			}
		}
	}
	if err != nil {
		c.failed = true
	}
	closeErr := unix.Close(c.disk.dir)
	c.disk.dir = -1
	return errors.Join(err, closeErr)
}
