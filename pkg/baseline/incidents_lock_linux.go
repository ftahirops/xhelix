//go:build linux

package baseline

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Serialize mutations across processes as well as scorer goroutines. Read the
// latest state only after taking the lock, so an older cached revision cannot
// overwrite a restriction created through another writer.
func lockIncidentStore(dir string) (func(), error) {
	return lockBehaviorStore(dir, ".learning-incidents.lock")
}

func lockBehaviorStore(dir, name string) (func(), error) {
	if dir == "" {
		return nil, fmt.Errorf("incident store requires persistent directory")
	}
	fd, err := unix.Open(filepath.Join(dir, name), unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("incident store writer unavailable: %w", err)
	}
	return func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = unix.Close(fd) }, nil
}
