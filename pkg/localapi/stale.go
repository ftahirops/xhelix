package localapi

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// RemoveStaleSocket deletes a leftover Unix socket file that nothing is
// listening on, so the next Start can bind. Server.Start itself never unlinks
// (probe-then-remove can race another server binding the same path); the
// caller that owns the run directory calls this once, before starting.
//
// It removes the path only if ALL of these hold: it exists, it is a socket
// (never a regular file, directory or symlink), it is owned by the calling
// user, a connection attempt is REFUSED (so no process is accepting on it),
// and it is still the same file when removed. A live server (connect
// succeeds), any other error, or a different kind of file leaves it alone
// and returns an error naming why.
func RemoveStaleSocket(path string) (removed bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return false, fmt.Errorf("localapi: %s exists and is not a socket", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return false, fmt.Errorf("localapi: %s is owned by uid %d", path, st.Uid)
	}
	conn, derr := net.DialTimeout("unix", path, time.Second)
	if derr == nil {
		_ = conn.Close()
		return false, fmt.Errorf("localapi: %s is in use by a running server", path)
	}
	if !errors.Is(derr, syscall.ECONNREFUSED) {
		return false, fmt.Errorf("localapi: cannot tell whether %s is stale: %w", path, derr)
	}
	removeSocket(path, info) // only if it is still the file we inspected
	if _, err := os.Lstat(path); err == nil {
		return false, fmt.Errorf("localapi: %s changed while being removed", path)
	}
	return true, nil
}
