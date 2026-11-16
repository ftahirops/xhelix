//go:build linux

package enforce

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type pidHandle int

func (h pidHandle) Signal(sig os.Signal) error {
	s, ok := sig.(syscall.Signal)
	if !ok {
		return errors.New("enforce: signal is not a syscall.Signal")
	}
	return unix.PidfdSendSignal(int(h), s, nil, 0)
}

func (h pidHandle) Close() error { return unix.Close(int(h)) }

func openProcessHandle(pid uint32) (processHandle, uint64, error) {
	if pid <= 1 || pid > 1<<31-1 {
		return nil, 0, errInvalidPID
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return nil, 0, fmt.Errorf("pidfd_open (required for safe enforcement): %w", err)
	}
	// Pin first, then validate identity. If /proc races with exit or reuse,
	// fail closed; the signal itself always targets the pinned process.
	ticks, ok := procStartTicks(pid)
	if !ok {
		_ = unix.Close(fd)
		return nil, 0, errIdentityUnknown
	}
	return pidHandle(fd), ticks, nil
}
