//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/secretrelease"
	"golang.org/x/sys/unix"
)

// Process retains exact child and exclusive launch-group custody. Close kills
// the declared launch group and joins the child/watchdog; Wait also joins the
// watchdog after leader exit but retains ownership until Close.
// Retained receipts do not authorize a reused PID or another process lifetime.
type Process struct {
	PID              uint32
	Receipt          secretrelease.SignedConfinementLaunch
	cmd              *exec.Cmd
	pidfd            int
	group            *os.File
	done             chan struct{}
	waitErr          error
	watchdogPID      uint32
	watchdogPIDfd    int
	watchdogDone     chan struct{}
	watchdogErr      error
	closeLock        chan struct{}
	releaseEgress    func(context.Context) error
	closed           atomic.Bool
	monitorDone      chan struct{}
	supervisionFault atomic.Pointer[supervisionFailure]
}

func (p *Process) Wait(ctx context.Context) error {
	if p == nil || ctx == nil || p.done == nil {
		return fmt.Errorf("process wait context required")
	}
	select {
	case <-ctx.Done():
		return errors.Join(ctx.Err(), p.supervisionError())
	case <-p.done:
		if p.watchdogDone != nil {
			select {
			case <-ctx.Done():
				return errors.Join(ctx.Err(), p.supervisionError())
			case <-p.watchdogDone:
			}
		}
		if p.monitorDone != nil {
			select {
			case <-ctx.Done():
				return errors.Join(ctx.Err(), p.supervisionError())
			case <-p.monitorDone:
			}
		}
		return errors.Join(p.waitErr, p.watchdogErr, p.supervisionError())
	}
}
func (p *Process) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("process close context required")
	}
	err := p.closeOwned(ctx)
	if err == nil && p.monitorDone != nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-p.monitorDone:
		}
	}
	return errors.Join(err, p.supervisionError())
}

// closeOwned never joins the monitor: the monitor itself calls this path.
// Public Close/Wait join it separately after owned cleanup returns.
func (p *Process) closeOwned(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("process close context required")
	}
	if p.closeLock == nil || p.group == nil || p.done == nil {
		return fmt.Errorf("owned launch process handle required")
	}
	select {
	case p.closeLock <- struct{}{}:
		defer func() { <-p.closeLock }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if p.closed.Load() {
		return nil
	}
	// Group was empty, independently declared exclusive and remains flocked.
	// No caller-supplied group pathname is reopened during failure cleanup.
	fd, err := unix.Openat(int(p.group.Fd()), "cgroup.kill", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err == nil {
		f := os.NewFile(uintptr(fd), "owned launch cgroup kill")
		_, err = f.Write([]byte("1\n"))
		err = errors.Join(err, f.Close())
	}
	if p.pidfd >= 0 {
		killErr := unix.PidfdSendSignal(p.pidfd, unix.SIGKILL, nil, 0)
		if killErr != nil && !errors.Is(killErr, unix.ESRCH) {
			err = errors.Join(err, killErr)
		}
	}
	select {
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	case <-p.done:
	}
	if err != nil {
		return err
	} // Retain group ownership when descendant cleanup failed.
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		raw, e := readGroupAt(int(p.group.Fd()), "cgroup.events", 4096)
		if e != nil {
			return e
		}
		if strings.Contains("\n"+string(raw), "\npopulated 0\n") {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	if p.watchdogDone != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.watchdogDone:
		}
	}
	if p.releaseEgress != nil {
		if err := p.releaseEgress(ctx); err != nil {
			// Keep the flocked cgroup and callback after an uncertain RPC. A later
			// Close(ctx) retries exact release; do not publish the group for reuse.
			return fmt.Errorf("release verified egress policy while retaining cgroup custody: %w", err)
		}
		p.releaseEgress = nil
	}
	p.closed.Store(true)
	pidErr := unix.Close(p.pidfd)
	var watchdogErr error
	if p.watchdogPIDfd >= 0 {
		watchdogErr = unix.Close(p.watchdogPIDfd)
	}
	groupErr := p.group.Close()
	return errors.Join(pidErr, watchdogErr, groupErr)
}

func openLaunchGroup(path string, id uint64, exclusive bool) (*os.File, error) {
	if !exclusive || id == 0 {
		return nil, fmt.Errorf("independently declared exclusive launch group required")
	}
	dir, err := checkedDirectory(path, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "exclusive launch cgroup")
	fail := func(err error) (*os.File, error) { f.Close(); return nil, err }
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Ino != id {
		return fail(fmt.Errorf("launch group identity differs from independent authority"))
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(fmt.Errorf("launch group already owned: %w", err))
	}
	for name, want := range map[string]string{"cgroup.procs": "", "cgroup.type": "domain"} {
		raw, e := readGroupAt(fd, name, 4096)
		if e != nil || strings.TrimSpace(string(raw)) != want {
			return fail(fmt.Errorf("launch group must be empty unthreaded domain"))
		}
	}
	raw, err := readGroupAt(fd, "cgroup.events", 4096)
	if err != nil || !strings.Contains("\n"+string(raw), "\npopulated 0\n") {
		return fail(fmt.Errorf("launch group contains descendant workloads"))
	}
	raw, err = readGroupAt(fd, "cgroup.stat", 4096)
	if err != nil || !strings.Contains("\n"+string(raw), "\nnr_descendants 0\n") {
		return fail(fmt.Errorf("launch group must have no preexisting descendants"))
	}
	return f, nil
}
func readGroupAt(dir int, name string, limit int) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, fmt.Errorf("bounded launch group read unavailable")
	}
	return raw, nil
}
func cgroupContainsOnlyLeader(group *os.File, pid uint32) error {
	raw, err := readGroupAt(int(group.Fd()), "cgroup.procs", 4096)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 1 || fields[0] != strconv.FormatUint(uint64(pid), 10) {
		return fmt.Errorf("parked launch group contains unexpected process")
	}
	return nil
}
