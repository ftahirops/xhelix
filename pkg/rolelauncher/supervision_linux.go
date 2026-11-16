//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

type supervisionFailure struct{ reason, cleanup error }
type ProcessStatus struct {
	PID, WatchdogPID       uint32
	Closed, MonitorRunning bool
	SupervisionFault       string
	CleanupError           string
}

func (p *Process) Status() ProcessStatus {
	if p == nil {
		return ProcessStatus{Closed: true}
	}
	s := ProcessStatus{PID: p.PID, WatchdogPID: p.watchdogPID, Closed: p.closed.Load()}
	if p.monitorDone != nil {
		select {
		case <-p.monitorDone:
		default:
			s.MonitorRunning = true
		}
	}
	if fault := p.supervisionFault.Load(); fault != nil {
		if fault.reason != nil {
			s.SupervisionFault = fault.reason.Error()
		}
		if fault.cleanup != nil {
			s.CleanupError = fault.cleanup.Error()
		}
	}
	return s
}
func (p *Process) supervisionError() error {
	if f := p.supervisionFault.Load(); f != nil {
		return errors.Join(f.reason, f.cleanup)
	}
	return nil
}
func pidfdExited(fd int) (bool, error) {
	if fd < 0 {
		return false, fmt.Errorf("live supervisor pidfd required")
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(poll, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		break
	}
	if poll[0].Revents&(unix.POLLNVAL|unix.POLLERR) != 0 {
		return false, fmt.Errorf("supervision pidfd unavailable")
	}
	return poll[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0, nil
}
func (p *Process) startSupervisionMonitor() {
	p.monitorDone = make(chan struct{})
	go func() {
		defer close(p.monitorDone)
		for {
			if p.closed.Load() {
				return
			}
			poll := []unix.PollFd{{Fd: int32(p.watchdogPIDfd), Events: unix.POLLIN}}
			_, err := unix.Poll(poll, 20)
			if err == unix.EINTR {
				continue
			}
			if p.closed.Load() {
				return
			}
			if err == nil && poll[0].Revents == 0 {
				continue
			}
			fault := fmt.Errorf("independent launch watchdog exited while application remained alive")
			if err != nil || poll[0].Revents&(unix.POLLNVAL|unix.POLLERR) != 0 {
				fault = fmt.Errorf("independent launch watchdog observation became unavailable")
			}
			// Go's Wait goroutine may not have run yet. Kernel pidfd readiness,
			// rather than app.done scheduling, distinguishes normal application exit.
			appExited, appErr := pidfdExited(p.pidfd)
			if p.closed.Load() {
				return
			}
			if appErr == nil && appExited {
				return
			}
			if appErr != nil {
				fault = fmt.Errorf("application lifetime unavailable after watchdog supervision loss: %w", appErr)
			}
			p.supervisionFault.Store(&supervisionFailure{reason: fault})
			cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
			cleanupErr := p.closeOwned(cleanup)
			stop()
			p.supervisionFault.Store(&supervisionFailure{reason: fault, cleanup: cleanupErr})
			return
		}
	}()
}
