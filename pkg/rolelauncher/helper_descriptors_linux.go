//go:build linux

package rolelauncher

import "golang.org/x/sys/unix"

// The parent starts the fixed helper/watchdog with only stdio and ExtraFiles
// 3..7. Their exec boundary has already closed every unlisted parent descriptor.
// Higher descriptors subsequently opened by the trusted Go runtime include its
// epoll/eventfds. Neither closing them nor unsharing the table is safe while Go
// continues: a different runtime thread may open/use a shared runtime descriptor.
func helperPreserveRuntimeDescriptors() error {
	return unix.CloseRange(8, ^uint(0), unix.CLOSE_RANGE_CLOEXEC)
}

// The app gets no helper authority or runtime descriptors at successful exec.
// Marking (rather than closing) also leaves the Go runtime/error pipe usable if
// exec fails. Static ELF is required separately; no script interpreter needs an
// executable FD retained past exec. The watchdog never execs an application:
// it retains fixed authority FDs plus its own runtime internals until exit.
func helperPrepareExecDescriptors() error {
	return unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC)
}
