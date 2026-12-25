//go:build linux

package selfseccomp

import (
	"fmt"
	"log/slog"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	seccompSetModeFilter   = 1 // SECCOMP_SET_MODE_FILTER
	seccompFilterFlagTSYNC = 1 // SECCOMP_FILTER_FLAG_TSYNC
	seccompFilterFlagLOG   = 2 // SECCOMP_FILTER_FLAG_LOG: also audit-log RET_ERRNO denials
	installFlags           = seccompFilterFlagTSYNC | seccompFilterFlagLOG
)

// seccompInstallResult interprets the raw result of seccomp(SET_MODE_FILTER, TSYNC).
// With TSYNC the kernel reports "a thread could not be synchronised" by returning that
// thread's id (positive) with errno 0, NOT as an errno, so r1 must be checked too.
func seccompInstallResult(r1 uintptr, errno syscall.Errno) error {
	if errno != 0 {
		return fmt.Errorf("install: SECCOMP_SET_MODE_FILTER: %w", errno)
	}
	if r1 != 0 {
		return fmt.Errorf("install: SECCOMP_FILTER_FLAG_TSYNC could not synchronise thread %d (it already has an incompatible filter); the allowlist is NOT in force on every thread", r1)
	}
	return nil
}

// installForHost is the Linux-only side of Apply. Compiles for the
// running arch, marshals into struct sock_fprog, calls seccomp(2)
// with SECCOMP_SET_MODE_FILTER.
//
// Pre-conditions:
//   - PR_SET_NO_NEW_PRIVS must already be set (Phase G.1 does this
//     unconditionally at startup). We do NOT set it here because
//     selfprotect already owns that path.
//   - Process must have CAP_SYS_ADMIN OR the kernel must allow
//     unprivileged seccomp use. xhelix runs as root so this is
//     satisfied.
//
// On failure returns wrapped errno. Caller logs + decides whether
// to abort.
func installForHost(a AllowList, log *slog.Logger) error {
	prog, err := Compile(a, runtime.GOARCH)
	if err != nil {
		return fmt.Errorf("install: compile: %w", err)
	}

	// Build kernel struct.
	filters := make([]unix.SockFilter, len(prog))
	for i, ins := range prog {
		filters[i] = unix.SockFilter{
			Code: ins.Code,
			Jt:   ins.JT,
			Jf:   ins.JF,
			K:    ins.K,
		}
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}

	// Without TSYNC a seccomp filter binds ONLY the calling thread (and threads it
	// creates later). The Go runtime already runs a dozen OS threads by now, so a
	// plain install left most of the daemon unfiltered: measured on a VM, 1 of 13
	// threads carried the allowlist. TSYNC applies it to every thread atomically
	// (and propagates no_new_privs, which is set first).
	r1, _, errno := unix.Syscall(unix.SYS_SECCOMP,
		seccompSetModeFilter, installFlags, uintptr(unsafe.Pointer(&fprog)))
	if err := seccompInstallResult(r1, errno); err != nil {
		return err
	}

	if log != nil {
		log.Info("selfseccomp: filter installed",
			"mode", a.Mode.String(),
			"instructions", len(filters),
			"allowed_syscalls", len(a.Numbers),
			"audit_note", "kernel logs denied syscalls to /var/log/audit/audit.log via type=SECCOMP")
	}
	return nil
}
