//go:build linux

package selfseccomp

import (
	"strings"
	"syscall"
	"testing"
)

// The daemon's allowlist must bind EVERY thread. Measured on a VM before this fix:
// 1 of 13 threads carried it, because seccomp(2) was called with flags 0.
func TestInstallUsesTSYNC(t *testing.T) {
	if seccompFilterFlagTSYNC != 1 {
		t.Fatalf("SECCOMP_FILTER_FLAG_TSYNC is 1, have %d", seccompFilterFlagTSYNC)
	}
}

// RET_ERRNO denials are NOT written to the kernel audit log unless the filter was
// installed with SECCOMP_FILTER_FLAG_LOG (RET_LOG always logs). Measured on a VM:
// 13 denied personality() calls in enforce mode left 0 type=1326 records, so an
// enforce-mode regression was invisible. Both flags must be set.
func TestInstallFlagsLogDenials(t *testing.T) {
	if seccompFilterFlagLOG != 2 {
		t.Fatalf("SECCOMP_FILTER_FLAG_LOG is 2, have %d", seccompFilterFlagLOG)
	}
	if installFlags != seccompFilterFlagTSYNC|seccompFilterFlagLOG {
		t.Fatalf("install flags %d, want TSYNC|LOG", installFlags)
	}
}

// With TSYNC a thread that could not be synchronised is reported as a POSITIVE
// return value with errno 0; treating that as success would leave the daemon
// unfiltered while logging "filter installed".
func TestSeccompInstallResult(t *testing.T) {
	if err := seccompInstallResult(0, 0); err != nil {
		t.Fatalf("clean install reported %v", err)
	}
	if err := seccompInstallResult(4242, 0); err == nil || !strings.Contains(err.Error(), "4242") {
		t.Fatalf("an unsynchronised thread (r1=4242, errno 0) was accepted: %v", err)
	}
	if err := seccompInstallResult(0, syscall.EPERM); err == nil {
		t.Fatal("EPERM was accepted")
	}
}
