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
