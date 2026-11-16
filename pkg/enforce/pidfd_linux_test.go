//go:build linux

package enforce

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSystemQuarantineSignalsOwnedChild(t *testing.T) {
	// Probe without changing process state. Sandboxed runners may prohibit
	// pidfd syscalls even when the host kernel supports them.
	handle, _, err := openProcessHandle(uint32(os.Getpid()))
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		t.Skipf("pidfds unavailable in test sandbox: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	err = handle.Signal(syscall.Signal(0))
	_ = handle.Close()
	if errors.Is(err, unix.EPERM) {
		t.Skipf("pidfd signaling blocked: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	q := NewSystemQuarantine()
	pid := uint32(cmd.Process.Pid)
	if _, err := q.Stop(pid, "sleep", "", "owned-child-test"); err != nil {
		t.Fatal(err)
	}
	if err := q.Resume(pid); err != nil {
		t.Fatal(err)
	}
	if err := q.Kill(pid); err != nil {
		t.Fatal(err)
	}
	if q.Snapshot()[0].State != "killed" {
		t.Fatal("terminal state not recorded")
	}
}
