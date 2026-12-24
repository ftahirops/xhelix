//go:build linux

package landlock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// newRuleset creates a ruleset WITHOUT restricting the test process
// (landlock_restrict_self is never called), so these run anywhere the kernel
// has Landlock and skip elsewhere.
func newRuleset(t *testing.T) (int, int) {
	t.Helper()
	abi, err := probeABI()
	if err != nil {
		t.Skipf("kernel has no Landlock: %v", err)
	}
	attr := rulesetAttr{HandledAccessFS: handledAccessFS(abi)}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafePointer(&attr)), unsafeSizeof(attr), 0)
	if errno != 0 {
		t.Skipf("cannot create a ruleset: %v", errno)
	}
	t.Cleanup(func() { unix.Close(int(fd)) })
	return int(fd), abi
}

// The default read-only mask includes READ_DIR, which the kernel rejects on a
// regular file (EINVAL). The default policy lists log FILES, so every one of
// those rules used to fail and be skipped.
func TestAddPathRuleAcceptsFilesAndDirectories(t *testing.T) {
	rs, abi := newRuleset(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := addPathRule(rs, dir, roAccessFS(abi)); err != nil {
		t.Fatalf("read-only rule on a directory: %v", err)
	}
	if err := addPathRule(rs, file, roAccessFS(abi)); err != nil {
		t.Fatalf("read-only rule on a regular file must succeed (directory rights are stripped): %v", err)
	}
	if err := addPathRule(rs, file, rwAccessFS(abi)); err != nil {
		t.Fatalf("read-write rule on a regular file: %v", err)
	}
	err := addPathRule(rs, filepath.Join(dir, "missing"), roAccessFS(abi))
	if !os.IsNotExist(unwrap(err)) {
		t.Fatalf("a missing path must report not-exist so it can be skipped, got %v", err)
	}
}

func unwrap(err error) error {
	for err != nil {
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
	return err
}

// The default policy has to carry what the cage and the kernel probes need.
func TestDefaultPolicyCoversWhatTheDaemonWrites(t *testing.T) {
	rw := map[string]bool{}
	for _, p := range DefaultPolicy().ReadWrite {
		rw[p] = true
	}
	for _, need := range []string{"/var/lib/xhelix", "/var/log/xhelix", "/run/xhelix", "/run/xhelix-runtime", "/sys/fs/bpf", "/sys/kernel/tracing", "/dev/null"} {
		if !rw[need] {
			t.Errorf("default Landlock policy lacks read-write %s: enforcing it would silently break %s", need, strings.TrimPrefix(need, "/"))
		}
	}
}
