//go:build !xhelix_vm

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The accelerated clock must not be reachable from a release: the seam is the
// identity in a normal build, and the VM clock's marker string is not in the
// release binary (positive control: it IS in the xhelix_vm binary, so the
// check cannot pass by grepping for something that never exists).
func TestReleaseBuildHasNoInjectedClock(t *testing.T) {
	if vclockEnabled {
		t.Fatal("vclockEnabled in a non-xhelix_vm build")
	}
	if vclockEventTime() != nil {
		t.Fatal("event time hook installed in a release build")
	}
	if d := vclockInterval(30 * time.Second); d != 30*time.Second {
		t.Fatalf("interval scaled in a release build: %v", d)
	}
	if testing.Short() {
		t.Skip("binary scan builds two daemons")
	}
	const marker = "xhelix-vm-injected-clock"
	build := func(tags string) []byte {
		out := filepath.Join(t.TempDir(), "xhelix")
		args := []string{"build", "-o", out}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		cmd := exec.Command("go", append(args, ".")...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", tags, err, b)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if !bytes.Contains(build("xhelix_vm"), []byte(marker)) {
		t.Fatal("control failed: the xhelix_vm binary does not contain the clock marker")
	}
	rel := build("")
	for _, s := range []string{marker, "vm-policies", "XHELIX_VM_CLOCK_SCALE", "XHELIX_VM_REAL_POLICY", "XHELIX_VM_ALLOW_ENFORCE", "xhelix-vm-test-build"} {
		if bytes.Contains(rel, []byte(s)) {
			t.Fatalf("release binary contains the VM-only string %q", s)
		}
	}
}
