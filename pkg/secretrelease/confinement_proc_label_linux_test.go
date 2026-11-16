//go:build linux

package secretrelease

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConfinementProcLabelParsingIsExactAndBounded(t *testing.T) {
	for _, raw := range []string{"approved (enforce)", "approved (enforce)\n"} {
		got, err := parseConfinementProcLabel([]byte(raw))
		if err != nil || got != "approved (enforce)" {
			t.Fatalf("valid label: %q %v", got, err)
		}
	}
	for _, raw := range []string{"", "\n", "approved (enforce)\n\n", "approved\r\n", "approved\x00 (enforce)", strings.Repeat("x", 513)} {
		if _, err := parseConfinementProcLabel([]byte(raw)); err == nil {
			t.Fatalf("malformed label accepted: %q", raw)
		}
	}
	// Space trimming must never turn a different label into the approved one.
	got, err := parseConfinementProcLabel([]byte(" approved (enforce) \n"))
	if err != nil || got == "approved (enforce)" {
		t.Fatalf("label normalized into authorization: %q %v", got, err)
	}
}

func TestConfinementProcLabelRejectsOrdinaryFilesystem(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/123/attr/apparmor", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/123/attr/apparmor/current", []byte("approved (enforce)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := confinementProcLabel(fd, 123); err == nil {
		t.Fatal("static label impersonated kernel proc evidence")
	}
}

func TestConfinementProcLabelAllowsTaskOwnedKernelAttribute(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("controlled nonroot child requires root")
	}
	cmd := exec.Command("/bin/sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if err := cmd.Start(); err != nil {
		t.Skip("nonroot child unavailable", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	path := strconv.Itoa(cmd.Process.Pid) + "/attr/apparmor/current"
	// This is readback of our controlled child, not host threat discovery.
	raw, err := os.ReadFile("/proc/" + path)
	if err != nil {
		t.Skip("kernel AppArmor task attribute unavailable", err)
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/"+path, &st); err != nil {
		t.Fatal(err)
	}
	if st.Uid != 65534 || st.Mode&0022 == 0 {
		t.Skip("kernel does not expose task-owned writable attr ABI")
	}
	root, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	want, err := parseConfinementProcLabel(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := confinementProcLabel(root, uint32(cmd.Process.Pid))
	if err != nil || got != want {
		t.Fatalf("task-owned kernel label rejected: %q != %q: %v", got, want, err)
	}
	if _, err := readConfinementAt(root, path, 512, false); err == nil {
		t.Fatal("static custody reader was relaxed")
	}
}
