//go:build linux

package selfprotect

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newP(t *testing.T) (*Protector, string, string) {
	t.Helper()
	d := t.TempDir()
	bin := filepath.Join(d, "bin")
	cfg := filepath.Join(d, "cfg.yaml")
	os.WriteFile(bin, []byte("binary-v1"), 0o700)
	os.WriteFile(cfg, []byte("config-v1"), 0o600)
	p := NewProtector(d, quiet)
	p.binary, p.config = bin, cfg
	return p, bin, cfg
}

func TestVerifyCleanWhenNothingModified(t *testing.T) {
	p, bin, cfg := newP(t)
	for what, path := range map[string]string{"binary": bin, "config": cfg} {
		h, err := hashFile(path)
		if err != nil || len(h) != 64 {
			t.Fatalf("hash %s: %q %v", what, h, err)
		}
		p.integrity[what] = h
	}
	if f := p.Verify(); len(f) != 0 {
		t.Fatalf("unexpected findings: %+v", f)
	}
}

func TestVerifyDetectsModifiedAndMissing(t *testing.T) {
	p, bin, cfg := newP(t)
	hb, _ := hashFile(bin)
	hc, _ := hashFile(cfg)
	p.integrity["binary"], p.integrity["config"] = hb, hc
	p.integrity["unknown-kind"] = "ignored" // unknown baselines are skipped, not crashed on

	os.WriteFile(bin, []byte("binary-TROJANED"), 0o700)
	os.Remove(cfg)

	got := map[string]IntegrityFinding{}
	for _, f := range p.Verify() {
		got[f.What] = f
	}
	if len(got) != 2 {
		t.Fatalf("findings = %+v", got)
	}
	b := got["binary"]
	if b.Path != bin || b.Expected != hb || b.Actual == hb || b.Actual == "" || !strings.Contains(b.Reason, "modified") {
		t.Errorf("binary finding: %+v", b)
	}
	c := got["config"]
	if c.Path != cfg || !strings.Contains(c.Reason, "read failed") {
		t.Errorf("config finding: %+v", c)
	}
}

func TestHashFileMissing(t *testing.T) {
	if _, err := hashFile(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("expected error")
	}
}

func TestSetImmutableRefusesWithoutBinary(t *testing.T) {
	p := &Protector{log: quiet}
	if err := p.SetImmutable(); err == nil {
		t.Error("SetImmutable with no binary must fail")
	}
	if err := p.RemoveImmutable(); err == nil {
		t.Error("RemoveImmutable with no binary must fail")
	}
}

func TestIsRunningUnderSystemdNeedsInvocationID(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	if IsRunningUnderSystemd() {
		t.Error("true without INVOCATION_ID")
	}
}

// hardenProcess flips process-wide, irreversible prctl bits, so it runs in
// a child process; the parent checks the kernel's own view in /proc.
func TestHardenProcessAppliesPrctlBits(t *testing.T) {
	if os.Getenv("XHELIX_SELFPROTECT_CHILD") == "1" {
		for _, r := range hardenProcess() {
			if r.Err != nil {
				if strings.Contains(r.Err.Error(), "calling thread only") {
					os.Stdout.WriteString("SKIP_CGO\n") // cgo build: all-thread syscalls unavailable
					os.Exit(0)
				}
				os.Stderr.WriteString("step failed: " + r.Name + ": " + r.Err.Error() + "\n")
				os.Exit(3)
			}
		}
		st, _ := os.ReadFile("/proc/self/status")
		os.Stdout.Write(st)
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenProcessAppliesPrctlBits$")
	cmd.Env = append(os.Environ(), "XHELIX_SELFPROTECT_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "SKIP_CGO") {
		t.Skip("all-thread syscalls are unavailable in a cgo (-race) build; the daemon is built CGO_ENABLED=0")
	}
	if !strings.Contains(string(out), "NoNewPrivs:\t1") {
		t.Errorf("NoNewPrivs not set:\n%s", out)
	}
	// dumpable=0 is visible as /proc/self owned by root:root; use the
	// absence of core dump permission via status "Dumpable" where present.
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "Dumpable:") && !strings.Contains(line, "0") {
			t.Errorf("process still dumpable: %q", line)
		}
	}
}

// PR_SET_NO_NEW_PRIVS is a PER-THREAD flag. The old code called prctl on whichever OS
// thread the Go scheduler used, so the other threads (and /proc/self/status, which
// reports the thread-group leader) intermittently lacked it: a flaky gate failure that
// was a real hardening gap. Every thread must carry it.
func TestHardenProcessSetsNoNewPrivsOnEveryThread(t *testing.T) {
	if os.Getenv("XHELIX_SELFPROTECT_ALLTHREADS_CHILD") == "1" {
		// Make sure many OS threads exist BEFORE hardening.
		stop := make(chan struct{})
		ready := make(chan struct{}, 16)
		for i := 0; i < 16; i++ {
			go func() {
				runtime.LockOSThread()
				ready <- struct{}{}
				<-stop
			}()
		}
		for i := 0; i < 16; i++ {
			<-ready
		}
		for _, r := range hardenProcess() {
			if r.Err != nil {
				if strings.Contains(r.Err.Error(), "calling thread only") {
					os.Stdout.WriteString("SKIP_CGO\n")
					os.Exit(0)
				}
				os.Stderr.WriteString("step failed: " + r.Name + ": " + r.Err.Error() + "\n")
				os.Exit(3)
			}
		}
		ents, _ := os.ReadDir("/proc/self/task")
		bad, total := 0, 0
		for _, e := range ents {
			b, err := os.ReadFile("/proc/self/task/" + e.Name() + "/status")
			if err != nil {
				continue
			}
			total++
			if !strings.Contains(string(b), "NoNewPrivs:\t1") {
				bad++
			}
		}
		os.Stdout.WriteString(fmt.Sprintf("THREADS total=%d without_nnp=%d\n", total, bad))
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenProcessSetsNoNewPrivsOnEveryThread$")
	cmd.Env = append(os.Environ(), "XHELIX_SELFPROTECT_ALLTHREADS_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "SKIP_CGO") {
		t.Skip("all-thread syscalls are unavailable in a cgo (-race) build; the daemon is built CGO_ENABLED=0")
	}
	if !strings.Contains(string(out), "without_nnp=0") || !strings.Contains(string(out), "THREADS total=") {
		t.Errorf("some threads lack NoNewPrivs: %s", out)
	}
}
