//go:build linux && xhelix_vm

// Guest-only proof fixture for the cage EXEC ALLOW-LIST (pkg/cageexec,
// fanotify FAN_OPEN_EXEC_PERM). Run as a child of systemd:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_ENFEXEC=1 /tmp/vm-enfexec
//
// Needs root and no other fanotify exec permission group that would block.
// It creates /sys/fs/cgroup/xhelix-enfexec.slice and /var/tmp/enfexec and
// removes both.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"context"

	"github.com/xhelix/xhelix/pkg/cageexec"
	"golang.org/x/sys/unix"
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("ENFEXEC_CHECK %s=%s %s\n", name, state, detail)
}

func fatal(msg string, err error) {
	fmt.Printf("ENFEXEC_FATAL %s: %v\n", msg, err)
	fmt.Println("XHELIX_VM_ENFEXEC_RESULT=FAIL")
	os.Exit(1)
}

func copyFile(src, dst string) string {
	in, err := os.Open(src)
	if err != nil {
		fatal("open "+src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		fatal("create "+dst, err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		fatal("copy", err)
	}
	out.Close()
	return hex.EncodeToString(h.Sum(nil))
}

// runIn execs path inside the cage cgroup (clone3 CLONE_INTO_CGROUP: the
// process never exists outside it) or outside when cg == "".
func runIn(cg, path string) error {
	c := exec.Command(path)
	if cg != "" {
		fd, err := unix.Open(cg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			fatal("open cgroup", err)
		}
		defer unix.Close(fd)
		c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	}
	return c.Run()
}

func main() {
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_ENFEXEC") != "1" {
		fmt.Println("REFUSED: enfexec fixture must be a child of systemd with XHELIX_DISPOSABLE_ENFEXEC=1")
		os.Exit(125)
	}
	dir := "/var/tmp/enfexec"
	_ = os.MkdirAll(dir, 0o755)
	defer os.RemoveAll(dir)
	cg := "/sys/fs/cgroup/xhelix-enfexec.slice"
	if err := os.Mkdir(cg, 0o755); err != nil {
		fatal("mkdir cgroup", err)
	}
	defer unix.Rmdir(cg)

	okBin, dropped, tampered := filepath.Join(dir, "ok"), filepath.Join(dir, "dropped"), filepath.Join(dir, "tampered")
	shaTrue := copyFile("/bin/true", okBin)
	copyFile("/bin/true", dropped)
	copyFile("/bin/true", tampered)

	// Baseline exec cost, nothing guarded yet.
	loop := func(cgp string, n int) time.Duration {
		t0 := time.Now()
		for i := 0; i < n; i++ {
			if err := runIn(cgp, okBin); err != nil {
				fatal("loop exec", err)
			}
		}
		return time.Since(t0)
	}
	med := func(f func() time.Duration) time.Duration {
		r := []time.Duration{f(), f(), f()}
		sort.Slice(r, func(i, j int) bool { return r[i] < r[j] })
		return r[1]
	}
	const n = 1500
	loop("", 100)
	before := med(func() time.Duration { return loop("", n) })

	var mu sync.Mutex
	var events []cageexec.Event
	eng := cageexec.New(cageexec.Enforce)
	run := &cageexec.Runner{Engine: eng, OnEvent: func(e cageexec.Event) { mu.Lock(); events = append(events, e); mu.Unlock() }}
	// The allow-list: the ok binary and the tampered path (listed with the
	// ORIGINAL hash). Whatever the dynamic loader needs is added below if the
	// kernel reports it (shown in the output, not hidden).
	list := []cageexec.Entry{{Path: okBin, SHA256: shaTrue}, {Path: tampered, SHA256: shaTrue}}
	eng.Set("enfexec", "/xhelix-enfexec.slice", list)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := run.Start(ctx); err != nil {
		fatal("start runner", err)
	}
	fmt.Printf("ENFEXEC_NOTE unmarked_filesystems=%d\n", run.UnmarkedFilesystems())

	err := runIn(cg, okBin)
	mu.Lock()
	nEv := len(events)
	var seen []string
	for _, e := range events {
		seen = append(seen, e.Path+":"+e.Reason)
	}
	mu.Unlock()
	check("enfexec_allowed_binary_runs_in_cage", err == nil, fmt.Sprintf("err=%v violations=%v", err, seen))
	_ = nEv

	// dropped binary: refused, with an event
	mu.Lock()
	events = nil
	mu.Unlock()
	err = runIn(cg, dropped)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	var dropEv *cageexec.Event
	for i := range events {
		if events[i].Path == dropped {
			dropEv = &events[i]
		}
	}
	mu.Unlock()
	check("enfexec_dropped_binary_refused_EPERM", errors.Is(err, syscall.EPERM) || (err != nil && errors.Is(errors.Unwrap(err), syscall.EPERM)), fmt.Sprintf("err=%v", err))
	check("enfexec_dropped_binary_has_event", dropEv != nil && dropEv.Reason == "not_in_allowlist" && dropEv.Denied && dropEv.Workload == "enfexec", fmt.Sprintf("%+v", dropEv))

	// hash mismatch: append a byte to the listed file
	f, _ := os.OpenFile(tampered, os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte{0})
	f.Close()
	mu.Lock()
	events = nil
	mu.Unlock()
	err = runIn(cg, tampered)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	var hashEv *cageexec.Event
	for i := range events {
		if events[i].Path == tampered {
			hashEv = &events[i]
		}
	}
	mu.Unlock()
	check("enfexec_hash_mismatch_refused_EPERM", err != nil && errors.Is(err, syscall.EPERM), fmt.Sprintf("err=%v", err))
	check("enfexec_hash_mismatch_has_event", hashEv != nil && hashEv.Reason == "hash_mismatch" && hashEv.SHA256 != shaTrue && hashEv.Denied, fmt.Sprintf("%+v", hashEv))

	// an uncaged exec of the very same dropped binary is untouched
	check("enfexec_uncaged_exec_of_dropped_binary_is_not_judged", runIn("", dropped) == nil, "")

	// the allowed binary still runs after the refusals (cache, no state damage)
	check("enfexec_allowed_binary_still_runs", runIn(cg, okBin) == nil, "")

	// cost
	after := med(func() time.Duration { return loop("", n) })
	cagedAllowed := med(func() time.Duration { return loop(cg, n) })
	fmt.Printf("ENFEXEC_OVERHEAD exec_us uncaged_before=%.0f uncaged_with_runner=%.0f caged_allowed=%.0f (n=%d, median of 3, fork+exec+wait of a 1-page binary)\n",
		float64(before.Microseconds())/n, float64(after.Microseconds())/n, float64(cagedAllowed.Microseconds())/n, n)
	st := eng.Stats()
	fmt.Printf("ENFEXEC_STATS %+v overflows=%d unmarked=%d\n", st, run.Overflows(), run.UnmarkedFilesystems())
	check("enfexec_no_unattributed_or_lost_events", st.Unattributed == 0 && run.Overflows() == 0, "")

	cancel()
	run.Wait()
	if failed > 0 {
		fmt.Printf("XHELIX_VM_ENFEXEC_RESULT=FAIL failed=%d\n", failed)
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_ENFEXEC_RESULT=PASS")
}
