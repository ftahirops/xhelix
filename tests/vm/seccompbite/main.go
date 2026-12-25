//go:build xhelix_vm

// seccompbite proves the daemon's self-seccomp allowlist binds EVERY thread.
// It installs the shipped allowlist (selfseccomp.BaselineAllowList, enforce)
// through the same path run.go uses (selfprotect.ApplyProcessHardening then
// selfseccomp.Apply), after first parking several OS threads (the Go runtime
// already owns a dozen by the time the daemon installs it), then makes a
// syscall that is NOT on the list (personality(0xffffffff), a harmless query:
// 0+ when allowed, EPERM when the filter denies it) from the main thread,
// from every thread that existed BEFORE the install and from threads created
// AFTER it. Every one must see EPERM while getpid() still works.
//
// Run as a child of systemd on a disposable VM:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_SECCOMPBITE=1 /tmp/seccompbite
package main

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/xhelix/xhelix/pkg/selfprotect"
	"github.com/xhelix/xhelix/pkg/selfseccomp"
	"golang.org/x/sys/unix"
)

// personalityQuery is outside the allowlist; it reports the current
// personality (>= 0) when the kernel lets it through.
func personalityQuery() syscall.Errno {
	_, _, e := syscall.RawSyscall(unix.SYS_PERSONALITY, 0xffffffff, 0, 0)
	return e
}

func filters(tid int) string {
	f, err := os.Open(fmt.Sprintf("/proc/self/task/%d/status", tid))
	if err != nil {
		return "?"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	var seccomp, nnp string
	for sc.Scan() {
		l := sc.Text()
		if v, ok := strings.CutPrefix(l, "Seccomp_filters:"); ok {
			seccomp = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "NoNewPrivs:"); ok {
			nnp = strings.TrimSpace(v)
		}
	}
	return "filters=" + seccomp + " nnp=" + nnp
}

func main() {
	if os.Getenv("XHELIX_DISPOSABLE_SECCOMPBITE") == "" || os.Getppid() != 1 {
		fmt.Fprintln(os.Stderr, "refusing: run as a systemd child with XHELIX_DISPOSABLE_SECCOMPBITE=1 on a disposable VM")
		os.Exit(2)
	}
	if len(os.Args) > 2 && os.Args[1] == "exec" {
		// Child-tool audit: the allowlist is inherited by every process the daemon
		// starts (nft, systemctl, journalctl...). Install it in AUDIT mode (a denied
		// syscall is logged, not blocked) and exec the tool, then read the SECCOMP
		// records in the kernel log to see what the tool needs beyond the list.
		log := slog.New(slog.NewTextHandler(os.Stderr, nil))
		selfprotect.ApplyProcessHardening(log)
		a := selfseccomp.BaselineAllowList()
		a.Mode = selfseccomp.ModeAudit
		if os.Getenv("SECCOMPBITE_ENFORCE") == "1" {
			a.Mode = selfseccomp.ModeEnforce
		}
		if err := selfseccomp.Apply(a, log); err != nil {
			fmt.Println("FAIL install:", err)
			os.Exit(1)
		}
		bin, err := exec.LookPath(os.Args[2])
		if err != nil {
			fmt.Println("FAIL", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "exec", bin, os.Args[3:])
		os.Exit(1 * boolToInt(syscall.Exec(bin, os.Args[2:], os.Environ()) != nil))
	}
	if e := personalityQuery(); e != 0 {
		fmt.Println("FAIL personality is denied BEFORE the filter is installed:", e)
		os.Exit(1)
	}

	// Park threads that exist before the install.
	const pre = 8
	type probe struct {
		tid    int
		errno  syscall.Errno
		getpid bool
		info   string // /proc status read ON the probed thread, before it can exit
	}
	release := make(chan struct{})
	ready := make(chan int, pre)
	results := make(chan probe, 64)
	var wg sync.WaitGroup
	for i := 0; i < pre; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			ready <- unix.Gettid()
			<-release
			results <- probe{unix.Gettid(), personalityQuery(), syscall.Getpid() > 0, filters(unix.Gettid())}
		}()
	}
	for i := 0; i < pre; i++ {
		<-ready
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	selfprotect.ApplyProcessHardening(log)
	a := selfseccomp.BaselineAllowList()
	a.Mode = selfseccomp.ModeEnforce
	if err := selfseccomp.Apply(a, log); err != nil {
		fmt.Println("FAIL install:", err)
		os.Exit(1)
	}

	bad := 0
	report := func(kind string, p probe) {
		ok := p.errno == syscall.EPERM && p.getpid
		if !ok {
			bad++
		}
		fmt.Printf("%-5s %-12s tid=%d personality=%v getpid_ok=%v %s\n", map[bool]string{true: "OK", false: "FAIL"}[ok], kind, p.tid, p.errno, p.getpid, p.info)
	}

	// main thread (locked so the report names it)
	runtime.LockOSThread()
	report("main", probe{unix.Gettid(), personalityQuery(), syscall.Getpid() > 0, filters(unix.Gettid())})
	runtime.UnlockOSThread()

	// threads that existed before the install
	close(release)
	wg.Wait()
	close(results)
	for p := range results {
		report("pre-install", p)
	}

	// threads created after the install
	post := make(chan probe, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread() // never unlocked: the thread is retired with the goroutine
			post <- probe{unix.Gettid(), personalityQuery(), syscall.Getpid() > 0, filters(unix.Gettid())}
		}()
	}
	wg.Wait()
	close(post)
	for p := range post {
		report("post-install", p)
	}

	if bad != 0 {
		fmt.Printf("FAIL %d thread(s) were not bound by the allowlist\n", bad)
		os.Exit(1)
	}
	fmt.Println("PASS every probed thread got EPERM for a syscall outside the allowlist")
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
