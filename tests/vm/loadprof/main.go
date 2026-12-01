//go:build linux && xhelix_vm

// Guest-only overload profiler. Must run only as PID 1's child inside
// run_preflight.py's VM (--loadprof). It starts the REAL xhelix daemon with
// the production packaged config + eBPF on, applies a vps1-shaped event load
// (fork/exec/exit churn, loopback TCP streaming, /proc scrapes), captures a CPU
// profile + goroutine dump over the daemon's XHELIX_PPROF endpoint, and prints
// them (base64) with the daemon's own `telemetry health` on the serial console.
// The host decodes them with `go tool pprof`. It asserts nothing: it is a
// measurement tool, so the result marker is always PASS if the capture worked.
package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

func sh(args ...string) {
	out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
	fmt.Printf("%s\n", out)
}

func fetch(url, tag string, b64 bool) {
	c := &http.Client{Timeout: 90 * time.Second}
	r, err := c.Get(url)
	if err != nil {
		fmt.Printf("LOADPROF_FETCH_FAIL %s %v\n", tag, err)
		return
	}
	defer r.Body.Close()
	data, _ := io.ReadAll(r.Body)
	if b64 {
		fmt.Printf("LOADPROF_BEGIN %s\n%s\nLOADPROF_END %s\n", tag, base64.StdEncoding.EncodeToString(data), tag)
		return
	}
	fmt.Printf("LOADPROF_BEGIN %s\n%s\nLOADPROF_END %s\n", tag, data, tag)
}

var stop atomic.Bool

// execLoop: fork+exec+exit of a short-lived program, rate-limited per worker.
func execLoop(period time.Duration) {
	for !stop.Load() {
		c := exec.Command("/bin/true")
		_ = c.Run()
		time.Sleep(period)
	}
}

// forkLoop: clone without exec (fork+exit), e.g. shell subshells / workers.
func forkLoop(period time.Duration) {
	for !stop.Load() {
		if pid, _, e := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0); e == 0 {
			if pid == 0 {
				syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
			}
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(int(pid), &ws, 0, nil)
		}
		time.Sleep(period)
	}
}

// scrapeLoop: open /proc/<pid>/{cmdline,environ,maps} like process scrapers.
func scrapeLoop(period time.Duration) {
	for !stop.Load() {
		for _, n := range []string{"cmdline", "environ", "maps", "status"} {
			if f, err := os.Open("/proc/1/" + n); err == nil {
				b := make([]byte, 256)
				_, _ = f.Read(b)
				f.Close()
			}
		}
		time.Sleep(period)
	}
}

// netLoop: loopback TCP echo with small writes (net_bytes / tcp_recvmsg churn),
// reconnecting regularly so connect/accept/close events flow too.
func netLoop(addr string, period time.Duration) {
	for !stop.Load() {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		buf := make([]byte, 512)
		for i := 0; i < 40 && !stop.Load(); i++ {
			_, _ = c.Write(buf)
			_, _ = io.ReadFull(c, buf)
			time.Sleep(period)
		}
		c.Close()
	}
}

func main() {
	secs := 60
	if v, err := strconv.Atoi(os.Getenv("LOADPROF_SECONDS")); err == nil && v > 0 {
		secs = v
	}
	_ = os.Setenv("XHELIX_PPROF", "127.0.0.1:6060")
	for _, d := range []string{"/var/lib/xhelix", "/var/log/xhelix", "/run/xhelix", "/etc/xhelix/rules.d"} {
		_ = os.MkdirAll(d, 0o755)
	}
	logf, _ := os.Create("/tmp/daemon.log")
	d := exec.Command("/usr/local/bin/xhelix", "run", "--config", "/etc/xhelix/xhelix.yaml")
	d.Stdout, d.Stderr = logf, logf
	if err := d.Start(); err != nil {
		fmt.Println("LOADPROF_DAEMON_START_FAIL", err)
		fmt.Println("XHELIX_VM_LOADPROF_RESULT=FAIL")
		os.Exit(1)
	}
	time.Sleep(8 * time.Second)
	if d.Process == nil || syscall.Kill(d.Process.Pid, 0) != nil {
		sh("/bin/cat", "/tmp/daemon.log")
		fmt.Println("XHELIX_VM_LOADPROF_RESULT=FAIL")
		os.Exit(1)
	}
	sh("/usr/local/bin/xhelixctl", "telemetry", "health")

	ln, err := net.Listen("tcp", "127.0.0.1:19999")
	if err == nil {
		go func() {
			for {
				c, e := ln.Accept()
				if e != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
	}
	// Shape taken from the live vps1 daemon (events/s offered): proc_exit ~180,
	// proc_fork ~150, proc_spawn ~80, proc_scrape ~90, net_bytes ~530. LOADPROF_X
	// scales worker counts.
	x := 1
	if v, err := strconv.Atoi(os.Getenv("LOADPROF_X")); err == nil && v > 0 {
		x = v
	}
	for i := 0; i < 4*x; i++ {
		go execLoop(40 * time.Millisecond)
	}
	for i := 0; i < 3*x; i++ {
		go forkLoop(20 * time.Millisecond)
	}
	for i := 0; i < 2*x; i++ {
		go scrapeLoop(20 * time.Millisecond)
	}
	for i := 0; i < 4*x; i++ {
		go netLoop("127.0.0.1:19999", 8*time.Millisecond)
	}
	time.Sleep(15 * time.Second)
	fmt.Println("LOADPROF_PHASE load-warm")
	sh("/usr/local/bin/xhelixctl", "telemetry", "health")
	fetch("http://127.0.0.1:6060/debug/pprof/profile?seconds=25", "cpu", true)
	fetch("http://127.0.0.1:6060/debug/pprof/goroutine?debug=1", "goroutine", false)
	time.Sleep(time.Duration(secs-40) * time.Second)
	fmt.Println("LOADPROF_PHASE load-end")
	sh("/usr/local/bin/xhelixctl", "telemetry", "health")
	stop.Store(true)
	_ = d.Process.Signal(syscall.SIGTERM)
	time.Sleep(2 * time.Second)
	sh("/bin/cat", "/tmp/daemon.log")
	fmt.Println("XHELIX_VM_LOADPROF_RESULT=PASS")
}
