//go:build linux && xhelix_vm

// Guest-only proof (disposable VM) that the fork-event budget is per workload
// slice and in-scope only (review finding F10): an out-of-scope fork storm, or
// a noisy neighbour workload, must not make ANOTHER workload lose fork events,
// and a workload's own refused forks are charged to that workload.
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_ESC=1 /tmp/vm-esc
//
// The daemon must be stopped (the fixture loads the production sensor object
// itself). It uses Config.ForkRatePerCPU to lower the budget so the guard trips
// on a small VM.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors/ebpf"
	"golang.org/x/sys/unix"
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("ESC_CHECK %s=%s %s\n", name, state, detail)
}

func mkdir(p string) {
	if err := os.MkdirAll(p, 0o755); err != nil {
		fmt.Println("mkdir", p, err)
		os.Exit(1)
	}
}

func cgID(p string) uint64 {
	var st unix.Stat_t
	if unix.Stat(p, &st) != nil {
		return 0
	}
	return st.Ino
}

func worker() {
	n, _ := strconv.Atoi(os.Getenv("ESC_FORKS"))
	pace, _ := strconv.Atoi(os.Getenv("ESC_PACE_MS"))
	for i := 0; i < n; i++ {
		_ = exec.Command("/bin/true").Run()
		if pace > 0 {
			time.Sleep(time.Duration(pace) * time.Millisecond)
		}
	}
}

func runWorker(dir string, forks, paceMS int) error {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "ESC_WORKER=1", "ESC_FORKS="+strconv.Itoa(forks), "ESC_PACE_MS="+strconv.Itoa(paceMS))
	if dir != "" {
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	}
	return cmd.Run()
}

func main() {
	if os.Getenv("ESC_WORKER") == "1" {
		worker()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_ESC") != "1" {
		fmt.Println("REFUSED: esc fixture requires a disposable guest and a systemd parent")
		os.Exit(125)
	}
	const root = "/sys/fs/cgroup/xhelix.slice"
	s1, s2 := root+"/xhelix-escfa.slice", root+"/xhelix-escfb.slice"
	u1, u2 := s1+"/a.service", s2+"/b.service"
	mkdir(u1)
	mkdir(u2)
	id2 := cgID(u2)

	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ScopeRefresh: 300 * time.Millisecond, RingbufSizeMB: 8,
		ForkRatePerCPU: 40,
		ScopeSlices:    func() []string { return []string{s1, s2} }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan model.Event, 4096)
	if err := sensor.Start(ctx, out); err != nil {
		fmt.Println("sensor start:", err)
		os.Exit(1)
	}
	var forksB atomic.Int64
	go func() {
		for ev := range out {
			if ev.Tags["kind"] == "proc_fork" && ev.CGroupID == id2 {
				forksB.Add(1)
			}
		}
	}()
	time.Sleep(1500 * time.Millisecond)
	lost := func(slice string) uint64 {
		for _, w := range sensor.Health().ScopeWorkloads {
			if w.Slice == slice {
				return w.Lost
			}
		}
		return 1 << 62
	}

	// F10a: an out-of-scope fork storm (4 busy loops, far above 40/s/CPU) runs
	// while workload B forks 20 times at 10/s. Every one of B's forks must be
	// reported and B must be charged nothing: before the fix the storm used up
	// the one global per-CPU budget and B's forks were refused unaccounted.
	stop := make(chan struct{})
	var storm sync.WaitGroup
	for g := 0; g < 4; g++ {
		storm.Add(1)
		go func() {
			defer storm.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = exec.Command("/bin/true").Run()
				}
			}
		}()
	}
	time.Sleep(500 * time.Millisecond)
	b0 := forksB.Load()
	lostB0 := lost(s2)
	if err := runWorker(u2, 20, 100); err != nil {
		fmt.Println("worker:", err)
		os.Exit(1)
	}
	close(stop)
	storm.Wait()
	time.Sleep(1500 * time.Millisecond)
	gotB := forksB.Load() - b0
	check("f10_out_of_scope_storm_does_not_consume_workload_budget", gotB >= 20, fmt.Sprintf("workload B proc_fork events=%d want>=20 (out-of-scope storm ran throughout)", gotB))
	check("f10_workload_not_charged_for_other_processes", lost(s2) == lostB0, fmt.Sprintf("B lost %d -> %d", lostB0, lost(s2)))

	// F10b: workload A forks far above its own budget while B keeps forking at
	// a low rate. A's refusals are charged to A; B loses nothing and still gets
	// every fork reported.
	lostA0, lostB1, b1 := lost(s1), lost(s2), forksB.Load()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = runWorker(u1, 600, 0) }()
	go func() { defer wg.Done(); _ = runWorker(u2, 20, 100) }()
	wg.Wait()
	time.Sleep(1500 * time.Millisecond)
	gotB = forksB.Load() - b1
	check("f10_noisy_workload_refusals_charged_to_itself", lost(s1) > lostA0, fmt.Sprintf("A lost %d -> %d", lostA0, lost(s1)))
	check("f10_noisy_neighbour_does_not_starve_other_workload", gotB >= 20 && lost(s2) == lostB1, fmt.Sprintf("B proc_fork=%d want>=20, B lost %d -> %d", gotB, lostB1, lost(s2)))

	fmt.Printf("ESC_SUMMARY failed=%d\n", failed)
	if failed != 0 {
		fmt.Println("XHELIX_VM_ESC_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_ESC_RESULT=PASS")
}
