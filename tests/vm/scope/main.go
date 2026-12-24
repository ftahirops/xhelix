//go:build linux && xhelix_vm

// Guest-only proof of scoped collection
// (docs/SCOPED_LOSSLESS_TELEMETRY_PLAN_2026-12-01.md, mechanism M1, proof P1).
// Must run only as PID 1's child inside run_preflight.py's VM (--scope).
//
// It loads the PRODUCTION xhelix-progs.o through the real sensor backend with
// scoped collection on, and proves: processes outside a registered cage slice
// produce ZERO events however busy they are, processes inside produce all of
// theirs, and filtering is never counted as loss.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
	fmt.Printf("SCOPE_CHECK %s=%s %s\n", name, state, detail)
}

func fatal(msg string, err error) {
	fmt.Printf("SCOPE_FATAL %s: %v\n", msg, err)
	fmt.Println("XHELIX_VM_SCOPE_RESULT=FAIL")
	os.Exit(1)
}

func mkdir(p string) {
	if err := os.MkdirAll(p, 0o755); err != nil {
		fatal("mkdir "+p, err)
	}
}

func cgID(p string) uint64 {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return 0
	}
	return st.Ino
}

// worker: runs INSIDE whatever cgroup it was started in. It execs /bin/true
// n times and makes c TCP connects to port.
func worker() {
	// SCOPE_MOVE_TO: move this process to another cgroup (needs root).
	if dst := os.Getenv("SCOPE_MOVE_TO"); dst != "" {
		if err := os.WriteFile(filepath.Join(dst, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o200); err != nil {
			os.Exit(9)
		}
		fmt.Printf("MOVED pid=%d\n", os.Getpid())
		return
	}
	// SCOPE_SPAWN_INTO: start a child DIRECTLY in another cgroup with
	// clone3(CLONE_INTO_CGROUP). It never calls cgroup_attach_task.
	if dst := os.Getenv("SCOPE_SPAWN_INTO"); dst != "" {
		fd, err := unix.Open(dst, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			os.Exit(10)
		}
		child := exec.Command("/bin/true")
		child.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		if err := child.Start(); err != nil {
			os.Exit(11)
		}
		fmt.Printf("MOVED pid=%d\n", child.Process.Pid)
		_ = child.Wait()
		return
	}
	n, _ := strconv.Atoi(os.Getenv("SCOPE_EXECS"))
	c, _ := strconv.Atoi(os.Getenv("SCOPE_CONNECTS"))
	port := os.Getenv("SCOPE_PORT")
	for i := 0; i < n; i++ {
		_ = exec.Command("/bin/true").Run()
	}
	for i := 0; i < c; i++ {
		if conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second); err == nil {
			conn.Close()
		}
	}
	// SCOPE_STREAM_WRITES small writes of SCOPE_STREAM_SIZE bytes on ONE flow.
	if w, _ := strconv.Atoi(os.Getenv("SCOPE_STREAM_WRITES")); w > 0 {
		size, _ := strconv.Atoi(os.Getenv("SCOPE_STREAM_SIZE"))
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+os.Getenv("SCOPE_STREAM_PORT"), time.Second)
		if err != nil {
			os.Exit(7)
		}
		buf := make([]byte, size)
		for i := 0; i < w; i++ {
			if _, err := conn.Write(buf); err != nil {
				os.Exit(8)
			}
		}
		// Stay connected and silent: whatever the kernel still holds back is
		// only reported if it does not wait for close.
		if h, _ := strconv.Atoi(os.Getenv("SCOPE_STREAM_HOLD_MS")); h > 0 {
			time.Sleep(time.Duration(h) * time.Millisecond)
		}
		conn.Close()
	}
}

// runWorker starts the worker directly inside cgroup dir ("" = this cgroup).
func runWorker(dir string, execs, connects int, port string) error {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "SCOPE_WORKER=1", "SCOPE_EXECS="+strconv.Itoa(execs), "SCOPE_CONNECTS="+strconv.Itoa(connects), "SCOPE_PORT="+port)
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

// streamTally sums the byte deltas the sensor reported for one flow.
type streamTally struct {
	mu     sync.Mutex
	port   string
	events int
	bytes  uint64
}

func (st *streamTally) snapshot() (events int, bytes uint64) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.events, st.bytes
}

func (st *streamTally) reset() {
	st.mu.Lock()
	st.events, st.bytes = 0, 0
	st.mu.Unlock()
}

func (st *streamTally) add(ev model.Event) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.port == "" || ev.Tags["kind"] != "net_bytes" || ev.Tags["dir"] != "out" || ev.Tags["dst_port"] != st.port {
		return
	}
	n, _ := strconv.ParseUint(ev.Tags["bytes"], 10, 64)
	st.events++
	st.bytes += n
}

// moves records the cgroup_move events the sensor reported.
type moves struct {
	mu   sync.Mutex
	list []map[string]string
}

func (m *moves) add(ev model.Event) {
	if ev.Tags["kind"] != "cgroup_move" {
		return
	}
	m.mu.Lock()
	m.list = append(m.list, map[string]string{"target_pid": ev.Tags["target_pid"], "src_slice_id": ev.Tags["src_slice_id"], "dst_cgroup_id": ev.Tags["dst_cgroup_id"], "sensor": ev.Sensor})
	m.mu.Unlock()
}

func (m *moves) take() []map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.list
	m.list = nil
	return out
}

// runMover starts a process inside cgroup dir that moves itself to dst. It
// returns the mover's pid.
func runMover(dir, dst string) (string, error) { return runMoverMode(dir, "SCOPE_MOVE_TO", dst) }

// runSpawner starts a process inside dir that starts a CHILD directly in dst.
// It returns the child's pid.
func runSpawner(dir, dst string) (string, error) { return runMoverMode(dir, "SCOPE_SPAWN_INTO", dst) }

func runMoverMode(dir, mode, dst string) (string, error) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "SCOPE_WORKER=1", mode+"="+dst)
	if dir != "" {
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
		defer unix.Close(fd)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	}
	out, err := cmd.Output()
	pid := ""
	fmt.Sscanf(string(out), "MOVED pid=%s", &pid)
	return pid, err
}

type tally struct {
	mu      sync.Mutex
	total   int
	byKind  map[string]int
	byCG    map[uint64]int
	spawnCG map[uint64]int
}

func (t *tally) reset() {
	t.mu.Lock()
	t.total, t.byKind, t.byCG, t.spawnCG = 0, map[string]int{}, map[uint64]int{}, map[uint64]int{}
	t.mu.Unlock()
}

func (t *tally) snap() (total int, kinds map[string]int, cgs map[uint64]int, spawns map[uint64]int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	kinds, cgs, spawns = map[string]int{}, map[uint64]int{}, map[uint64]int{}
	for k, v := range t.byKind {
		kinds[k] = v
	}
	for k, v := range t.byCG {
		cgs[k] = v
	}
	for k, v := range t.spawnCG {
		spawns[k] = v
	}
	return t.total, kinds, cgs, spawns
}

func cpuTicks() int64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return (ru.Utime.Nano() + ru.Stime.Nano()) / int64(time.Millisecond)
}

func main() {
	if os.Getenv("SCOPE_WORKER") == "1" {
		worker()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_SCOPE") != "1" {
		fmt.Println("REFUSED: scope fixture requires disposable guest init parent")
		os.Exit(125)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("listen", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	const root = "/sys/fs/cgroup/xhelix.slice"
	slice1, slice2 := root+"/xhelix-app1.slice", root+"/xhelix-ghost.slice" // ghost is NOT registered
	unit1, unit2 := slice1+"/app1.service", slice2+"/ghost.service"
	deep := unit1 + "/a/b"
	slice3 := root + "/xhelix-app2.slice" // a second registered workload
	unit3 := slice3 + "/app2.service"
	for _, d := range []string{unit1, unit2, deep, unit3} {
		mkdir(d)
	}

	var scopeMu sync.Mutex
	scoped := []string{slice1, slice3}
	// A 1 MiB ring and a small consumer channel, so an overload can be forced.
	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ScopeRefresh: 300 * time.Millisecond, RingbufSizeMB: 1,
		ScopeSlices: func() []string {
			scopeMu.Lock()
			defer scopeMu.Unlock()
			return append([]string(nil), scoped...)
		}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan model.Event, 1024)
	if err := sensor.Start(ctx, out); err != nil {
		fatal("sensor start", err)
	}
	t := &tally{}
	t.reset()
	stream := &streamTally{}
	moved := &moves{}
	var received, received2 atomic.Int64 // app1 / app2
	id3 := cgID(unit3)
	var gate sync.Mutex // held by main to stall the consumer
	go func() {
		for ev := range out {
			gate.Lock()
			gate.Unlock()
			if ev.CGroupID == id3 {
				received2.Add(1)
			} else {
				received.Add(1)
			}
			stream.add(ev)
			moved.add(ev)
			t.mu.Lock()
			t.total++
			t.byKind[ev.Tags["kind"]]++
			t.byCG[ev.CGroupID]++
			if ev.Tags["kind"] == "proc_spawn" {
				t.spawnCG[ev.CGroupID]++
			}
			t.mu.Unlock()
		}
	}()
	settle := func() { time.Sleep(1500 * time.Millisecond) }
	settle()

	h := sensor.Health()
	check("s1_scoped_mode_armed", h.ScopeMode == "workloads" && h.ScopeSlices == 2, fmt.Sprintf("mode=%s slices=%d", h.ScopeMode, h.ScopeSlices))
	for _, p := range h.Programs {
		if p.Name == "tp_proc_spawn" || p.Name == "tp_proc_exit" || p.Name == "raw_tp_proc_fork" || p.Name == "kprobe_tcp_connect" {
			fmt.Printf("SCOPE_PROGRAM %s state=%s %s\n", p.Name, p.State, p.Reason)
		}
	}

	// ---- s2: activity OUTSIDE every registered slice ----
	t.reset()
	before := sensor.Health()
	cpu0 := cpuTicks()
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ { // the host: root cgroup
		wg.Add(1)
		go func() { defer wg.Done(); _ = runWorker("", 750, 75, port) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); _ = runWorker(unit2, 500, 50, port) }() // an unregistered slice under the same root
	wg.Wait()
	settle()
	cpuOut := cpuTicks() - cpu0
	total, kinds, _, _ := t.snap()
	after := sensor.Health()
	check("s2_out_of_scope_activity_produces_zero_events", total == 0, fmt.Sprintf("events=%d kinds=%v (3500 execs + 350 connects outside scope)", total, kinds))
	check("s2_filtered_events_are_counted", after.ScopedOut-before.ScopedOut >= 3500, fmt.Sprintf("scoped_out+%d", after.ScopedOut-before.ScopedOut))
	check("s2_filtering_is_not_loss", after.DropCount == before.DropCount && after.DropKernel == before.DropKernel, fmt.Sprintf("drop_count %d->%d drop_kernel %d->%d", before.DropCount, after.DropCount, before.DropKernel, after.DropKernel))
	fmt.Printf("SCOPE_OBSERVED sensor_process_cpu_ms_during_out_of_scope_flood=%d (includes this fixture's own workers' setup)\n", cpuOut)

	// ---- s3: activity INSIDE the registered slice ----
	const execs, connects = 200, 50
	t.reset()
	if err := runWorker(unit1, execs, connects, port); err != nil {
		fatal("in-scope worker", err)
	}
	settle()
	total, kinds, cgs, spawns := t.snap()
	id1 := cgID(unit1)
	foreign := 0
	for cg, n := range cgs {
		if cg != id1 {
			foreign += n
		}
	}
	// execs of /bin/true plus the worker's own exec
	check("s3_in_scope_execs_all_received", spawns[id1] == execs+1, fmt.Sprintf("proc_spawn=%d want=%d", spawns[id1], execs+1))
	check("s3_in_scope_connects_received", kinds["net_connect"] >= connects, fmt.Sprintf("net_connect=%d want>=%d", kinds["net_connect"], connects))
	check("s3_every_event_belongs_to_the_workload", foreign == 0 && total > 0, fmt.Sprintf("events=%d foreign=%d kinds=%v", total, foreign, kinds))

	// ---- s4: in-scope work DURING an out-of-scope flood ----
	t.reset()
	before = sensor.Health()
	stop := make(chan struct{})
	var flood sync.WaitGroup
	for g := 0; g < 6; g++ {
		flood.Add(1)
		go func() {
			defer flood.Done()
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
	time.Sleep(300 * time.Millisecond)
	if err := runWorker(unit1, execs, connects, port); err != nil {
		fatal("in-scope worker under flood", err)
	}
	close(stop)
	flood.Wait()
	settle()
	total, kinds, cgs, spawns = t.snap()
	after = sensor.Health()
	foreign = 0
	for cg, n := range cgs {
		if cg != id1 {
			foreign += n
		}
	}
	check("s4_under_flood_in_scope_execs_exact", spawns[id1] == execs+1, fmt.Sprintf("proc_spawn=%d want=%d", spawns[id1], execs+1))
	check("s4_under_flood_no_foreign_event", foreign == 0, fmt.Sprintf("events=%d foreign=%d", total, foreign))
	check("s4_under_flood_no_loss", after.DropCount == before.DropCount, fmt.Sprintf("drop_count %d->%d flood_filtered=%d", before.DropCount, after.DropCount, after.ScopedOut-before.ScopedOut))

	// ---- s5: a nested cgroup below the slice is in scope ----
	t.reset()
	if err := runWorker(deep, 20, 0, port); err != nil {
		fatal("deep worker", err)
	}
	settle()
	_, _, _, spawns = t.snap()
	check("s5_nested_cgroup_in_scope", spawns[cgID(deep)] == 21, fmt.Sprintf("proc_spawn=%d want=21", spawns[cgID(deep)]))

	// ---- p7: a workload process that moves a task to another cgroup is reported ----
	sliceID := strconv.FormatUint(cgID(slice1), 10)
	// Everything the workload did so far (hundreds of ordinary forks and
	// execs) must not have produced a single cgroup_move record.
	check("p7_ordinary_forks_produce_no_move_record", len(moved.take()) == 0, "")
	pidOut, err := runMover(unit1, "/sys/fs/cgroup") // a root workload process leaves its slice
	settle()
	got := moved.take()
	check("p7_leaving_the_slice_is_reported", err == nil && len(got) == 1 && got[0]["target_pid"] == pidOut && got[0]["src_slice_id"] == sliceID && got[0]["sensor"] == "ebpf.cgroup",
		fmt.Sprintf("events=%v mover_pid=%s slice_id=%s err=%v", got, pidOut, sliceID, err))
	pidIn, err := runMover(unit1, deep) // a move inside the slice is reported too; userspace judges it
	settle()
	got = moved.take()
	check("p7_move_inside_slice_reported_with_destination", err == nil && len(got) == 1 && got[0]["target_pid"] == pidIn && got[0]["dst_cgroup_id"] == strconv.FormatUint(cgID(deep), 10),
		fmt.Sprintf("events=%v dst_id=%d err=%v", got, cgID(deep), err))
	// The bypass of the hook above: a child started DIRECTLY in another cgroup.
	childPid, err := runSpawner(unit1, "/sys/fs/cgroup")
	settle()
	got = moved.take()
	check("p7_child_started_in_another_cgroup_is_reported", err == nil && len(got) == 1 && got[0]["target_pid"] == childPid && got[0]["src_slice_id"] == sliceID && got[0]["dst_cgroup_id"] == strconv.FormatUint(cgID("/sys/fs/cgroup"), 10),
		fmt.Sprintf("events=%v child_pid=%s err=%v", got, childPid, err))
	_, err = runSpawner(unit2, "/sys/fs/cgroup") // an out-of-scope process doing the same: not reported
	settle()
	got = moved.take()
	check("p7_out_of_scope_spawner_not_reported", err == nil && len(got) == 0, fmt.Sprintf("events=%v err=%v", got, err))
	_, err = runMover(unit2, "/sys/fs/cgroup") // a process outside every workload moves: not our business
	settle()
	got = moved.take()
	check("p7_out_of_scope_mover_not_reported", err == nil && len(got) == 0, fmt.Sprintf("events=%v err=%v", got, err))

	// ---- p4: bytes are counted in the kernel, not sent one event per write ----
	drain, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("drain listen", err)
	}
	var drained atomic.Int64
	go func() {
		for {
			c, err := drain.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := c.Read(buf)
					drained.Add(int64(n))
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	const writes, writeSize = 100000, 37
	stream.mu.Lock()
	stream.port = strconv.Itoa(drain.Addr().(*net.TCPAddr).Port)
	stream.mu.Unlock()
	{
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "SCOPE_WORKER=1", "SCOPE_STREAM_WRITES="+strconv.Itoa(writes), "SCOPE_STREAM_SIZE="+strconv.Itoa(writeSize), "SCOPE_STREAM_PORT="+stream.port)
		fd, err := unix.Open(unit1, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			fatal("open unit1", err)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		runErr := cmd.Run()
		unix.Close(fd)
		if runErr != nil {
			fatal("stream worker", runErr)
		}
	}
	settle()
	stream.mu.Lock()
	sEvents, sBytes := stream.events, stream.bytes
	stream.mu.Unlock()
	const wantBytes = writes * writeSize
	check("p4_byte_total_is_exact", sBytes == wantBytes && uint64(drained.Load()) == wantBytes,
		fmt.Sprintf("sensor_reported=%d sent=%d peer_received=%d", sBytes, wantBytes, drained.Load()))
	check("p4_a_handful_of_events_not_one_per_write", sEvents >= 2 && sEvents <= 8,
		fmt.Sprintf("net_bytes events for the flow=%d for %d writes (first activity + periodic + remainder at close)", sEvents, writes))

	// ---- p4b: a burst, then silence on a connection that stays OPEN ----
	// The kernel reports on the next write or at close. With a 1 GiB byte
	// trigger an 80 MB burst followed by silence was never reported until the
	// connection closed: for a volume rule ("50 MB out in a minute") that is an
	// unbounded delay. The bytes still held back must stay below a small bound.
	{
		const bWrites, bSize, hold = 20000, 4096, 4000
		stream.reset()
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "SCOPE_WORKER=1", "SCOPE_STREAM_WRITES="+strconv.Itoa(bWrites), "SCOPE_STREAM_SIZE="+strconv.Itoa(bSize),
			"SCOPE_STREAM_PORT="+stream.port, "SCOPE_STREAM_HOLD_MS="+strconv.Itoa(hold))
		fd, err := unix.Open(unit1, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			fatal("open unit1", err)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		if err := cmd.Start(); err != nil {
			fatal("burst worker", err)
		}
		time.Sleep(2500 * time.Millisecond) // the writes are done; the connection is idle and open
		_, mid := stream.snapshot()
		_ = cmd.Wait()
		unix.Close(fd)
		settle()
		_, final := stream.snapshot()
		const total = bWrites * bSize
		check("p4b_burst_on_an_idle_open_connection_is_reported_before_close", mid+(1<<20) >= total,
			fmt.Sprintf("reported while still open=%d of %d bytes (held back %d, bound 1 MiB)", mid, total, int64(total)-int64(mid)))
		check("p4b_total_still_exact_after_close", final == total, fmt.Sprintf("final=%d want=%d", final, total))
	}

	// ---- p2: the daemon received exactly what the kernel emitted ----
	acct := func(slice string) (emitted, lost uint64) {
		for _, w := range sensor.Health().ScopeWorkloads {
			if w.Slice == slice {
				return w.Emitted, w.Lost
			}
		}
		return 0, 0
	}
	settle()
	em1, lost1 := acct(slice1)
	check("p2_received_equals_kernel_emitted", em1 > 0 && uint64(received.Load()) == em1 && lost1 == 0,
		fmt.Sprintf("workload app1: kernel_emitted=%d daemon_received=%d kernel_lost=%d", em1, received.Load(), lost1))

	// ---- p3: force an overload on app1 only ----
	// Stall the consumer. Back-pressure stops the reader, the 1 MiB ring
	// fills, and the kernel must count every event it cannot write, against
	// app1 and nothing else.
	gate.Lock()
	if err := runWorker(unit1, 3000, 0, port); err != nil {
		gate.Unlock()
		fatal("overload worker", err)
	}
	gate.Unlock()
	settle()
	settle()
	em1b, lost1b := acct(slice1)
	check("p3_forced_overload_loss_is_counted", lost1b > 0, fmt.Sprintf("kernel_lost=%d", lost1b))
	check("p3_everything_emitted_was_received", uint64(received.Load()) == em1b, fmt.Sprintf("kernel_emitted=%d daemon_received=%d", em1b, received.Load()))
	// The worker produced a known minimum of events: 3000 execs, each with a
	// fork, an exec and an exit. Emitted plus lost must cover all of them.
	produced := (em1b - em1) + lost1b
	check("p3_emitted_plus_lost_accounts_for_all", produced >= 9000, fmt.Sprintf("emitted+lost during overload=%d (>= 9000 expected) lost_share=%.0f%%", produced, 100*float64(lost1b)/float64(produced)))
	// The other workload, active after the stall, loses nothing.
	if err := runWorker(unit3, 100, 10, port); err != nil {
		fatal("second workload", err)
	}
	settle()
	em2, lost2 := acct(slice3)
	check("p3_other_workload_loses_nothing", lost2 == 0 && em2 > 0 && uint64(received2.Load()) == em2, fmt.Sprintf("workload app2: kernel_emitted=%d daemon_received=%d kernel_lost=%d", em2, received2.Load(), lost2))
	_, lost1c := acct(slice1)
	check("p3_loss_stops_when_overload_ends", lost1c == lost1b, fmt.Sprintf("app1 kernel_lost %d -> %d", lost1b, lost1c))
	hl := sensor.Health()
	check("p3_loss_is_visible_in_sensor_health", hl.DropCount > 0 && hl.DropConsumerFull == 0, fmt.Sprintf("drop_count=%d consumer_drops=%d (back-pressure: the consumer never drops)", hl.DropCount, hl.DropConsumerFull))

	// ---- s6: the slice is recreated (new cgroup id) ----
	oldSlice := cgID(slice1)
	for _, d := range []string{deep, filepath.Dir(deep), unit1, slice1} {
		for i := 0; i < 200; i++ {
			if err := unix.Rmdir(d); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	mkdir(unit1)
	newSlice := cgID(slice1)
	settle()
	t.reset()
	if err := runWorker(unit1, 20, 0, port); err != nil {
		fatal("worker after recreate", err)
	}
	settle()
	_, _, _, spawns = t.snap()
	h = sensor.Health()
	_, lostAfterRecreate := acct(slice1)
	check("s6_counters_survive_slice_recreation", lostAfterRecreate == lost1b, fmt.Sprintf("app1 kernel_lost before=%d after=%d", lost1b, lostAfterRecreate))
	check("s6_recreated_slice_back_in_scope", oldSlice != newSlice && spawns[cgID(unit1)] == 21 && h.ScopeSlices == 2,
		fmt.Sprintf("slice_id %d->%d proc_spawn=%d slices=%d", oldSlice, newSlice, spawns[cgID(unit1)], h.ScopeSlices))

	// ---- s7: the workload is removed from scope ----
	scopeMu.Lock()
	scoped = nil
	scopeMu.Unlock()
	settle()
	t.reset()
	_ = runWorker(unit1, 50, 10, port)
	settle()
	total, kinds, _, _ = t.snap()
	h = sensor.Health()
	check("s7_removed_workload_produces_nothing", total == 0 && h.ScopeSlices == 0, fmt.Sprintf("events=%d kinds=%v slices=%d", total, kinds, h.ScopeSlices))

	if failed != 0 {
		fmt.Printf("SCOPE_SUMMARY failed=%d\n", failed)
		fmt.Println("XHELIX_VM_SCOPE_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("SCOPE_SUMMARY failed=0")
	fmt.Println("XHELIX_VM_SCOPE_RESULT=PASS")
}
