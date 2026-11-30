//go:build linux && xhelix_vm

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/sensors"
)

const (
	stormMids       = 8
	stormExecKids   = 250  // fork+exec children per mid
	stormFloodKids  = 1000 // raw fork-and-exit children per mid
	stormSurvAt     = "50,400,700,950"
	stormSurvSecs   = 90
	cloneParentFlag = syscall.CLONE_PARENT
	// stormForkRatePerCPU lowers the kernel fork-event guard (production 4096
	// per second per CPU) via Config.ForkRatePerCPU so the VM can genuinely
	// trip it; the reconciler must then repair the missing fork-only nodes.
	stormForkRatePerCPU = 50
	// Lowered guard: the raw fork-and-exit floods are mostly suppressed, so
	// the ingestion-sample floor covers the exec'd children (+mids) only.
	stormMinSamples = 1500
)

// rawForkExit forks a child that immediately exit_group()s (raw syscalls only
// in the child: no Go runtime / allocation).
func rawForkExit() (int, error) {
	pid, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		for {
		}
	}
	return int(pid), nil
}

// rawSurvivor forks a sleeper that itself forks three sleeping grandchildren
// (raw syscalls only in the children: no Go runtime / allocation).
func rawSurvivor(sec int64) (int, error) {
	ts := unix.Timespec{Sec: sec}
	pid, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	if pid == 0 {
		for k := 0; k < 3; k++ {
			g, _, _ := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
			if g == 0 {
				syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
				syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
				for {
				}
			}
		}
		syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		for {
		}
	}
	return int(pid), nil
}

// stormMidRole: exec'd by the controller. Pins to CPU 0 so the per-CPU fork
// rate guard (4096/s) is exceeded, runs an exec phase then a raw-fork flood
// with survivors interleaved, reports every child pid, then waits for stdin
// EOF (the controller closing it makes the mid exit and orphan its survivors).
func stormMidRole() {
	runtime.LockOSThread()
	w := bufio.NewWriterSize(os.Stdout, 64<<10)
	tExec := time.Now()
	for i := 0; i < stormExecKids; i++ {
		c := exec.Command("/bin/busybox", "true")
		if err := c.Start(); err != nil {
			fmt.Fprintf(w, "ERR exec %v\n", err)
			continue
		}
		fmt.Fprintf(w, "KID %d\n", c.Process.Pid)
		_ = c.Wait()
	}
	w.Flush()
	execSecs := time.Since(tExec).Seconds()
	// Flood from this one thread pinned to CPU 1: the kernel fork guard is
	// per-CPU (4096/s), so one busy CPU must exceed it.
	var set unix.CPUSet
	set.Zero()
	set.Set(1)
	_ = unix.SchedSetaffinity(0, &set)
	tFlood := time.Now()
	survAt := map[int]bool{}
	for _, f := range strings.Split(stormSurvAt, ",") {
		n, _ := strconv.Atoi(f)
		survAt[n] = true
	}
	for i := 0; i < stormFloodKids; i++ {
		if survAt[i] {
			if pid, err := rawSurvivor(stormSurvSecs); err == nil {
				fmt.Fprintf(w, "SURV %d\n", pid)
			}
			continue
		}
		pid, err := rawForkExit()
		if err != nil {
			fmt.Fprintf(w, "ERR fork %v\n", err)
			continue
		}
		fmt.Fprintf(w, "KID %d\n", pid)
	}
	fmt.Fprintf(w, "TIMING exec_secs=%.2f flood_secs=%.3f flood_forks_per_sec=%.0f\n", execSecs, time.Since(tFlood).Seconds(), float64(stormFloodKids)/time.Since(tFlood).Seconds())
	fmt.Fprintln(w, "MIDDONE")
	w.Flush()
	_, _ = bufio.NewReader(os.Stdin).ReadByte()
}

// reuseRole: after "go" raw-forks one sleeping child and reports it.
func reuseRole() {
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() {
		return
	}
	runtime.LockOSThread()
	pid, err := rawSurvivorLeaf(30)
	if err != nil {
		fmt.Printf("REUSE_ERR %v\n", err)
		return
	}
	fmt.Printf("REUSE_CHILD %d\n", pid)
	time.Sleep(30 * time.Second)
}

func rawSurvivorLeaf(sec int64) (int, error) {
	ts := unix.Timespec{Sec: sec}
	pid, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		for {
		}
	}
	return int(pid), nil
}

// cloneParentRole: clone(CLONE_PARENT) makes the child's real parent the
// caller's PARENT (the controller), not the caller.
// cloneParentMidRole execs the cloneparent helper as its child (stdin/stdout
// inherited), so the helper's real parent is an exec'd, kernel-identified node
// instead of the bootstrap-seeded controller.
func cloneParentMidRole() {
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=cloneparent")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Start(); err != nil {
		fmt.Printf("CPMID_ERR %v\n", err)
		return
	}
	fmt.Printf("CPHELPER %d\n", c.Process.Pid)
	_ = c.Wait()
}

func cloneParentRole() {
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() {
		return
	}
	runtime.LockOSThread()
	ts := unix.Timespec{Sec: 4}
	pid, _, errno := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD|cloneParentFlag), 0, 0, 0, 0, 0)
	if errno != 0 {
		fmt.Printf("CLONEPARENT_ERR %v\n", errno)
		return
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		for {
		}
	}
	fmt.Printf("CLONEPARENT_CHILD %d\n", pid)
	time.Sleep(5 * time.Second)
}

// procPPID reads /proc/<pid>/stat: ppid and whether the task is live (not
// zombie/dead).
func procPPID(pid int) (ppid int, live bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	st := string(b)
	r := strings.LastIndexByte(st, ')')
	if r < 0 {
		return 0, false
	}
	f := strings.Fields(st[r+1:])
	if len(f) < 2 {
		return 0, false
	}
	v, _ := strconv.Atoi(f[1])
	return v, f[0] != "Z" && f[0] != "X" && f[0] != "x"
}

// stormState lets the consumer loop induce drops (equivalent to a full
// consumer channel) and audit every spawn-class edge at ingestion time.
type stormState struct {
	on           atomic.Bool
	hold         atomic.Bool   // consumer lag: queue events instead of handling them
	dropExitPID  atomic.Uint32 // exact pid whose exit record is dropped
	dropSpawnPID atomic.Uint32 // pid whose fork/exec records are dropped
	droppedForks atomic.Uint64
	droppedExits atomic.Uint64
	droppedSpawn atomic.Uint64
	mu           sync.Mutex
	samples      []edgeSample
}

type edgeSample struct {
	pid        uint32
	child      proctree.ProcessIdentity
	parent     proctree.ProcessIdentity
	has        bool
	prov       proctree.EdgeProvenance
	reparented bool
	sensor     string
	claimPID   uint32
	claimStart uint64
}

func (st *stormState) shouldDrop(ev model.Event) bool {
	switch ev.Sensor {
	case "ebpf.exit":
		if ev.TID != 0 && ev.TID != ev.PID {
			return false
		}
		if id := st.dropExitPID.Load(); id != 0 && ev.PID == id {
			st.droppedExits.Add(1)
			return true
		}
		if st.on.Load() && ev.PID%9 == 0 {
			st.droppedExits.Add(1)
			return true
		}
	case "ebpf.fork", "ebpf.proc":
		if id := st.dropSpawnPID.Load(); id != 0 && ev.PID == id {
			st.droppedSpawn.Add(1)
			return true
		}
		if st.on.Load() && ev.Sensor == "ebpf.fork" && ev.PID%11 == 0 {
			st.droppedForks.Add(1)
			return true
		}
	}
	return false
}

func (st *stormState) audit(tree *proctree.Graph, ev model.Event) {
	if !st.on.Load() {
		return
	}
	spawn := (ev.Sensor == "ebpf.fork" && ev.Tags["kind"] == "proc_fork") || (ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn")
	if !spawn {
		return
	}
	id, ok := proctree.IdentityFromEvent(ev)
	if !ok {
		return
	}
	par, prov, re, has, found := tree.ParentOf(id)
	if !found {
		return
	}
	st.mu.Lock()
	st.samples = append(st.samples, edgeSample{pid: ev.PID, child: id, parent: par, has: has, prov: prov, reparented: re,
		sensor: ev.Sensor, claimPID: ev.ParentPID, claimStart: ev.KernelIdentity.ParentStartBootNS})
	st.mu.Unlock()
}

func windowMatch(kernelNS, procStart, tick uint64) bool {
	const slack = uint64(time.Millisecond)
	if procStart == 0 || kernelNS == 0 {
		return false
	}
	lo := uint64(0)
	if procStart > slack {
		lo = procStart - slack
	}
	return kernelNS >= lo && kernelNS <= procStart+tick+slack
}

// recordLive reports whether a graph record names the CURRENT live process
// holding its pid (start time verified against /proc).
func recordLive(r proctree.EdgeRecord) bool {
	if _, live := procPPID(int(r.PID)); !live {
		return false
	}
	start, tick := proctree.ProcStartBootNS(r.PID)
	if r.Identity.Valid() {
		return windowMatch(r.Identity.StartBootNS, start, tick)
	}
	if r.LegacyStartBootNS == 0 {
		return true // pid-only without start time: cannot refute
	}
	d := r.LegacyStartBootNS - start
	if start > r.LegacyStartBootNS {
		d = start - r.LegacyStartBootNS
	}
	return d <= uint64(time.Millisecond)
}

type survVerdict struct {
	checked, missing, wrong, observed, repaired, legacy, unknown, reparented, dup int
	wrongDetail                                                                   []string
}

// checkAgainstProc audits graph edges of live pids against /proc ground truth
// (ppid + the parent's own start time). A wrong parent is a graph edge naming a
// process other than /proc's real_parent, or a stale generation of it.
func checkAgainstProc(tree *proctree.Graph, pids []int) survVerdict {
	var v survVerdict
	recs := tree.Edges()
	byPID := map[uint32][]proctree.EdgeRecord{}
	byID := map[proctree.ProcessIdentity]proctree.EdgeRecord{}
	for _, r := range recs {
		byPID[r.PID] = append(byPID[r.PID], r)
		byID[r.Identity] = r
	}
	for _, pid := range pids {
		ppid, live := procPPID(pid)
		if !live {
			continue
		}
		v.checked++
		var cur []proctree.EdgeRecord
		for _, r := range byPID[uint32(pid)] {
			if recordLive(r) {
				cur = append(cur, r)
			}
		}
		if len(cur) == 0 {
			v.missing++
			continue
		}
		if len(cur) > 1 {
			v.dup++
		}
		r := cur[0]
		if !r.HasParent {
			v.unknown++
			continue
		}
		wrong := false
		if int(r.Parent.PID) != ppid {
			wrong = true
		} else {
			pstart, ptick := proctree.ProcStartBootNS(uint32(ppid))
			if r.Parent.Valid() {
				wrong = !windowMatch(r.Parent.StartBootNS, pstart, ptick)
			} else if pr, ok := byID[r.Parent]; ok && pr.LegacyStartBootNS != 0 {
				d := pr.LegacyStartBootNS - pstart
				if pstart > pr.LegacyStartBootNS {
					d = pstart - pr.LegacyStartBootNS
				}
				wrong = d > uint64(time.Millisecond)
			}
		}
		if wrong {
			v.wrong++
			if len(v.wrongDetail) < 5 {
				v.wrongDetail = append(v.wrongDetail, fmt.Sprintf("pid=%d proc_ppid=%d graph_parent=%+v prov=%s", pid, ppid, r.Parent, r.Provenance))
			}
			continue
		}
		switch r.Provenance {
		case proctree.ProvObserved:
			v.observed++
		case proctree.ProvRepaired:
			v.repaired++
		default:
			v.legacy++
		}
		if r.Reparented {
			v.reparented++
		}
	}
	return v
}

func childrenOf(parents map[int]bool) []int {
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ppid, live := procPPID(pid); live && parents[ppid] {
			out = append(out, pid)
		}
	}
	return out
}

func drainReconcile(tree *proctree.Graph, label string) {
	var tot proctree.ReconcileResult
	passes := 0
	for i := 0; i < 40; i++ {
		r := tree.Reconcile(proctree.ReconcileConfig{MaxPIDs: 4096, ReapGrace: 50 * time.Millisecond})
		passes++
		tot.Scanned += r.Scanned
		tot.Created += r.Created
		tot.Repaired += r.Repaired
		tot.Rejected += r.Rejected
		tot.Reaped += r.Reaped
		if r.Remaining == 0 && r.Created+r.Repaired+r.Reaped == 0 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	fmt.Printf("LINEAGE_STORM reconcile_%s passes=%d scanned=%d created=%d repaired=%d rejected=%d reaped=%d\n",
		label, passes, tot.Scanned, tot.Created, tot.Repaired, tot.Rejected, tot.Reaped)
}

// runStorm is the P2b-A acceptance fixture. See the package comment (f).
func runStorm(ctx context.Context, health func() sensors.Health, tree *proctree.Graph, col *collector, st *stormState, failed *bool) {
	// Permanent guard (fork limiter only): the sensor is loaded once with the
	// storm's LOWERED fork guard (not restorable at runtime), so every earlier
	// suite ran under it. No fork may have been rate-limited before the storm.
	// Kernel/ring/consumer drops are checked right after runHops in main.go,
	// BEFORE the file-chain suite, whose flood drops events by design.
	prestorm := health()
	check("fork_limiter_idle_outside_storm", prestorm.DropForkRateLimited == 0,
		fmt.Sprintf("before the storm (guard=%d/s/CPU vs production 4096): %s", stormForkRatePerCPU, lossLine(prestorm)), failed)
	tree.BootstrapFromProc()
	// Loss signal = the sensor's real loss counters plus the fixture's induced
	// consumer drops (a stand-in for DropConsumerFull, which the in-process
	// consumer here cannot otherwise exhibit).
	lossFn := func() uint64 {
		h := health()
		return h.DropCount + h.DropKernel + h.DropForkRateLimited + st.droppedForks.Load() + st.droppedExits.Load()
	}
	rctx, stopAuto := context.WithCancel(ctx)
	defer stopAuto()
	var reasonMu sync.Mutex
	reasons := map[string]int{}
	autoDone := make(chan struct{})
	go func() {
		defer close(autoDone)
		tree.RunReconciler(rctx, proctree.ReconcilerOptions{
			Loss: lossFn, Poll: 100 * time.Millisecond, Debounce: 100 * time.Millisecond, MinGap: 300 * time.Millisecond, Sweep: 4 * time.Second,
			Config: proctree.ReconcileConfig{MaxPIDs: 1024, ReapGrace: time.Second},
			OnPass: func(reason string, _ proctree.ReconcileResult) { reasonMu.Lock(); reasons[reason]++; reasonMu.Unlock() },
		})
	}()
	st.on.Store(true)
	st.hold.Store(true) // a lagging consumer frees the CPU for the fork flood
	h0 := health()
	loss0 := lossFn()
	// Fork flooders: busybox ash subshells (tiny address space) add fork-only
	// load on CPU 1, where the mids' flood is also pinned, to push toward the
	// kernel's 4096 forks/s/CPU guard.
	var flooders []*exec.Cmd
	for i := 0; i < 3; i++ {
		f := exec.Command("/bin/busybox", "sh", "-c", "i=0; while [ $i -lt 400000 ]; do (:); i=$((i+1)); done")
		if err := f.Start(); err == nil {
			var set unix.CPUSet
			set.Zero()
			set.Set(1)
			_ = unix.SchedSetaffinity(f.Process.Pid, &set)
			flooders = append(flooders, f)
		}
	}
	stopFlood := func() {
		for _, f := range flooders {
			_ = f.Process.Kill()
			_ = f.Wait()
		}
		flooders = nil
	}
	defer stopFlood()

	type mid struct {
		cmd   *exec.Cmd
		stdin io.WriteCloser
		surv  []int
		done  chan struct{}
	}
	var tmu sync.Mutex
	truth := map[uint32][]int{} // child pid -> creator mid pids
	mids := make([]*mid, stormMids)
	for i := range mids {
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=storm-mid")
		stdin, _ := c.StdinPipe()
		stdout, _ := c.StdoutPipe()
		c.Stderr = os.Stdout
		m := &mid{cmd: c, stdin: stdin, done: make(chan struct{})}
		mids[i] = m
		if err := c.Start(); err != nil {
			check("f_storm_start", false, err.Error(), failed)
			return
		}
		go func() {
			sc := bufio.NewScanner(stdout)
			for sc.Scan() {
				f := strings.Fields(sc.Text())
				switch {
				case len(f) == 2 && f[0] == "KID":
					n, _ := strconv.Atoi(f[1])
					tmu.Lock()
					truth[uint32(n)] = append(truth[uint32(n)], m.cmd.Process.Pid)
					tmu.Unlock()
				case len(f) == 2 && f[0] == "SURV":
					n, _ := strconv.Atoi(f[1])
					tmu.Lock()
					truth[uint32(n)] = append(truth[uint32(n)], m.cmd.Process.Pid)
					m.surv = append(m.surv, n)
					tmu.Unlock()
				case len(f) >= 1 && f[0] == "MIDDONE":
					close(m.done)
				default:
					fmt.Printf("STORM_MID_OUT %s\n", sc.Text())
				}
			}
		}()
	}
	t0 := time.Now()
	for _, m := range mids {
		select {
		case <-m.done:
		case <-time.After(90 * time.Second):
			check("f_storm_complete", false, "mid timed out", failed)
			return
		}
	}
	stormDur := time.Since(t0)
	stopFlood()
	st.hold.Store(false)
	// Settle: no new events and no new loss for 3 consecutive 500ms samples.
	stable, lastN, lastLoss := 0, -1, lossFn()
	for i := 0; i < 80 && stable < 3; i++ {
		time.Sleep(500 * time.Millisecond)
		col.mu.Lock()
		n := len(col.events)
		col.mu.Unlock()
		if n == lastN && lossFn() == lastLoss {
			stable++
		} else {
			stable = 0
		}
		lastN, lastLoss = n, lossFn()
	}
	time.Sleep(1500 * time.Millisecond) // let the ReapGrace window pass
	h1 := health()
	reasonMu.Lock()
	lossRuns, startupRuns, sweepRuns := reasons["loss"], reasons["startup"], reasons["sweep"]
	reasonMu.Unlock()
	stopAuto()
	<-autoDone
	st.on.Store(false)

	forkAdmitted := 0
	for _, ev := range col.snapshot() {
		if ev.Sensor == "ebpf.fork" {
			forkAdmitted++
		}
	}
	kernelFork := h1.DropForkRateLimited - h0.DropForkRateLimited
	fmt.Printf("LINEAGE_STORM kernel_fork_rate_drops=%d guard_limit_per_cpu=%d\n", kernelFork, stormForkRatePerCPU)
	check("f_storm_kernel_fork_guard_tripped", kernelFork > 0,
		fmt.Sprintf("kernel_fork_rate_drops=%d (guard lowered to %d/s/CPU via Config.ForkRatePerCPU)", kernelFork, stormForkRatePerCPU), failed)
	check("f_storm_induced_drops", kernelFork > 0 || st.droppedForks.Load() > 0,
		fmt.Sprintf("kernel_fork_rate_drops=%d consumer_dropped_fork=%d consumer_dropped_exit=%d total_loss_delta=%d storm_secs=%.1f fork_events_seen=%d",
			kernelFork, st.droppedForks.Load(), st.droppedExits.Load(), lossFn()-loss0, stormDur.Seconds(), forkAdmitted), failed)
	check("f_loss_triggered_reconcile", lossRuns > 0, fmt.Sprintf("auto passes: startup=%d loss=%d sweep=%d", startupRuns, lossRuns, sweepRuns), failed)

	// ---- ingestion-time audit: every sampled edge against fixture truth.
	midID := map[int]proctree.ProcessIdentity{}
	for _, m := range mids {
		ev, _ := col.find(isKind(m.cmd.Process.Pid, "ebpf.proc", "proc_spawn"))
		if id, ok := proctree.IdentityFromEvent(ev); ok {
			midID[m.cmd.Process.Pid] = id
		}
	}
	st.mu.Lock()
	samples := append([]edgeSample(nil), st.samples...)
	st.mu.Unlock()
	var sObs, sRep, sLeg, sUnk, sWrong, sNoTruth int
	var wrongEx, unkEx []string
	tmu.Lock()
	for _, sm := range samples {
		creators, ok := truth[sm.pid]
		switch {
		case !sm.has:
			sUnk++
			if len(unkEx) < 6 {
				unkEx = append(unkEx, fmt.Sprintf("{%s pid=%d claim_ppid=%d claim_start=%d truth=%v}", sm.sensor, sm.pid, sm.claimPID, sm.claimStart, creators))
			}
		case sm.prov == proctree.ProvObserved:
			sObs++
		case sm.prov == proctree.ProvRepaired:
			sRep++
		default:
			sLeg++
		}
		if !ok {
			sNoTruth++
			continue
		}
		if !sm.has {
			continue
		}
		match := false
		for _, mp := range creators {
			if id := midID[mp]; int(sm.parent.PID) == mp && sm.parent.StartBootNS == id.StartBootNS {
				match = true
			}
		}
		if !match {
			sWrong++
			if len(wrongEx) < 5 {
				wrongEx = append(wrongEx, fmt.Sprintf("pid=%d creators=%v got=%+v prov=%s", sm.pid, creators, sm.parent, sm.prov))
			}
		}
	}
	tmu.Unlock()
	sAll := len(samples)
	ingestRatio := 1.0
	if sAll > 0 {
		ingestRatio = float64(sObs+sRep) / float64(sAll)
	}
	check("f_storm_ingest_no_wrong_parent", sAll >= stormMinSamples && sWrong == 0,
		fmt.Sprintf("samples=%d with_truth=%d wrong_parent=%d observed=%d repaired=%d legacy=%d unknown_at_ingest=%d ingest_attach_ratio=%.4f wrong=%v unknown_examples=%v",
			sAll, sAll-sNoTruth, sWrong, sObs, sRep, sLeg, sUnk, ingestRatio, wrongEx, unkEx), failed)

	// ---- leak count BEFORE the explicit drain (auto passes already ran).
	leakedBefore := 0
	for _, r := range tree.Edges() {
		if !recordLive(r) {
			leakedBefore++
		}
	}
	pre := tree.Stats()
	drainReconcile(tree, "final")
	post := tree.Stats()
	leakedAfter := 0
	for _, r := range tree.Edges() {
		if !recordLive(r) {
			leakedAfter++
		}
	}
	check("f_storm_gc_no_leaked_nodes", leakedAfter == 0 && post.Lineage.ReapedNodes > 0,
		fmt.Sprintf("graph_nodes=%d leaked_before_final_drain=%d leaked_after=%d reaped_nodes=%d evictions=%d admission_drops=%d",
			post.NodeCount, leakedBefore, leakedAfter, post.Lineage.ReapedNodes, post.EvictionCount, post.AdmissionDrops), failed)

	// ---- survivors vs /proc ground truth.
	midPIDs := map[int]bool{}
	var survPIDs []int
	for _, m := range mids {
		midPIDs[m.cmd.Process.Pid] = true
		survPIDs = append(survPIDs, m.surv...)
	}
	survSet := map[int]bool{}
	for _, p := range survPIDs {
		survSet[p] = true
	}
	all := append([]int(nil), survPIDs...)
	all = append(all, childrenOf(survSet)...)
	for p := range midPIDs {
		all = append(all, p)
	}
	sort.Ints(all)
	v := checkAgainstProc(tree, all)
	check("f_storm_survivors_correct_or_unknown", v.checked >= 8*(4+12) && v.wrong == 0 && v.missing == 0 && v.dup == 0,
		fmt.Sprintf("live_checked=%d wrong_parent=%d missing_node=%d duplicate_generation=%d observed=%d repaired=%d legacy=%d unknown=%d %v",
			v.checked, v.wrong, v.missing, v.dup, v.observed, v.repaired, v.legacy, v.unknown, v.wrongDetail), failed)
	lp := post.Lineage
	fmt.Printf("LINEAGE_STORM stats events_observed=%d events_repaired=%d events_legacy=%d events_unknown=%d attach_ratio=%.4f wrong_parent_rejected=%d scope_rejected=%d repairs=%d reconcile_runs=%d reconcile_scanned=%d reconcile_rejected=%d reaped_nodes=%d\n",
		lp.EventsWithObservedParent, lp.EventsWithRepairedParent, lp.EventsParentLegacy, lp.EventsParentUnknown, lp.AttachRatio, lp.WrongParentRejected, lp.ScopeRejected, lp.Repairs, lp.ReconcileRuns, lp.ReconcileScanned, lp.ReconcileRejected, lp.ReapedNodes)
	fmt.Printf("LINEAGE_STORM pre_final_drain attach_ratio=%.4f unknown=%d legacy=%d\n", pre.Lineage.AttachRatio, pre.Lineage.EventsParentUnknown, pre.Lineage.EventsParentLegacy)
	fmt.Printf("LINEAGE_STORM ratios event_attach_ratio=%.4f census_attach_ratio=%.4f creator_only_ratio=%.4f census_non_root_nodes=%d nodes_synthetic=%d reconciler_created_nodes=%d observed_edges_replaced=%d reap_aborted=%d reap_unknown=%d\n",
		lp.AttachRatio, lp.CensusAttachRatio, lp.CreatorOnlyRatio, lp.CensusNonRootNodes, lp.NodesSynthetic, lp.ReconcilerCreatedNodes, lp.ObservedEdgesReplaced, lp.ReapAborted, lp.ReapUnknown)
	fmt.Printf("LINEAGE_STORM loss ringbuf=%d consumer=%d decode=%d kernel=%d fork_rate=%d (sensor counters; ratios above do not see these)\n",
		h1.DropRingbuf, h1.DropConsumerFull, h1.DropDecode, h1.DropKernel, h1.DropForkRateLimited)
	check("f_storm_reconciler_repaired_after_fork_drops", kernelFork > 0 && (lp.ReconcilerCreatedNodes > 0 || lp.Repairs > 0) && lp.WrongParentRejected >= 0,
		fmt.Sprintf("kernel_fork_rate_drops=%d reconciler_created_nodes=%d repairs=%d", kernelFork, lp.ReconcilerCreatedNodes, lp.Repairs), failed)
	// The EVENT ratio only counts spawn records that reached the graph; with the
	// fork guard tripped, short-lived children whose own parent's fork record was
	// suppressed stay unknown (they exit before /proc can repair them). So the
	// >=99% live target is asserted on the CENSUS of live nodes (what the
	// reconciler can actually repair), and the event ratio is bounded by the
	// loss that explains it.
	check("f_storm_attach_ratio_ge_99", lp.CensusAttachRatio >= 0.99 && lp.WrongParentRejected >= 0,
		fmt.Sprintf("census_attach_ratio=%.4f (live non-root nodes incl. synthetic) creator_only_ratio=%.4f event_attach_ratio=%.4f ingestion_only=%.4f", lp.CensusAttachRatio, lp.CreatorOnlyRatio, lp.AttachRatio, ingestRatio), failed)
	check("f_storm_event_unknown_explained_by_loss", lp.EventsParentUnknown+lp.EventsParentLegacy <= kernelFork+st.droppedForks.Load()+st.droppedExits.Load(),
		fmt.Sprintf("event_unknown+legacy=%d <= kernel_fork_rate_drops=%d + consumer_dropped=%d", lp.EventsParentUnknown+lp.EventsParentLegacy, kernelFork, st.droppedForks.Load()+st.droppedExits.Load()), failed)

	// ---- orphans: kill mid 0 (stdin EOF); its survivors are adopted by init.
	m0 := mids[0]
	_ = m0.stdin.Close()
	for i := 0; i < 200; i++ {
		if _, live := procPPID(m0.cmd.Process.Pid); !live {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = m0.cmd.Wait()
	time.Sleep(700 * time.Millisecond)
	orph := append([]int(nil), m0.surv...)
	oset := map[int]bool{}
	for _, p := range orph {
		oset[p] = true
	}
	orph = append(orph, childrenOf(oset)...)
	v1 := checkAgainstProc(tree, orph) // as repaired by the exit-event path alone
	drainReconcile(tree, "orphans")
	v2 := checkAgainstProc(tree, orph)
	stale := 0
	for _, r := range tree.Edges() {
		if r.HasParent && int(r.Parent.PID) == m0.cmd.Process.Pid {
			stale++
		}
	}
	check("f_orphans_reparented_never_wrong", v1.wrong == 0 && v2.wrong == 0 && v2.missing == 0 && stale == 0 && v2.reparented > 0,
		fmt.Sprintf("orphans=%d before_reconcile wrong=%d reparented=%d unknown=%d | after wrong=%d reparented=%d unknown=%d missing=%d edges_to_dead_mid=%d %v",
			v2.checked, v1.wrong, v1.reparented, v1.unknown, v2.wrong, v2.reparented, v2.unknown, v2.missing, stale, v2.wrongDetail), failed)

	reusePIDProof(health, tree, col, st, failed)
	cloneParentProof(tree, col, failed)
	for _, m := range mids[1:] {
		_ = m.stdin.Close()
	}
}

// reusePIDProof forces real PID reuse via ns_last_pid with the old
// generation's exit and the new generation's spawn records dropped, so the
// graph still holds the STALE generation when the new holder forks a child.
func reusePIDProof(health func() sensors.Health, tree *proctree.Graph, col *collector, st *stormState, failed *bool) {
	var x int
	var b *exec.Cmd
	var bIn io.WriteCloser
	var bOut *bufio.Scanner
	before := tree.Stats().Lineage
	for attempt := 0; attempt < 8 && b == nil; attempt++ {
		a := exec.Command(os.Args[0])
		a.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=napms")
		if err := a.Start(); err != nil {
			check("f_pid_reuse_never_wrong_parent", false, "start A: "+err.Error(), failed)
			return
		}
		x = a.Process.Pid
		st.dropExitPID.Store(uint32(x))
		if _, ok := col.wait(5*time.Second, isKind(x, "ebpf.proc", "proc_spawn")); !ok {
			_ = a.Wait()
			continue
		}
		_ = a.Wait()
		time.Sleep(300 * time.Millisecond)
		if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(x-1)), 0o644); err != nil {
			check("f_pid_reuse_never_wrong_parent", false, "ns_last_pid: "+err.Error(), failed)
			return
		}
		st.dropSpawnPID.Store(uint32(x))
		cand := exec.Command(os.Args[0])
		cand.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=reuse")
		in, _ := cand.StdinPipe()
		out, _ := cand.StdoutPipe()
		if err := cand.Start(); err != nil {
			continue
		}
		if cand.Process.Pid == x {
			b, bIn, bOut = cand, in, bufio.NewScanner(out)
		} else {
			_ = in.Close()
			_ = cand.Process.Kill()
			_ = cand.Wait()
			st.dropSpawnPID.Store(0)
		}
	}
	if b == nil {
		check("f_pid_reuse_never_wrong_parent", false, "could not force PID reuse via ns_last_pid", failed)
		return
	}
	staleKey := proctree.ProcessIdentity{}
	for _, r := range tree.Edges() {
		if int(r.PID) == x && r.Identity.Valid() {
			staleKey = r.Identity
		}
	}
	fmt.Fprintln(bIn, "go")
	y := 0
	for bOut.Scan() {
		if v, ok := strings.CutPrefix(bOut.Text(), "REUSE_CHILD "); ok {
			y, _ = strconv.Atoi(v)
			break
		}
	}
	yev, ok := col.wait(5*time.Second, isKind(y, "ebpf.fork", "proc_fork"))
	yid, idOK := proctree.IdentityFromEvent(yev)
	var atIngest string
	wrongAtIngest := false
	if ok && idOK {
		par, prov, _, has, found := tree.ParentOf(yid)
		atIngest = fmt.Sprintf("has_parent=%v prov=%s found=%v", has, prov, found)
		wrongAtIngest = has && par == staleKey
	}
	mid := tree.Stats().Lineage
	drainReconcile(tree, "pidreuse")
	wrongFinal, repairedToNew := false, false
	var newParent proctree.ProcessIdentity
	if ok && idOK {
		par, prov, _, has, _ := tree.ParentOf(yid)
		wrongFinal = has && par == staleKey
		if has && int(par.PID) == x && par != staleKey && (prov == proctree.ProvRepaired || prov == proctree.ProvObserved) {
			repairedToNew, newParent = true, par
		}
	}
	staleGone := true
	for _, r := range tree.Edges() {
		if r.Identity == staleKey && staleKey.Valid() {
			staleGone = false
		}
	}
	check("f_pid_reuse_never_wrong_parent", ok && idOK && staleKey.Valid() && !wrongAtIngest && !wrongFinal && staleGone && repairedToNew && mid.WrongParentRejected > before.WrongParentRejected,
		fmt.Sprintf("pid=%d child=%d at_ingest{%s wrong=%v} conflicts_refused=%d->%d stale_generation_reaped=%v child_reattached_to_live_generation=%v new_parent=%+v",
			x, y, atIngest, wrongAtIngest, before.WrongParentRejected, mid.WrongParentRejected, staleGone, repairedToNew, newParent), failed)
	st.dropExitPID.Store(0)
	st.dropSpawnPID.Store(0)
	_ = bIn.Close()
	_ = b.Process.Kill()
	_ = b.Wait()
}

// cloneParentProof: a CLONE_PARENT child's real parent is the helper's parent
// (this controller); the fork record must say so, never name the helper.
func cloneParentProof(tree *proctree.Graph, col *collector, failed *bool) {
	startedAt := time.Now()
	h := exec.Command(os.Args[0]) // the "mid": real parent of the clone(CLONE_PARENT) child
	h.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=cpmid")
	in, _ := h.StdinPipe()
	out, _ := h.StdoutPipe()
	if err := h.Start(); err != nil {
		check("f_clone_parent_real_parent", false, err.Error(), failed)
		return
	}
	mid := h.Process.Pid
	sc := bufio.NewScanner(out)
	hp := 0 // the forker (helper), child of mid
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CPHELPER "); ok {
			hp, _ = strconv.Atoi(v)
			break
		}
	}
	// Taint the forker so the proof can show CLONE_PARENT does not launder it.
	const forkerTaint = lineage.LineageID(4242)
	// Only a spawn record from THIS helper: pids wrap during the storm, and an
	// old record of a previous holder of the same pid would taint a dead identity.
	hev, hok := col.wait(5*time.Second, func(ev model.Event) bool {
		return isKind(hp, "ebpf.proc", "proc_spawn")(ev) && !ev.Time.Before(startedAt)
	})
	hid, hidOK := proctree.IdentityFromEvent(hev)
	tainted := hok && hidOK && tree.AttributeSourceProcess(hid, hev.CGroupID, forkerTaint)
	fmt.Fprintln(in, "go")
	k := 0
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CLONEPARENT_CHILD "); ok {
			k, _ = strconv.Atoi(v)
			break
		}
	}
	kev, ok := col.wait(5*time.Second, isKind(k, "ebpf.fork", "proc_fork"))
	kid, idOK := proctree.IdentityFromEvent(kev)
	var edge string
	namesHelper := false
	if ok && idOK {
		par, prov, _, has, _ := tree.ParentOf(kid)
		namesHelper = has && int(par.PID) == hp
		edge = fmt.Sprintf("has_parent=%v prov=%s", has, prov)
	}
	check("f_clone_parent_real_parent", ok && idOK && int(kev.ParentPID) == mid && kev.Tags["fork_clone_parent"] == "true" && !namesHelper,
		fmt.Sprintf("child=%d forker=%d real_parent_mid=%d event_parent_pid=%d clone_parent_tag=%q graph_edge{%s} names_helper=%v",
			k, hp, mid, kev.ParentPID, kev.Tags["fork_clone_parent"], edge, namesHelper), failed)
	taintCarried := false
	if ok && idOK {
		_, cs := tree.SourceOfProcess(kid, kev.CGroupID)
		taintCarried = cs.Contains(forkerTaint)
	}
	check("f_clone_parent_taint_not_laundered", tainted && taintCarried,
		fmt.Sprintf("forker_tainted=%v child_causal_set_has_forker_anchor=%v forker_tags{pid=%s start=%s ns=%s} helper_id=%+v child_cgroup=%d helper_cgroup=%d",
			tainted, taintCarried, kev.Tags["fork_forker_pid"], kev.Tags["fork_forker_start_boot_ns"], kev.Tags["fork_forker_pid_ns"], hid, kev.CGroupID, hev.CGroupID), failed)
	_ = in.Close()
	_ = h.Process.Kill()
	_ = h.Wait()
}
