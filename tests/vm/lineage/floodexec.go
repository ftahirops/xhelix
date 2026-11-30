//go:build linux && xhelix_vm

package main

// FLOODEXEC: "flood, then exec". An attacker floods cheap bulk events (file
// writes) first so the bounded queues are full, then runs the real payload.
// This suite floods file writes hard, spawns feN marker execs spread DURING and
// right AFTER the flood, and asserts that (almost) every marker exec arrives
// WITH its argv while the LOW-priority class was demonstrably shed (the flood
// really overloaded the sensor) and no HIGH-priority event was lost.

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

const (
	feWriters   = 32
	fePerWriter = 6000
	feDuring    = 100 // markers spawned while the flood runs
	feAfter     = 100 // markers spawned right after the flood
	feMinPct    = 99.9
	feCloneMax  = 60 // clone-launder sequences started while the flood runs
	feCloneMin  = 20 // fewer than this overlapped the flood: the proof is vacuous
)

// feClone is one CLONE_PARENT sequence: mid is the real parent, hp the forker
// (the process whose taint a lost fork record would launder), k the child.
type feClone struct {
	mid, hp, k int
	cmd        *exec.Cmd
}

// floodCloneOnce runs the storm's cpmid/cloneparent fixture once, without the
// userspace taint step (the pipeline is far behind during the flood, so taint
// cannot be applied before the fork). The security property is the record:
// the fork record carrying the forker identity must reach the pipeline.
func floodCloneOnce() (feClone, bool) {
	h := exec.Command(scSelf())
	h.Env = scEnvRole("cpmid")
	in, err1 := h.StdinPipe()
	out, err2 := h.StdoutPipe()
	if err1 != nil || err2 != nil || h.Start() != nil {
		return feClone{}, false
	}
	r := feClone{mid: h.Process.Pid, cmd: h}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CPHELPER "); ok {
			r.hp, _ = strconv.Atoi(v)
			break
		}
	}
	fmt.Fprintln(in, "go")
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CLONEPARENT_CHILD "); ok {
			r.k, _ = strconv.Atoi(v)
			break
		}
	}
	return r, r.hp != 0 && r.k != 0
}

func runFloodExec(col *collector, health func() sensors.Health, failed *bool) {
	h0 := health()
	t0 := time.Now()
	fcQuiet.Store(true)
	defer fcQuiet.Store(false)

	var flooders []*exec.Cmd
	for i := 0; i < feWriters; i++ {
		dir := fmt.Sprintf("%s/fe/f%d", fcDir, i)
		_ = os.MkdirAll(dir, 0o755)
		c := scRole("fcflood")
		c.Env = append(c.Env, "FC_GO="+fcDir+"/go-feflood", "FC_DIR="+dir, "FC_N="+strconv.Itoa(fePerWriter))
		if err := c.Start(); err == nil {
			flooders = append(flooders, c)
		}
	}
	fcGo("feflood")
	floodDone := make(chan struct{})
	go func() {
		for _, c := range flooders {
			_ = c.Wait()
		}
		close(floodDone)
	}()
	// clone-launder sequences WHILE the ring is being flooded (LOW is shed)
	var clones []feClone
	cloneErrs := 0
	var cloneMu sync.Mutex
	var cloneWG sync.WaitGroup
	started := 0
	spawnerDone := make(chan struct{})
	go func() {
		defer close(spawnerDone)
		for started < feCloneMax {
			select {
			case <-floodDone:
				return
			default:
			}
			started++
			cloneWG.Add(1)
			go func() { // concurrent: process start is slow while 32 writers saturate the CPUs
				defer cloneWG.Done()
				r, ok := floodCloneOnce()
				cloneMu.Lock()
				defer cloneMu.Unlock()
				if ok {
					clones = append(clones, r)
				} else {
					cloneErrs++
				}
			}()
			time.Sleep(200 * time.Millisecond)
		}
	}()

	total := feDuring + feAfter
	pids := make([]int, total)
	startErrs := 0
	spawn := func(i int) {
		c := exec.Command(scSelf())
		c.Args = []string{"fe-" + strconv.Itoa(i)}
		c.Env = append(scEnvRole("argvchild"), "RQ_N="+strconv.Itoa(i))
		if err := c.Start(); err != nil {
			startErrs++
			return
		}
		pids[i] = c.Process.Pid
		go func() { _ = c.Wait() }()
	}
	for i := 0; i < feDuring; i++ { // spread across the flood
		spawn(i)
		time.Sleep(20 * time.Millisecond)
	}
	<-floodDone
	<-spawnerDone
	cloneWG.Wait()
	startedAtFloodEnd := started
	floodDur := time.Since(t0)
	for i := feDuring; i < total; i++ { // right after, while the backlog is still queued
		spawn(i)
		time.Sleep(5 * time.Millisecond)
	}

	want := map[int]int{}
	for i, p := range pids {
		if p != 0 {
			want[p] = i
		}
	}
	seen := func() map[int]model.Event {
		m := map[int]model.Event{}
		for _, ev := range col.rawSnapshot() {
			if ev.Sensor != "ebpf.proc" || ev.Tags["kind"] != "proc_spawn" {
				continue
			}
			if i, ok := want[int(ev.PID)]; ok {
				if ev.Tags["argv"] == "fe-"+strconv.Itoa(i) || m[int(ev.PID)].PID == 0 {
					m[int(ev.PID)] = ev
				}
			}
		}
		return m
	}
	// The pipeline can be ~100k events behind: wait on progress, not a fixed sleep.
	deadline := time.Now().Add(4 * time.Minute)
	last, lastChange := -1, time.Now()
	got := seen()
	for time.Now().Before(deadline) {
		got = seen()
		n := len(got)
		if n == len(want) {
			break
		}
		if n != last {
			last, lastChange = n, time.Now()
		} else if n > 0 && time.Since(lastChange) > 20*time.Second {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	got = seen()
	elapsed := time.Since(t0)

	// fork records of the clone-launder children
	forkOK, forkMissing, forkBad := 0, 0, 0
	cloneSeen := func() (int, int, int) {
		okN, miss, bad := 0, 0, 0
		for _, c := range clones {
			ev, found := col.find(isKind(c.k, "ebpf.fork", "proc_fork"))
			switch {
			case !found:
				miss++
			case int(ev.ParentPID) == c.mid && ev.Tags["fork_clone_parent"] == "true" && ev.Tags["fork_forker_pid"] == strconv.Itoa(c.hp):
				okN++
			default:
				bad++
			}
		}
		return okN, miss, bad
	}
	cdeadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(cdeadline) {
		if forkOK, forkMissing, forkBad = cloneSeen(); forkMissing == 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	forkOK, forkMissing, forkBad = cloneSeen()
	for _, c := range clones {
		_ = c.cmd.Process.Kill()
		go func(c *exec.Cmd) { _ = c.Wait() }(c.cmd)
	}
	fmt.Printf("LINEAGE_FLOODEXEC clone_launder started_under_flood=%d (completed=%d) start_errs=%d fork_records_ok=%d missing=%d bad=%d\n", startedAtFloodEnd, len(clones), cloneErrs, forkOK, forkMissing, forkBad)

	ok, empty, wrong := 0, 0, 0
	for p, ev := range got {
		switch a := ev.Tags["argv"]; {
		case a == "fe-"+strconv.Itoa(want[p]):
			ok++
		case a == "":
			empty++
		default:
			wrong++
		}
	}
	pct := 0.0
	if total > 0 {
		pct = 100 * float64(ok) / float64(total)
	}
	h1 := health()
	d := func(a, b uint64) uint64 { return a - b }
	lowShed := d(h1.DropKernelLow, h0.DropKernelLow) + d(h1.DropConsumerLow, h0.DropConsumerLow)
	highLost := d(h1.HighPriorityDropsTotal, h0.HighPriorityDropsTotal)
	fmt.Printf("LINEAGE_FLOODEXEC markers=%d (during=%d after=%d) records=%d argv_ok=%d empty=%d wrong=%d missing_records=%d pct=%.3f flood_s=%.1f total_s=%.1f\n",
		total, feDuring, feAfter, len(got), ok, empty, wrong, len(want)-len(got), pct, floodDur.Seconds(), elapsed.Seconds())
	fmt.Printf("LINEAGE_FLOODEXEC loss_delta kernel_low=%d kernel_high=%d consumer_low=%d consumer_high=%d high_priority_drops_total=%d aggregate_kernel=%d aggregate_consumer_full=%d ringbuf=%d decode=%d\n",
		d(h1.DropKernelLow, h0.DropKernelLow), d(h1.DropKernelHigh, h0.DropKernelHigh), d(h1.DropConsumerLow, h0.DropConsumerLow), d(h1.DropConsumerHigh, h0.DropConsumerHigh),
		highLost, d(h1.DropKernel, h0.DropKernel), d(h1.DropConsumerFull, h0.DropConsumerFull), d(h1.DropRingbuf, h0.DropRingbuf), d(h1.DropDecode, h0.DropDecode))
	var alarms, suppressed, thr uint64
	var lastAlarm sensors.FloodAlarm
	if f := h1.Flood; f != nil {
		alarms, suppressed, thr, lastAlarm = f.Alarms, f.Suppressed, f.Threshold, f.Last
	}
	var alarms0 uint64
	if f := h0.Flood; f != nil {
		alarms0 = f.Alarms
	}
	fmt.Printf("LINEAGE_FLOODEXEC alarm alarms_total=%d alarms_in_suite=%d suppressed=%d threshold=%d last=%+v\n", alarms, alarms-alarms0, suppressed, thr, lastAlarm)

	check("floodexec_markers_observed_with_argv",
		startErrs == 0 && len(want) == total && wrong == 0 && pct >= feMinPct,
		fmt.Sprintf("%d marker execs during+after a %d-writer file flood: argv_ok=%d (%.3f%%, need >= %.1f%%) empty=%d wrong=%d missing_records=%d start_errs=%d",
			total, feWriters, ok, pct, feMinPct, empty, wrong, len(want)-len(got), startErrs), failed)
	check("floodexec_clone_launder_fork_records_survive",
		startedAtFloodEnd >= feCloneMin && len(clones) == startedAtFloodEnd && forkMissing == 0 && forkBad == 0 && forkOK == len(clones),
		fmt.Sprintf("%d CLONE_PARENT sequences started while the file flood shed LOW events: fork records with forker identity=%d missing=%d bad=%d (need all, and >= %d overlapping the flood)",
			len(clones), forkOK, forkMissing, forkBad, feCloneMin), failed)
	check("floodexec_flood_overloaded_low_priority_shed",
		lowShed > 0, fmt.Sprintf("LOW-priority events shed during the suite = %d (kernel+consumer); 0 would mean the flood never overloaded the sensor", lowShed), failed)
	check("floodexec_no_high_priority_drops",
		highLost == 0, fmt.Sprintf("high_priority_drops_total delta=%d (kernel_high+consumer_high)", highLost), failed)
	maxAlarms := alarms0 + uint64(elapsed/(30*time.Second)) + 1
	check("floodexec_flood_alarm_fired_bounded",
		alarms-alarms0 >= 1 && alarms <= maxAlarms && lastAlarm.ShedLow >= thr && lastAlarm.ShedLow == lastAlarm.ShedKernelLow+lastAlarm.ShedConsumerLow,
		fmt.Sprintf("alarms in suite=%d (need >=1, total <= %d for a 30s cooldown over %.0fs), suppressed=%d, last shed_low=%d (threshold %d)",
			alarms-alarms0, maxAlarms, elapsed.Seconds(), suppressed, lastAlarm.ShedLow, thr), failed)
	_ = os.Stdout.Sync()
}
