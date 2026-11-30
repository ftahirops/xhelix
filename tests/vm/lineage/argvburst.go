//go:build linux && xhelix_vm

package main

// ARGVBURST: how many short-lived exec children keep their argv in the event?
//
// The sensor does not capture argv in the kernel at execve; before the fix it
// read /proc/<pid>/cmdline when the record was DECODED, so a child that exited
// before its record was decoded lost its argv (the hop_effects flake, ~1/25
// runs). This suite execs many ~5 ms children with a unique argv[0] each, in a
// burst, and counts how many proc_spawn events carry exactly that argv, split by
// the decoder's argv_source tag.

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

const (
	abChildren    = 3000
	abConcurrency = 16
	abMinPercent  = 99.9
)

func argvChildRole() { time.Sleep(5 * time.Millisecond) }

func runArgvBurst(col *collector, health func() sensors.Health, failed *bool) {
	h0 := health()
	pids := make([]int, abChildren)
	var wg sync.WaitGroup
	sem := make(chan struct{}, abConcurrency)
	startErrs := 0
	var mu sync.Mutex
	for i := 0; i < abChildren; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			c := exec.Command(scSelf())
			c.Args = []string{"ab-" + strconv.Itoa(i)}
			c.Env = append(scEnvRole("argvchild"), "RQ_N="+strconv.Itoa(i))
			if err := c.Start(); err != nil {
				mu.Lock()
				startErrs++
				mu.Unlock()
				return
			}
			pids[i] = c.Process.Pid
			_ = c.Wait()
		}(i)
	}
	wg.Wait()

	// Condition-based drain: every started child's spawn record has been
	// collected, or nothing new arrived for 4 s.
	want := map[int]int{}
	for i, p := range pids {
		if p != 0 {
			want[p] = i
		}
	}
	seen := func() (map[int]model.Event, int) {
		m := map[int]model.Event{}
		for _, ev := range col.rawSnapshot() {
			if ev.Sensor != "ebpf.proc" || ev.Tags["kind"] != "proc_spawn" {
				continue
			}
			if _, ok := want[int(ev.PID)]; ok {
				if i := want[int(ev.PID)]; ev.Tags["argv"] == "ab-"+strconv.Itoa(i) || m[int(ev.PID)].PID == 0 {
					m[int(ev.PID)] = ev
				}
			}
		}
		return m, len(m)
	}
	deadline := time.Now().Add(30 * time.Second)
	last, lastChange := -1, time.Now()
	var got map[int]model.Event
	for time.Now().Before(deadline) {
		var n int
		got, n = seen()
		if n == len(want) {
			break
		}
		if n != last {
			last, lastChange = n, time.Now()
		} else if time.Since(lastChange) > 4*time.Second {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	got, _ = seen()

	bySrc := map[string]int{}
	ok, empty, wrong := 0, 0, 0
	for p, ev := range got {
		src := ev.Tags["argv_source"]
		if src == "" {
			src = "untagged"
		}
		switch a := ev.Tags["argv"]; {
		case a == "ab-"+strconv.Itoa(want[p]):
			ok++
			bySrc[src+"/ok"]++
		case a == "":
			empty++
			bySrc[src+"/empty"]++
		default:
			wrong++
			bySrc[src+"/wrong"]++
		}
	}
	missingRecords := len(want) - len(got)
	pct := 0.0
	if len(want) > 0 {
		pct = 100 * float64(ok) / float64(len(want))
	}
	fmt.Printf("LINEAGE_ARGVBURST children=%d started=%d records=%d argv_ok=%d argv_empty=%d argv_wrong=%d missing_records=%d pct=%.3f by_source=%v\n",
		abChildren, len(want), len(got), ok, empty, wrong, missingRecords, pct, bySrc)
	h1 := health()
	dKernel, dProc, dNone := h1.SpawnArgvKernel-h0.SpawnArgvKernel, h1.SpawnArgvProc-h0.SpawnArgvProc, h1.SpawnArgvUnavailable-h0.SpawnArgvUnavailable
	fmt.Printf("LINEAGE_ARGVBURST health spawn_argv kernel=%d proc=%d unavailable=%d\n", dKernel, dProc, dNone)
	check("argv_burst_short_lived_children_keep_argv",
		dKernel >= uint64(abChildren) && dNone == 0 && startErrs == 0 && len(want) == abChildren && missingRecords == 0 && wrong == 0 && pct >= abMinPercent,
		fmt.Sprintf("%d x ~5ms exec children, %d concurrent: records=%d argv_ok=%d (%.3f%%, need >= %.1f%%) empty=%d wrong=%d start_errs=%d", abChildren, abConcurrency, len(got), ok, pct, abMinPercent, empty, wrong, startErrs), failed)
	_ = os.Stdout.Sync()
}
