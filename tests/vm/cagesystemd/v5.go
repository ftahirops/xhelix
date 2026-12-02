//go:build linux && xhelix_vm

package main

// V5: the WHOLE production daemon in scoped mode (scoped telemetry plan,
// proofs P1/P6 end to end). sensors.ebpf.scope is "workloads" and one
// workload is registered. While the host is busy outside that workload, the
// daemon's own stores must contain kernel-sensor events of the workload only,
// learning must know the workload only, and the daemon's disk and memory use
// must stay small.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

func treeBytes(root string) int64 {
	var n int64
	_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			n += info.Size()
		}
		return nil
	})
	return n
}

func procStat(pid int) (rssMB float64, cpuSec float64) {
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(l, "VmRSS:") {
				var kb float64
				fmt.Sscanf(strings.TrimPrefix(l, "VmRSS:"), "%f", &kb)
				rssMB = kb / 1024
			}
		}
	}
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		if i := strings.LastIndexByte(string(data), ')'); i > 0 {
			f := strings.Fields(string(data)[i+1:])
			if len(f) > 13 {
				var u, s float64
				fmt.Sscanf(f[11], "%f", &u)
				fmt.Sscanf(f[12], "%f", &s)
				cpuSec = (u + s) / 100
			}
		}
	}
	return
}

func runV5(wl cageworkload.Workload) {
	const state = "/var/lib/xhelix-scoped"
	base, err := os.ReadFile("/etc/xhelix/xhelix.yaml")
	if err != nil {
		fatal("read config", err)
	}
	cfg := string(base)
	if !strings.Contains(cfg, "ringbuf_size_mb: 8") || !strings.Contains(cfg, "state_dir: /var/lib/xhelix") || !strings.Contains(cfg, "path: /var/lib/xhelix/hot.db") {
		fatal("config shape", fmt.Errorf("the packaged config no longer has the lines this test edits"))
	}
	cfg = strings.Replace(cfg, "ringbuf_size_mb: 8", "ringbuf_size_mb: 8\n    scope: workloads", 1)
	// EVERY state path (hot store, baseline, recorder, evidence ...) moves to
	// a fresh directory, so nothing from the earlier host-mode daemon is seen.
	cfg = strings.ReplaceAll(cfg, "/var/lib/xhelix", state)
	if err := os.MkdirAll(state, 0o755); err != nil {
		fatal("state dir", err)
	}
	if err := os.WriteFile(workDir+"/xhelix-scoped.yaml", []byte(cfg), 0o644); err != nil {
		fatal("write scoped config", err)
	}
	logf, err := os.Create(workDir + "/daemon-scoped.log")
	if err != nil {
		fatal("daemon log", err)
	}
	daemon := exec.Command("/usr/local/bin/xhelix", "run", "--config", workDir+"/xhelix-scoped.yaml")
	daemon.Stdout, daemon.Stderr = logf, logf
	if err := daemon.Start(); err != nil {
		fatal("start scoped daemon", err)
	}
	done := make(chan error, 1)
	go func() { done <- daemon.Wait() }()
	tail := func() {
		data, _ := os.ReadFile(workDir + "/daemon-scoped.log")
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 20 {
			lines = lines[len(lines)-20:]
		}
		for _, l := range lines {
			fmt.Println("CAGESYSTEMD_DAEMON_LOG " + l)
		}
	}
	ready := false
	for i := 0; i < 120 && !ready; i++ {
		select {
		case err := <-done:
			tail()
			fatal("scoped daemon exited early", err)
		default:
		}
		if _, err := run("/usr/local/bin/xhelixctl", "behavior", "units", "--json"); err == nil {
			ready = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	data, _ := os.ReadFile(workDir + "/daemon-scoped.log")
	check("v5_daemon_running_in_scoped_mode", ready && strings.Contains(string(data), "eBPF sensor scoped to registered workloads"), "")
	if !ready {
		tail()
		return
	}
	time.Sleep(5 * time.Second)

	// The workload works; the rest of the host is much busier.
	stop := make(chan struct{})
	floodDone := make(chan int, 1)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				floodDone <- n
				return
			default:
				_ = exec.Command("/bin/true").Run() // this driver: system.slice, out of scope
				n++
			}
		}
	}()
	for i := 0; i < 8; i++ {
		_, _ = run("systemctl", "start", wl.Unit) // registered workload
		_ = readResult(5 * time.Second)
		_, _ = run("systemctl", "start", "app5@two.service") // same template, not registered
		_ = readResult(5 * time.Second)
		_, _ = run("systemctl", "start", "app2.service") // a slice under the cage root no workload owns
		_ = readResult(5 * time.Second)
	}
	close(stop)
	floodExecs := <-floodDone
	time.Sleep(4 * time.Second)
	rss, cpu := procStat(daemon.Process.Pid)
	observed("v5_out_of_scope_flood_execs=%d daemon_rss_mb=%.0f daemon_cpu_s=%.1f", floodExecs, rss, cpu)

	_ = daemon.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = daemon.Process.Kill()
		<-done
		observed("v5_daemon_needed_kill_after_60s")
	}

	// What did the kernel sensor put in the daemon's own event store?
	db, err := sql.Open("sqlite", "file:"+state+"/hot.db?mode=ro")
	if err != nil {
		fatal("open scoped hot store", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT sensor, pid, tags FROM events WHERE sensor LIKE 'ebpf%' ORDER BY ts`)
	if err != nil {
		fatal("query scoped hot store", err)
	}
	type row struct {
		pid  int64
		unit string
		kind string
	}
	var all []row
	workloadPIDs := map[int64]bool{}
	for rows.Next() {
		var sensor, tags sql.NullString
		var pid sql.NullInt64
		if rows.Scan(&sensor, &pid, &tags) != nil {
			continue
		}
		var t map[string]string
		_ = json.Unmarshal([]byte(tags.String), &t)
		all = append(all, row{pid: pid.Int64, unit: t["cgroup_unit"], kind: t["kind"]})
		if t["cgroup_unit"] == wl.Unit {
			workloadPIDs[pid.Int64] = true
		}
	}
	rows.Close()
	// An exit record is stored after the process is gone, so it has no unit
	// tag; it belongs to the workload if that PID was seen in the workload.
	byUnit := map[string]int{}
	total, foreign := len(all), 0
	for _, r := range all {
		switch {
		case r.unit == wl.Unit:
			byUnit[wl.Unit]++
		case r.unit == "" && workloadPIDs[r.pid]:
			byUnit[wl.Unit+" (exit, by pid)"]++
		default:
			byUnit[fmt.Sprintf("FOREIGN unit=%q kind=%s", r.unit, r.kind)]++
			foreign++
		}
	}
	observed("v5_kernel_sensor_events_by_unit=%v", byUnit)
	check("v5_only_the_workloads_kernel_events_were_stored", byUnit[wl.Unit] > 0 && foreign == 0,
		fmt.Sprintf("workload=%d foreign=%d total=%d (host ran %d out-of-scope execs meanwhile)", byUnit[wl.Unit], foreign, total, floodExecs))

	// Learning knows the workload and nothing else from the kernel sensor.
	subjects := map[string]int{}
	units := state + "/baseline/units"
	entries, _ := os.ReadDir(units)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(units, e.Name()))
		for _, line := range strings.Split(string(raw), "\n") {
			var w struct {
				Subject *struct {
					Application string `json:"application"`
				} `json:"subject"`
			}
			if json.Unmarshal([]byte(line), &w) == nil && w.Subject != nil && w.Subject.Application != "" {
				subjects[w.Subject.Application]++
			}
		}
	}
	observed("v5_learning_subjects=%v", subjects)
	check("v5_learning_holds_only_the_workload", subjects["workload:"+wl.Name] > 0 && len(subjects) == 1, fmt.Sprintf("subjects=%v", subjects))

	// Resources: the whole state directory, and the archive budget.
	bytes := treeBytes(state)
	observed("v5_state_dir_bytes=%d archive_bytes=%d hot_db_bytes=%d", bytes, treeBytes(state+"/cold"), treeBytes(state+"/hot.db"))
	check("v5_state_directory_stays_small", bytes < 64<<20, fmt.Sprintf("%.1f MB for the whole daemon state", float64(bytes)/1e6))
	check("v5_daemon_memory_bounded", rss > 0 && rss < 1024, fmt.Sprintf("rss=%.0f MB", rss))
}
