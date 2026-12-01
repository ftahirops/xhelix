//go:build linux && xhelix_vm

package main

// V4, the live demo of the learning key (design piece 2): the production
// xhelix daemon (real eBPF sensor, real pipeline, real unit learning) runs in
// the systemd guest with the workload registered. The workload's processes
// must be filed under "workload:<name>"; an unregistered instance of the same
// template unit must still be filed under the template; a process in an
// unregistered slice under the cage root must be skipped, not learned.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"database/sql"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// diagEvents prints, from the daemon's own hot store, why the app's events
// were (not) given an executable identity. Diagnostic only.
func diagEvents() {
	db, err := sql.Open("sqlite", "file:/var/lib/xhelix/hot.db?mode=ro")
	if err != nil {
		observed("v4_diag_open_error=%v", err)
		return
	}
	defer db.Close()
	rows, err := db.Query(`SELECT sensor, comm, image, tags FROM events WHERE comm LIKE 'vm-cagesystem%' OR image LIKE '%vm-cagesystemd%' ORDER BY ts LIMIT 400`)
	if err != nil {
		observed("v4_diag_query_error=%v", err)
		return
	}
	defer rows.Close()
	counts := map[string]int{}
	n := 0
	for rows.Next() {
		var sensor, comm, image, tags sql.NullString
		if rows.Scan(&sensor, &comm, &image, &tags) != nil {
			continue
		}
		var t map[string]string
		_ = json.Unmarshal([]byte(tags.String), &t)
		key := fmt.Sprintf("sensor=%s kind=%s unit=%s identity=%s reason=%q", sensor.String, t["kind"], t["cgroup_unit"], t["executable_identity"], t["executable_identity_reason"])
		counts[key]++
		if n < 3 && t["kind"] == "proc_spawn" {
			fmt.Printf("CAGESYSTEMD_DIAG_EVENT image=%s tags=%.900s\n", image.String, tags.String)
			n++
		}
	}
	for k, v := range counts {
		fmt.Printf("CAGESYSTEMD_DIAG %d x %s\n", v, k)
	}
	// Every exec the sensor recorded, whoever ran it.
	spawn, err := db.Query(`SELECT comm, image, COUNT(*) FROM events WHERE tags LIKE '%"kind":"proc_spawn"%' GROUP BY comm, image ORDER BY COUNT(*) DESC LIMIT 25`)
	if err != nil {
		observed("v4_diag_spawn_query_error=%v", err)
		return
	}
	defer spawn.Close()
	for spawn.Next() {
		var comm, image sql.NullString
		var c int
		if spawn.Scan(&comm, &image, &c) == nil {
			fmt.Printf("CAGESYSTEMD_DIAG_SPAWN %d x comm=%q image=%q\n", c, comm.String, image.String)
		}
	}
	bySensor, err := db.Query(`SELECT sensor, COUNT(*) FROM events GROUP BY sensor ORDER BY COUNT(*) DESC LIMIT 20`)
	if err == nil {
		defer bySensor.Close()
		for bySensor.Next() {
			var sensor sql.NullString
			var c int
			if bySensor.Scan(&sensor, &c) == nil {
				fmt.Printf("CAGESYSTEMD_DIAG_SENSOR %d x %s\n", c, sensor.String)
			}
		}
	}
	var total int
	_ = db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&total)
	fmt.Printf("CAGESYSTEMD_DIAG total_events=%d\n", total)
}

func grepTree(root, needle string) (hits int, firstFile string) {
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || info.Size() > 64<<20 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err == nil && bytes.Contains(data, []byte(needle)) {
			if hits == 0 {
				firstFile = path
			}
			hits++
		}
		return nil
	})
	return hits, firstFile
}

func runV4(wl cageworkload.Workload) {
	for _, d := range []string{"/var/lib/xhelix", "/var/log/xhelix", "/run/xhelix", "/etc/xhelix/rules.d"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			fatal("mkdir "+d, err)
		}
	}
	if err := cageworkload.Add(cageworkload.DefaultDir, wl); err != nil {
		fatal("register workload", err)
	}
	logf, err := os.Create("/run/v3/daemon.log")
	if err != nil {
		fatal("daemon log", err)
	}
	daemon := exec.Command("/usr/local/bin/xhelix", "run", "--config", "/etc/xhelix/xhelix.yaml")
	daemon.Stdout, daemon.Stderr = logf, logf
	if err := daemon.Start(); err != nil {
		fatal("start daemon", err)
	}
	done := make(chan error, 1)
	go func() { done <- daemon.Wait() }()
	tailLog := func() {
		data, _ := os.ReadFile("/run/v3/daemon.log")
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 25 {
			lines = lines[len(lines)-25:]
		}
		for _, l := range lines {
			fmt.Println("CAGESYSTEMD_DAEMON_LOG " + l)
		}
	}
	// Wait until the daemon answers on its socket.
	ready := false
	for i := 0; i < 120 && !ready; i++ {
		select {
		case err := <-done:
			tailLog()
			fatal("daemon exited early", err)
		default:
		}
		if _, err := run("/usr/local/bin/xhelixctl", "behavior", "units", "--json"); err == nil {
			ready = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	check("v4_daemon_running_with_registry", ready, "")
	if !ready {
		tailLog()
		return
	}
	data, _ := os.ReadFile("/run/v3/daemon.log")
	check("v4_daemon_loaded_the_registry", strings.Contains(string(data), "workload registry loaded"), "")
	time.Sleep(5 * time.Second) // sensors attached, exec identity warm
	env, _ := os.ReadFile(workDir + "/env")
	if err := os.WriteFile(workDir+"/env", append(env, []byte("V3_LINGER_MS=1500\n")...), 0o644); err != nil {
		fatal("env linger", err)
	}

	// Activity: registered instance (in its armed slice), an unregistered
	// sibling instance, and an app in a slice no workload owns.
	for i := 0; i < 6; i++ {
		_, _ = run("systemctl", "start", wl.Unit)
		_ = readResult(5 * time.Second)
		_, _ = run("systemctl", "start", "app5@two.service")
		_ = readResult(5 * time.Second)
		_, _ = run("systemctl", "start", "app2.service") // /xhelix.slice/xhelix-app2.slice: not registered
		_ = readResult(5 * time.Second)
	}
	time.Sleep(4 * time.Second) // let the pipeline drain

	out, err := run("/usr/local/bin/xhelixctl", "behavior", "units", "--json")
	var reply struct {
		Live *struct {
			UnitObserved uint64            `json:"UnitObserved"`
			UnitSkipped  map[string]uint64 `json:"UnitSkipped"`
		} `json:"live"`
	}
	_ = json.Unmarshal([]byte(out), &reply)
	if err != nil || reply.Live == nil {
		observed("v4_live_stats_unavailable err=%v out=%.300q", err, out)
	} else {
		observed("v4_live unit_observed=%d unit_skipped=%v", reply.Live.UnitObserved, reply.Live.UnitSkipped)
		check("v4_unregistered_cage_root_slice_skipped_not_learned", reply.Live.UnitSkipped["cage_root_unregistered"] > 0,
			fmt.Sprintf("cage_root_unregistered=%d", reply.Live.UnitSkipped["cage_root_unregistered"]))
	}

	if health, err := run("/usr/local/bin/xhelixctl", "telemetry", "health"); err == nil {
		for _, l := range strings.Split(health, "\n") {
			if strings.HasPrefix(l, "EBPF KIND") || strings.HasPrefix(l, "proc_") || strings.HasPrefix(l, "net_") || strings.HasPrefix(l, "sensor:ebpf") || strings.Contains(l, "tp_proc_spawn") {
				fmt.Println("CAGESYSTEMD_HEALTH " + l)
			}
		}
	}
	// Graceful stop flushes the open learning windows to the store.
	_ = daemon.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = daemon.Process.Kill()
		<-done
		observed("v4_daemon_needed_kill_after_60s")
	}
	const store = "/var/lib/xhelix"
	// The unit-learning store only (the event stores legitimately mention
	// unit names in tags): which learning subjects were written?
	subjects := map[string]int{}
	units := store + "/baseline/units"
	entries, _ := os.ReadDir(units)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(units, e.Name()))
		for _, line := range bytes.Split(data, []byte("\n")) {
			var w struct {
				Subject *struct {
					Application string `json:"application"`
				} `json:"subject"`
			}
			if json.Unmarshal(line, &w) == nil && w.Subject != nil && w.Subject.Application != "" {
				subjects[w.Subject.Application]++
			}
		}
	}
	observed("v4_learning_subjects=%v", subjects)
	hitsW, hitsT := subjects["workload:"+wl.Name], subjects["app5@.service"]
	check("v4_registered_workload_learned_under_workload_key", hitsW > 0, fmt.Sprintf("windows=%d", hitsW))
	check("v4_unregistered_instance_still_learned_as_template", hitsT > 0, fmt.Sprintf("windows=%d", hitsT))
	leaked := 0
	for s := range subjects {
		if strings.Contains(s, "app2") || strings.Contains(s, "xhelix-app") {
			leaked++
		}
	}
	check("v4_unregistered_cage_root_slice_has_no_learning_subject", leaked == 0, fmt.Sprintf("subjects=%v", subjects))
	if hitsW == 0 || hitsT == 0 {
		diagEvents()
		tailLog()
		out, _ := run("/bin/busybox", "find", store, "-type", "f")
		fmt.Println("CAGESYSTEMD_STORE_FILES " + strings.ReplaceAll(out, "\n", " "))
	}
}
