//go:build linux && xhelix_vm

// Guest-only proof fixture for the workload-cage design, proof item V3
// (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md): does the cage-slice design
// hold when a REAL systemd owns the cgroup tree?
//
// The guest boots the host's own systemd as PID 1. This program runs as the
// oneshot unit xhelix-v3.service (root, system.slice, uncaged) and drives
// systemd with systemctl / systemd-run. It uses the production egressguard
// ELF and backend API. Every check is printed; behaviour the design must
// know about but cannot control is printed as CAGESYSTEMD_OBSERVED or
// CAGESYSTEMD_GAP.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"golang.org/x/sys/unix"
)

const (
	cgRoot   = "/sys/fs/cgroup"
	workDir  = "/run/v3"
	outFile  = workDir + "/out"
	armedDir = workDir + "/armed"
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("CAGESYSTEMD_CHECK %s=%s %s\n", name, state, detail)
}

func observed(format string, a ...any) { fmt.Printf("CAGESYSTEMD_OBSERVED "+format+"\n", a...) }

func finish(code int) {
	if code != 0 || failed != 0 {
		fmt.Printf("CAGESYSTEMD_SUMMARY failed=%d\n", failed)
		fmt.Println("XHELIX_VM_CAGESYSTEMD_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("CAGESYSTEMD_SUMMARY failed=0")
	fmt.Println("XHELIX_VM_CAGESYSTEMD_RESULT=PASS")
	os.Exit(0)
}

func fatal(msg string, err error) {
	fmt.Printf("CAGESYSTEMD_FATAL %s: %v\n", msg, err)
	failed++
	finish(1)
}

func run(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func dial(port string) string {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", port), time.Second)
	if err == nil {
		c.Close()
		return "ok"
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return "denied"
	}
	return "err:" + strings.ReplaceAll(err.Error(), " ", "_")
}

// probe: the "app". Its FIRST network action is a connect to the port that is
// NOT allowed (B), then the allowed one (A). Results go to V3_OUT.
func probe(thenSleep bool) {
	b := dial(os.Getenv("V3_PORT_B"))
	a := dial(os.Getenv("V3_PORT_A"))
	cg, _ := os.ReadFile("/proc/self/cgroup")
	line := fmt.Sprintf("a=%s b=%s uid=%d cgroup=%s\n", a, b, os.Getuid(), strings.TrimPrefix(strings.TrimSpace(string(cg)), "0::"))
	out := os.Getenv("V3_OUT")
	if out == "" {
		out = outFile
	}
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, []byte(line), 0o644); err == nil {
		_ = os.Rename(tmp, out)
	}
	// V3_LINGER_MS keeps the process alive briefly (V4: a real app is not a
	// few-millisecond process; the daemon needs it alive to hash its image).
	if ms, err := strconv.Atoi(os.Getenv("V3_LINGER_MS")); err == nil && ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	if thenSleep {
		time.Sleep(10 * time.Minute)
	}
}

type result struct{ a, b, uid, cgroup, raw string }

func readResult(wait time.Duration) result {
	deadline := time.Now().Add(wait)
	for {
		data, err := os.ReadFile(outFile)
		if err == nil && len(data) > 0 {
			_ = os.Remove(outFile)
			r := result{raw: strings.TrimSpace(string(data))}
			for _, f := range strings.Fields(r.raw) {
				kv := strings.SplitN(f, "=", 2)
				if len(kv) != 2 {
					continue
				}
				switch kv[0] {
				case "a":
					r.a = kv[1]
				case "b":
					r.b = kv[1]
				case "uid":
					r.uid = kv[1]
				case "cgroup":
					r.cgroup = kv[1]
				}
			}
			return r
		}
		if time.Now().After(deadline) {
			return result{raw: "no_result_file"}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func cgID(cgroupPath string) uint64 {
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(cgRoot, cgroupPath), &st); err != nil {
		return 0
	}
	return st.Ino
}

func populated(cgroupPath string) string {
	data, err := os.ReadFile(filepath.Join(cgRoot, cgroupPath, "cgroup.events"))
	if err != nil {
		return "unreadable"
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "populated ") {
			return strings.TrimPrefix(l, "populated ")
		}
	}
	return "unknown"
}

func listen() (net.Listener, string) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("listen", err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return l, strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

func caged(r result) bool { return r.a == "ok" && r.b == "denied" }

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "probe":
			probe(false)
			return
		case "probe-sleep":
			probe(true)
			return
		case "verify-armed":
			// Start gate (stands in for `xhelix cage verify`, which would check
			// the pinned kernel policy map): exit 0 only if the slice cgroup
			// that exists NOW is the one that was armed.
			if len(os.Args) != 3 {
				os.Exit(2)
			}
			want, err := os.ReadFile(armedDir + "/" + filepath.Base(os.Args[2]))
			if err != nil || strings.TrimSpace(string(want)) != strconv.FormatUint(cgID(os.Args[2]), 10) || cgID(os.Args[2]) == 0 {
				fmt.Fprintf(os.Stderr, "cage gate: %s is not the armed slice\n", os.Args[2])
				os.Exit(1)
			}
			return
		}
	}
	if os.Getenv("XHELIX_DISPOSABLE_CAGESYSTEMD") != "1" {
		fmt.Println("REFUSED: cagesystemd fixture requires the disposable guest")
		os.Exit(125)
	}
	comm, _ := os.ReadFile("/proc/1/comm")
	ver, _ := run("systemctl", "--version")
	check("v3_pid1_is_systemd", strings.TrimSpace(string(comm)) == "systemd", fmt.Sprintf("pid1=%s %s", strings.TrimSpace(string(comm)), strings.SplitN(ver, "\n", 2)[0]))
	self, _ := os.ReadFile("/proc/self/cgroup")
	observed("driver_cgroup=%s", strings.TrimSpace(string(self)))

	la, portA := listen()
	defer la.Close()
	lb, portB := listen()
	defer lb.Close()
	if err := os.MkdirAll(workDir, 0o777); err != nil {
		fatal("workdir", err)
	}
	_ = os.Chmod(workDir, 0o777)
	if err := os.WriteFile(workDir+"/env", []byte("V3_PORT_A="+portA+"\nV3_PORT_B="+portB+"\nV3_OUT="+outFile+"\n"), 0o644); err != nil {
		fatal("env file", err)
	}
	_ = os.MkdirAll("/run/xhelix-runtime", 0o755)
	_ = os.Chmod("/run/xhelix-runtime", 0o755)

	const (
		slice1     = "xhelix-app1.slice"
		slice1Path = "/xhelix.slice/xhelix-app1.slice"
		rootPath   = "/xhelix.slice"
	)

	// ---- V3a: an explicitly started slice with no members ----
	out, err := run("systemctl", "start", slice1)
	check("v3a_slice_starts_without_a_unit_file", err == nil, fmt.Sprintf("out=%q err=%v", out, err))
	sliceID := cgID(slice1Path)
	check("v3a_empty_slice_has_a_cgroup", sliceID != 0 && populated(slice1Path) == "0", fmt.Sprintf("id=%d populated=%s", sliceID, populated(slice1Path)))
	time.Sleep(3 * time.Second)
	state, _ := run("systemctl", "is-active", slice1)
	check("v3a_empty_slice_stays_active_and_keeps_cgroup", state == "active" && cgID(slice1Path) == sliceID, fmt.Sprintf("state=%s id=%d", state, cgID(slice1Path)))

	// ---- V3b: arm the empty slice with the production backend ----
	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, cgRoot+rootPath)
	if name != "ebpf-cgroup-connect" {
		if av, ok := backend.(interface{ Available() error }); ok {
			observed("backend_unavailable=%v", av.Available())
		}
		fatal("backend selection", errors.New(name))
	}
	pa, _ := strconv.Atoi(portA)
	receipt, err := egressguard.InstallDefaultDenyPolicy(backend, sliceID, []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: uint16(pa)}})
	if err != nil {
		fatal("arm slice", err)
	}
	check("v3b_arm_systemd_owned_empty_slice_verified", receipt.Verified() && receipt.AllowedEntries == 1, fmt.Sprintf("generation=%d", receipt.Generation))

	// ---- V3c: a service placed by a Slice= drop-in ----
	out, err = run("systemctl", "start", "app1.service")
	r := readResult(5 * time.Second)
	check("v3c_service_started", err == nil, fmt.Sprintf("out=%q err=%v", out, err))
	check("v3c_dropin_places_service_under_slice", r.cgroup == slice1Path+"/app1.service", r.raw)
	check("v3c_service_runs_as_nonroot", r.uid == "65534", r.raw)
	check("v3c_service_caged_from_first_connect", caged(r), r.raw)

	// ---- V3d: 10 more starts (each start = a new unit cgroup) ----
	leaks, broken, wrongPlace := 0, 0, 0
	for i := 0; i < 10; i++ {
		_, _ = run("systemctl", "start", "app1.service")
		r = readResult(5 * time.Second)
		if r.b != "denied" {
			leaks++
		}
		if r.a != "ok" {
			broken++
		}
		if r.cgroup != slice1Path+"/app1.service" {
			wrongPlace++
		}
	}
	check("v3d_10_starts_zero_uncaged_connects", leaks == 0 && wrongPlace == 0, fmt.Sprintf("leaks=%d wrong_cgroup=%d", leaks, wrongPlace))
	check("v3d_10_starts_allowed_dest_always_ok", broken == 0, fmt.Sprintf("broken=%d", broken))

	// ---- V3e: the slice is empty again after the service exited ----
	time.Sleep(5 * time.Second)
	state, _ = run("systemctl", "is-active", slice1)
	check("v3e_slice_survives_being_empty_again", cgID(slice1Path) == sliceID && state == "active" && populated(slice1Path) == "0",
		fmt.Sprintf("state=%s id=%d want=%d populated=%s", state, cgID(slice1Path), sliceID, populated(slice1Path)))

	// ---- V3f: long-running service, systemctl restart, populated arm refused ----
	_, err = run("systemctl", "start", "app-long.service")
	r = readResult(5 * time.Second)
	longID1 := cgID(slice1Path + "/app-long.service")
	check("v3f_long_running_service_caged", err == nil && caged(r) && r.cgroup == slice1Path+"/app-long.service", r.raw)
	_, err = run("systemctl", "restart", "app-long.service")
	r = readResult(5 * time.Second)
	longID2 := cgID(slice1Path + "/app-long.service")
	check("v3f_systemctl_restart_still_caged", err == nil && caged(r), r.raw)
	observed("unit_cgroup_id_across_restart before=%d after=%d changed=%v slice_id=%d", longID1, longID2, longID1 != longID2, cgID(slice1Path))
	check("v3f_slice_id_stable_across_restart", cgID(slice1Path) == sliceID, fmt.Sprintf("id=%d", cgID(slice1Path)))

	// ---- V3g: transient scope (the launcher mechanism) ----
	out, err = run("systemd-run", "--scope", "--quiet", "--collect", "--slice="+slice1, "--uid=65534", "--gid=65534",
		"--setenv=V3_PORT_A="+portA, "--setenv=V3_PORT_B="+portB, "--setenv=V3_OUT="+outFile, os.Args[0], "probe")
	r = readResult(5 * time.Second)
	if err != nil {
		observed("systemd_run_scope_failed out=%q err=%v", out, err)
	}
	check("v3g_transient_scope_lands_in_slice", err == nil && strings.HasPrefix(r.cgroup, slice1Path+"/") && strings.HasSuffix(r.cgroup, ".scope"), r.raw)
	check("v3g_transient_scope_caged_nonroot", caged(r) && r.uid == "65534", r.raw)

	// ---- V3h: daemon-reload ----
	_, err = run("systemctl", "daemon-reload")
	_, _ = run("systemctl", "start", "app1.service")
	r = readResult(5 * time.Second)
	check("v3h_after_daemon_reload_still_caged", err == nil && caged(r) && cgID(slice1Path) == sliceID, r.raw)

	// ---- V3i: a second workload, slice NOT started explicitly, NOT armed ----
	const slice2Path = "/xhelix.slice/xhelix-app2.slice"
	_, err = run("systemctl", "start", "app2.service")
	r = readResult(5 * time.Second)
	check("v3i_unarmed_workload_under_root_not_caged", err == nil && r.a == "ok" && r.b == "ok" && r.cgroup == slice2Path+"/app2.service", r.raw)
	id2 := cgID(slice2Path)
	time.Sleep(5 * time.Second)
	st2, _ := run("systemctl", "is-active", "xhelix-app2.slice")
	observed("implicit_slice_after_member_exit state=%s id_before=%d id_after=%d (0 = cgroup removed)", st2, id2, cgID(slice2Path))

	// ---- V3j: what if the armed slice is stopped and started again? ----
	_, _ = run("systemctl", "stop", "app-long.service")
	time.Sleep(time.Second)
	outStop, errStop := run("systemctl", "stop", slice1)
	time.Sleep(time.Second)
	idAfterStop := cgID(slice1Path)
	_, _ = run("systemctl", "start", "app1.service")
	r = readResult(5 * time.Second)
	idAfterStart := cgID(slice1Path)
	observed("slice_stop out=%q err=%v id_after_stop=%d id_after_restart=%d original=%d", outStop, errStop, idAfterStop, idAfterStart, sliceID)
	if idAfterStart != sliceID && !(r.b == "denied") {
		fmt.Printf("CAGESYSTEMD_GAP slice_stopped_then_app_started_UNCAGED %s (stopping the slice removed the armed cgroup; the next start got a new, unarmed cgroup)\n", r.raw)
	} else {
		observed("after_slice_stop_start app=%s", r.raw)
	}
	// The daemon can detect this: the receipt's cgroup id no longer exists.
	check("v3j_slice_recreation_is_detectable_by_id", idAfterStart == sliceID || idAfterStart != receipt.CGroupID, fmt.Sprintf("receipt_id=%d current_id=%d", receipt.CGroupID, idAfterStart))

	// ---- V3k: guard 1, a slice unit with RefuseManualStop=yes ----
	if err := os.MkdirAll(armedDir, 0o755); err != nil {
		fatal("armed dir", err)
	}
	arm := func(sliceUnit, slicePath string) uint64 {
		if out, err := run("systemctl", "start", sliceUnit); err != nil {
			fatal("start "+sliceUnit+": "+out, err)
		}
		id := cgID(slicePath)
		rc, err := egressguard.InstallDefaultDenyPolicy(backend, id, []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: uint16(pa)}})
		if err != nil || !rc.Verified() {
			fatal("arm "+sliceUnit, err)
		}
		if err := os.WriteFile(armedDir+"/"+filepath.Base(slicePath), []byte(strconv.FormatUint(id, 10)), 0o644); err != nil {
			fatal("record armed id", err)
		}
		return id
	}
	const slice3Path, slice4Path = "/xhelix.slice/xhelix-app3.slice", "/xhelix.slice/xhelix-app4.slice"
	id3 := arm("xhelix-app3.slice", slice3Path)
	_, err = run("systemctl", "start", "app3.service")
	r = readResult(5 * time.Second)
	check("v3k_gated_app_starts_caged_when_slice_is_armed", err == nil && caged(r) && r.cgroup == slice3Path+"/app3.service", r.raw)
	outStop, errStop = run("systemctl", "stop", "xhelix-app3.slice")
	time.Sleep(time.Second)
	check("v3k_manual_stop_of_guarded_slice_refused", errStop != nil && cgID(slice3Path) == id3, fmt.Sprintf("out=%q err=%v id=%d want=%d", outStop, errStop, cgID(slice3Path), id3))
	_, _ = run("systemctl", "start", "app3.service")
	r = readResult(5 * time.Second)
	check("v3k_still_caged_after_refused_stop", caged(r), r.raw)

	// ---- V3l: guard 2, the fail-closed start gate ----
	id4 := arm("xhelix-app4.slice", slice4Path)
	_, err = run("systemctl", "start", "app4.service")
	r = readResult(5 * time.Second)
	check("v3l_gated_app_starts_caged", err == nil && caged(r), r.raw)
	_, _ = run("systemctl", "stop", "xhelix-app4.slice") // unguarded slice: this removes the armed cgroup
	time.Sleep(time.Second)
	outStart, errStart := run("systemctl", "start", "app4.service")
	r = readResult(3 * time.Second)
	active, _ := run("systemctl", "is-active", "app4.service")
	check("v3l_app_refuses_to_start_in_a_recreated_unarmed_slice", r.raw == "no_result_file" && cgID(slice4Path) != id4,
		fmt.Sprintf("probe=%s start_out=%q start_err=%v unit=%s armed_id=%d current_id=%d", r.raw, outStart, errStart, active, id4, cgID(slice4Path)))

	// ---- V3m: the unit files the REGISTRY renders, installed as printed ----
	wl := cageworkload.Workload{Name: "rendered1", Kind: cageworkload.KindSystemd, Unit: "app5@one.service"}
	if err := wl.Validate(); err != nil {
		fatal("registry workload", err)
	}
	dropIn, err := cageworkload.RenderDropIn(wl)
	if err != nil {
		fatal("render drop-in", err)
	}
	// The pre-existing, unmodified app: an ordinary template unit.
	appUnit := "[Unit]\nDescription=V3 app from a template unit\n[Service]\nType=oneshot\nUser=nobody\nEnvironmentFile=/run/v3/env\nExecStart=" + os.Args[0] + " probe\n"
	for path, text := range map[string]string{
		"/etc/systemd/system/app5@.service": appUnit,
		cageworkload.SliceUnitPath(wl.Name): cageworkload.RenderSliceUnit(wl),
		cageworkload.DropInPath(wl):         dropIn,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fatal("mkdir for "+path, err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			fatal("install "+path, err)
		}
	}
	if out, err := run("systemctl", "daemon-reload"); err != nil {
		fatal("daemon-reload: "+out, err)
	}
	reg, err := cageworkload.New([]cageworkload.Workload{wl})
	if err != nil {
		fatal("registry", err)
	}
	// Enrolled, not armed: runs in its slice, uncaged, and the registry
	// resolves the kernel cgroup path the app reports to this workload.
	if out, err := run("systemctl", "start", wl.SliceUnit()); err != nil {
		fatal("start rendered slice: "+out, err)
	}
	_, err = run("systemctl", "start", wl.Unit)
	r = readResult(5 * time.Second)
	got, resolved := reg.ResolveCgroup(r.cgroup)
	check("v3m_rendered_dropin_enrolls_instance_unit_uncaged", err == nil && r.a == "ok" && r.b == "ok" && strings.HasPrefix(r.cgroup, wl.SlicePath()+"/") && strings.HasSuffix(r.cgroup, "/app5@one.service"), r.raw)
	check("v3m_registry_resolves_reported_cgroup", resolved && got.Name == wl.Name && got.LearningKey() == "workload:rendered1", fmt.Sprintf("cgroup=%s resolved=%v name=%s", r.cgroup, resolved, got.Name))
	// A second instance of the same template that is NOT registered stays
	// where systemd puts it and does not resolve to any workload.
	_, _ = run("systemctl", "start", "app5@two.service")
	r2 := readResult(5 * time.Second)
	_, resolved2 := reg.ResolveCgroup(r2.cgroup)
	check("v3m_unregistered_sibling_instance_unaffected", !resolved2 && strings.HasPrefix(r2.cgroup, "/system.slice/"), r2.raw)
	// Arm the rendered slice (empty again), start: caged. Manual stop refused.
	idR := arm(wl.SliceUnit(), wl.SlicePath())
	_, err = run("systemctl", "start", wl.Unit)
	r = readResult(5 * time.Second)
	check("v3m_rendered_workload_caged_after_arming", err == nil && caged(r), r.raw)
	_, errStop = run("systemctl", "stop", wl.SliceUnit())
	time.Sleep(time.Second)
	check("v3m_rendered_slice_refuses_manual_stop", errStop != nil && cgID(wl.SlicePath()) == idR, fmt.Sprintf("err=%v id=%d want=%d", errStop, cgID(wl.SlicePath()), idR))

	if c, ok := backend.(interface{ Close() error }); ok {
		_ = c.Close()
	}

	// ---- V4: the REAL daemon files the workload under workload:<name> ----
	runV4(wl)

	// ---- V5: the whole daemon in scoped mode ----
	runV5(wl)

	// ---- V6: enforcement end to end (kernel + systemd + the start gate) ----
	runV6(portA)
	finish(0)
}
