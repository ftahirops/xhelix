//go:build linux && xhelix_vm

// Guest-only proof fixture for the workload-cage design
// (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md, proof item V1). Must run only
// as PID 1's child inside run_preflight.py's disposable VM (--cageslice).
//
// V1 claim: a default-deny policy installed on an EMPTY parent cgroup (the
// "cage slice") cages every process in cgroups below it, including child
// cgroups created AFTER the policy was armed, at any depth, and across fork;
// two slices with different allowlists do not leak into each other; processes
// outside any armed slice are unaffected.
//
// It uses the production egressguard ELF and the production backend API only.
// Every check is printed; nothing is skipped silently.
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

	"github.com/xhelix/xhelix/pkg/egressguard"
	"golang.org/x/sys/unix"
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("CAGESLICE_CHECK %s=%s %s\n", name, state, detail)
}

func fatal(msg string, err error) {
	fmt.Printf("CAGESLICE_FATAL %s: %v\n", msg, err)
	fmt.Println("XHELIX_VM_CAGESLICE_RESULT=FAIL")
	os.Exit(1)
}

// dial reports "ok", "denied" (EPERM/EACCES from the BPF hook) or "err:<x>".
func dial(port uint16) string {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), time.Second)
	if err == nil {
		c.Close()
		return "ok"
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return "denied"
	}
	return "err:" + err.Error()
}

// probeChild: move self into the given cgroup (if any), then dial both ports.
// With CAGESLICE_FORK=1 the dialing is done by a forked+exec'd grandchild that
// never writes cgroup.procs itself (pure inheritance).
func probeChild() {
	if cg := os.Getenv("CAGESLICE_ENTER"); cg != "" {
		if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o200); err != nil {
			fmt.Printf("PROBE enter_error=%v\n", err)
			os.Exit(3)
		}
	}
	if os.Getenv("CAGESLICE_FORK") == "1" {
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "CAGESLICE_ENTER=", "CAGESLICE_FORK=0")
		out, err := c.CombinedOutput()
		fmt.Print(string(out))
		if err != nil {
			os.Exit(4)
		}
		return
	}
	a, _ := strconv.Atoi(os.Getenv("CAGESLICE_PORT_A"))
	b, _ := strconv.Atoi(os.Getenv("CAGESLICE_PORT_B"))
	self, _ := os.ReadFile("/proc/self/cgroup")
	// CAGESLICE_ORDER=ba dials the non-allowed port FIRST, as the very first
	// network action of the process (restart-window test).
	var ra, rb string
	if os.Getenv("CAGESLICE_ORDER") == "ba" {
		rb = dial(uint16(b))
		ra = dial(uint16(a))
	} else {
		ra = dial(uint16(a))
		rb = dial(uint16(b))
	}
	fmt.Printf("PROBE a=%s b=%s cgroup=%s\n", ra, rb, strings.TrimSpace(string(self)))
}

// probe runs a child in cgroup dir (""=stay where the parent is) and returns
// the dial results for port A and port B.
func probe(dir string, fork bool, portA, portB uint16) (a, b, raw string) {
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), "CAGESLICE_PROBE=1", "CAGESLICE_ENTER="+dir,
		"CAGESLICE_PORT_A="+strconv.Itoa(int(portA)), "CAGESLICE_PORT_B="+strconv.Itoa(int(portB)))
	if fork {
		c.Env = append(c.Env, "CAGESLICE_FORK=1")
	}
	out, err := c.CombinedOutput()
	raw = strings.TrimSpace(string(out))
	if err != nil {
		return "", "", raw + " exit=" + err.Error()
	}
	for _, f := range strings.Fields(raw) {
		if strings.HasPrefix(f, "a=") {
			a = strings.TrimPrefix(f, "a=")
		}
		if strings.HasPrefix(f, "b=") {
			b = strings.TrimPrefix(f, "b=")
		}
	}
	return a, b, raw
}

// probeInto starts the probe DIRECTLY inside dir with clone3(CLONE_INTO_CGROUP)
// (how a service manager places a new service): the process never runs
// outside the cgroup, and dials the non-allowed port first.
func probeInto(dir string, portA, portB uint16) (a, b, raw string) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", "open cgroup: " + err.Error()
	}
	defer unix.Close(fd)
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), "CAGESLICE_PROBE=1", "CAGESLICE_ENTER=", "CAGESLICE_ORDER=ba",
		"CAGESLICE_PORT_A="+strconv.Itoa(int(portA)), "CAGESLICE_PORT_B="+strconv.Itoa(int(portB)))
	c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	out, err := c.CombinedOutput()
	raw = strings.TrimSpace(string(out))
	if err != nil {
		return "", "", raw + " exit=" + err.Error()
	}
	for _, f := range strings.Fields(raw) {
		if strings.HasPrefix(f, "a=") {
			a = strings.TrimPrefix(f, "a=")
		}
		if strings.HasPrefix(f, "b=") {
			b = strings.TrimPrefix(f, "b=")
		}
	}
	return a, b, raw
}

// rmdirRetry removes an (emptied) cgroup directory; exited tasks can take a
// moment to leave it.
func rmdirRetry(path string) error {
	var err error
	for i := 0; i < 200; i++ {
		if err = unix.Rmdir(path); err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}

func listen() (net.Listener, uint16) {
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
	return l, uint16(l.Addr().(*net.TCPAddr).Port)
}

func cgroupID(path string) uint64 {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		fatal("stat "+path, err)
	}
	return st.Ino
}

func mkdir(path string) {
	if err := os.Mkdir(path, 0o755); err != nil {
		fatal("mkdir "+path, err)
	}
}

func main() {
	if os.Getenv("CAGESLICE_PROBE") == "v7" {
		v7Probe()
		return
	}
	if os.Getenv("CAGESLICE_PROBE") == "v5" {
		v5Probe()
		return
	}
	if os.Getenv("CAGESLICE_PROBE") == "1" {
		probeChild()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_CAGESLICE") != "1" {
		fmt.Println("REFUSED: cageslice fixture requires disposable guest init parent")
		os.Exit(125)
	}
	// Two real local peers. Port A is workload app1's only allowed
	// destination; port B is workload app2's only allowed destination.
	la, portA := listen()
	defer la.Close()
	lb, portB := listen()
	defer lb.Close()

	root := "/sys/fs/cgroup/xhelix.slice" // hardening.egressguard.dedicated_cgroup_root
	slice1 := filepath.Join(root, "xhelix-app1.slice")
	slice2 := filepath.Join(root, "xhelix-app2.slice")
	unarmed := filepath.Join(root, "xhelix-unarmed.slice")
	mkdir(root)
	mkdir(slice1)
	mkdir(slice2)
	mkdir(unarmed)

	// Baseline: before anything is armed, both ports are reachable.
	a, b, raw := probe("", false, portA, portB)
	check("v1_baseline_uncaged_reaches_both", a == "ok" && b == "ok", raw)

	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		fatal("backend selection", errors.New(name))
	}
	closeBackend := func() {
		if c, ok := backend.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}
	defer func() { closeBackend() }()
	// Arm both slices while they are EMPTY and have NO child cgroups yet.
	r1, err := egressguard.InstallDefaultDenyPolicy(backend, cgroupID(slice1), []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portA}})
	if err != nil {
		fatal("arm slice1", err)
	}
	r2, err := egressguard.InstallDefaultDenyPolicy(backend, cgroupID(slice2), []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portB}})
	if err != nil {
		fatal("arm slice2", err)
	}
	check("v1_arm_empty_slices_verified", r1.Verified() && r2.Verified() && r1.AllowedEntries == 1 && r2.AllowedEntries == 1,
		fmt.Sprintf("gen1=%d gen2=%d", r1.Generation, r2.Generation))

	// V1a: a child cgroup created AFTER arming (the app's unit cgroup).
	unit1 := filepath.Join(slice1, "app1.service")
	mkdir(unit1)
	a, b, raw = probe(unit1, false, portA, portB)
	check("v1a_child_created_after_arming_allowed_dest_ok", a == "ok", raw)
	check("v1a_child_created_after_arming_other_dest_denied", b == "denied", raw)

	// V1b: deep nesting created after arming.
	deep := unit1
	for i := 0; i < 5; i++ {
		deep = filepath.Join(deep, fmt.Sprintf("sub%d", i))
		mkdir(deep)
	}
	a, b, raw = probe(deep, false, portA, portB)
	check("v1b_depth6_below_slice_caged", a == "ok" && b == "denied", raw)

	// V1c: fork+exec inheritance (grandchild never touches cgroup.procs).
	a, b, raw = probe(unit1, true, portA, portB)
	check("v1c_forked_grandchild_caged", a == "ok" && b == "denied", raw)

	// V1d: directly in the slice cgroup itself (no child cgroup).
	a, b, raw = probe(slice1, false, portA, portB)
	check("v1d_process_directly_in_slice_caged", a == "ok" && b == "denied", raw)

	// V1e: the second workload has the OPPOSITE allowlist.
	unit2 := filepath.Join(slice2, "app2.service")
	mkdir(unit2)
	a, b, raw = probe(unit2, false, portA, portB)
	check("v1e_second_workload_has_its_own_policy", a == "denied" && b == "ok", raw)

	// V1f: a sibling slice under the same root with NO policy. Reported as
	// observed behaviour: the design needs to know whether the dedicated root
	// is default-allow or default-deny for unarmed slices (enrollment phase).
	unitU := filepath.Join(unarmed, "learning.service")
	mkdir(unitU)
	a, b, raw = probe(unitU, false, portA, portB)
	fmt.Printf("CAGESLICE_OBSERVED unarmed_slice_under_root a=%s b=%s\n", a, b)
	check("v1f_unarmed_slice_under_root_not_caged", a == "ok" && b == "ok", raw)

	// V1g: outside the dedicated root: untouched after everything was armed.
	a, b, raw = probe("", false, portA, portB)
	check("v1g_outside_root_unaffected", a == "ok" && b == "ok", raw)

	// ---- V2: app restart = the unit cgroup is destroyed and recreated ----
	sliceIDBefore := cgroupID(slice1)
	unitIDBefore := cgroupID(unit1)
	// Tear down the whole app1.service subtree (deepest first), as a stop does.
	for d := deep; d != slice1; d = filepath.Dir(d) {
		if err := rmdirRetry(d); err != nil {
			fatal("rmdir "+d, err)
		}
	}
	_, statErr := os.Stat(unit1)
	check("v2_unit_cgroup_removed_on_stop", os.IsNotExist(statErr), fmt.Sprintf("stat_err=%v", statErr))
	mkdir(unit1)
	unitIDAfter := cgroupID(unit1)
	check("v2_slice_id_stable_across_restart", cgroupID(slice1) == sliceIDBefore, fmt.Sprintf("slice_id=%d", sliceIDBefore))
	fmt.Printf("CAGESLICE_OBSERVED unit_cgroup_id before=%d after=%d changed=%v\n", unitIDBefore, unitIDAfter, unitIDBefore != unitIDAfter)
	a, b, raw = probeInto(unit1, portA, portB)
	check("v2a_restarted_unit_caged_from_first_connect", b == "denied" && a == "ok", raw)

	// V2b: 50 stop/start cycles; the first network action of each new
	// instance is a connect to the NON-allowed port. Count any that got out.
	leaks, broken := 0, 0
	for i := 0; i < 50; i++ {
		if err := rmdirRetry(unit1); err != nil {
			fatal("rmdir cycle", err)
		}
		mkdir(unit1)
		a, b, _ = probeInto(unit1, portA, portB)
		if b != "denied" {
			leaks++
		}
		if a != "ok" {
			broken++
		}
	}
	check("v2b_50_restarts_zero_uncaged_connects", leaks == 0, fmt.Sprintf("leaks=%d", leaks))
	check("v2b_50_restarts_allowed_dest_always_ok", broken == 0, fmt.Sprintf("broken=%d", broken))

	// V2c: the daemon is NOT running (backend closed, all its FDs dropped)
	// while the app restarts: kernel pins must keep enforcing.
	closeBackend()
	if err := rmdirRetry(unit1); err != nil {
		fatal("rmdir daemon-down", err)
	}
	mkdir(unit1)
	a, b, raw = probeInto(unit1, portA, portB)
	check("v2c_restart_while_daemon_down_still_caged", b == "denied" && a == "ok", raw)

	// V2d: the daemon comes back, reconciles the pinned state, and the policy
	// it reads back is the same generation it armed before.
	backend, name = egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		fatal("backend reselection", errors.New(name))
	}
	if err := backend.(interface{ Reconcile() error }).Reconcile(); err != nil {
		fatal("reconcile after daemon restart", err)
	}
	a, b, raw = probeInto(unit1, portA, portB)
	check("v2d_after_daemon_restart_still_caged", b == "denied" && a == "ok", raw)
	a, b, raw = probeInto(unit2, portA, portB)
	check("v2d_after_daemon_restart_other_workload_unchanged", a == "denied" && b == "ok", raw)

	// ---- V8: a caged slice is DELETED; the next backend start must still reconcile ----
	// Before the fix the daemon refused readiness ("cgroup ID resolves to 0
	// directories") on every start and crash-looped until the host rebooted.
	slice5 := filepath.Join(root, "xhelix-orphan.slice")
	mkdir(slice5)
	orphanID := cgroupID(slice5)
	r5, err := egressguard.InstallDefaultDenyPolicy(backend, orphanID, []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portA}})
	check("v8_orphan_slice_armed", err == nil && r5.Verified(), fmt.Sprintf("err=%v", err))
	pinGlob := fmt.Sprintf("/sys/fs/bpf/xhelix/egressguard/*/links/%d", orphanID)
	before, _ := filepath.Glob(pinGlob)
	if err := rmdirRetry(slice5); err != nil {
		fatal("rmdir orphan slice", err)
	}
	closeBackend()
	backend, name = egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		fatal("backend reselection after orphan", errors.New(name))
	}
	rerr := backend.(interface{ Reconcile() error }).Reconcile()
	after, _ := filepath.Glob(pinGlob)
	check("v8_reconcile_succeeds_after_a_caged_slice_was_deleted", rerr == nil, fmt.Sprintf("err=%v", rerr))
	check("v8_orphan_pins_were_removed", len(before) == 1 && len(after) == 0, fmt.Sprintf("pins before=%d after=%d", len(before), len(after)))
	a, b, raw = probeInto(unit2, portA, portB)
	check("v8_other_workloads_still_enforced_after_prune", a == "denied" && b == "ok", raw)
	a, b, raw = probeInto(unit1, portA, portB)
	check("v8_first_workload_still_enforced_after_prune", a == "ok" && b == "denied", raw)
	slice6 := filepath.Join(root, "xhelix-after.slice")
	mkdir(slice6)
	r6, err := egressguard.InstallDefaultDenyPolicy(backend, cgroupID(slice6), []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portA}})
	check("v8_new_slice_can_be_armed_after_prune", err == nil && r6.Verified(), fmt.Sprintf("err=%v", err))

	// ---- V5: local-host behaviour under the cage ----
	runV5(backend, root, portA)

	// ---- V7: can a caged process leave its cage? ----
	runV7(backend, root, portA, unit2)

	// V1h: arming a POPULATED slice is refused (design fact F2).
	busy := filepath.Join(root, "xhelix-busy.slice")
	mkdir(busy)
	sleeper := exec.Command("/bin/sleep", "30")
	if err := sleeper.Start(); err != nil {
		fatal("start sleeper", err)
	}
	if err := os.WriteFile(filepath.Join(busy, "cgroup.procs"), []byte(strconv.Itoa(sleeper.Process.Pid)), 0o200); err != nil {
		fatal("move sleeper", err)
	}
	_, err = egressguard.InstallDefaultDenyPolicy(backend, cgroupID(busy), []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portA}})
	check("v1h_arming_populated_slice_refused", err != nil, fmt.Sprintf("err=%v", err))
	_ = sleeper.Process.Kill()
	_, _ = sleeper.Process.Wait()

	if failed != 0 {
		fmt.Printf("CAGESLICE_SUMMARY failed=%d\n", failed)
		fmt.Println("XHELIX_VM_CAGESLICE_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("CAGESLICE_SUMMARY failed=0")
	fmt.Println("XHELIX_VM_CAGESLICE_RESULT=PASS")
}
