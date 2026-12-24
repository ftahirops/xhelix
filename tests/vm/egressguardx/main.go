//go:build linux && xhelix_vm

// Guest-only proof fixture for two kernel features of pkg/egressguard, driven
// through pkg/cagearm exactly as the daemon drives them:
//
//	(a) inbound: a caged systemd service may bind() only the ports of its policy
//	    (cgroup/bind4 + bind6); anything else, in a child process too, is EPERM;
//	(b) atomic allow-set replacement of an ARMED cage while a connection loop
//	    runs: set A stops, set B starts, the common endpoint is never denied and
//	    the never-allowed endpoint never succeeds at any instant;
//	(c) both survive a daemon restart; a reboot re-arm (Reconcile) restores the
//	    inbound policy; disarm lifts it.
//
// It runs as root under systemd on the test VM (parent PID 1, variable
// XHELIX_DISPOSABLE_EGRESSGUARDX=1). The only fake is the policy source (a
// hand-sealed policy, as tests/vm/cagesystemd/v6.go does): producing an ACTIVE
// signed policy takes a 7-day attested soak. The workload registry, slice
// unit and drop-in come from the real `xhelixctl cage workload add/show`.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

const (
	cgRoot  = "/sys/fs/cgroup"
	workDir = "/run/xegx"
	binPath = "/opt/xegx/xegx"
	regDir  = "/etc/xhelix/workloads.d"

	// outbound endpoints (listeners live in the uncaged driver)
	portA = 41001 // in set 1 only
	portB = 41002 // in set 2 only
	portC = 41003 // in BOTH sets: must never be denied
	portZ = 41004 // never allowed: must never succeed

	// inbound ports
	tcpAllowed = 42001
	tcpDenied  = 42002
	udpAllowed = 42003
	udpDenied  = 42004
	tcpPeer    = 42005 // policy entry with a peer class: NOT enforceable, so NOT allowed
)

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	fmt.Printf("EGX_CHECK %s=%s %s\n", name, state, detail)
}

func note(format string, a ...any) { fmt.Printf("EGX_OBSERVED "+format+"\n", a...) }

func finish() {
	fmt.Printf("EGX_SUMMARY failed=%d\n", failed)
	if failed != 0 {
		fmt.Println("XHELIX_VM_EGRESSGUARDX_RESULT=FAIL")
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_EGRESSGUARDX_RESULT=PASS")
	os.Exit(0)
}

func fatal(msg string, err error) {
	fmt.Printf("EGX_FATAL %s: %v\n", msg, err)
	failed++
	finish()
}

func run(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "app":
			app()
			return
		case "bindprobe":
			for _, spec := range os.Args[2:] {
				res, closeFn := bindTry(spec)
				fmt.Printf("%s=%s\n", spec, res)
				if closeFn != nil {
					closeFn()
				}
			}
			return
		}
	}
	if os.Getenv("XHELIX_DISPOSABLE_EGRESSGUARDX") != "1" || os.Getppid() != 1 {
		fmt.Println("REFUSED: the egressguardx fixture requires the disposable guest (parent PID 1 + XHELIX_DISPOSABLE_EGRESSGUARDX=1)")
		os.Exit(125)
	}
	drive(len(os.Args) > 1 && os.Args[1] == "afterreboot")
}

// ---------------------------------------------------------------- workload side

// bindTry binds one "<net>:<port>" spec: tcp (127.0.0.1), tcp6 ([::]), udp, udp6.
func bindTry(spec string) (string, func()) {
	netw, portS, _ := strings.Cut(spec, ":")
	var closeFn func()
	var err error
	switch netw {
	case "tcp":
		var l net.Listener
		if l, err = net.Listen("tcp4", "127.0.0.1:"+portS); err == nil {
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_, _ = c.Write([]byte("hello\n"))
					c.Close()
				}
			}()
			closeFn = func() { l.Close() }
		}
	case "tcp6":
		var l net.Listener
		if l, err = net.Listen("tcp6", "[::]:"+portS); err == nil {
			closeFn = func() { l.Close() }
		}
	case "udp":
		var p net.PacketConn
		if p, err = net.ListenPacket("udp4", "127.0.0.1:"+portS); err == nil {
			closeFn = func() { p.Close() }
		}
	case "udp6":
		var p net.PacketConn
		if p, err = net.ListenPacket("udp6", "[::]:"+portS); err == nil {
			closeFn = func() { p.Close() }
		}
	default:
		return "badspec", nil
	}
	return classify(err), closeFn
}

func classify(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return "EPERM"
	case errors.Is(err, syscall.EADDRINUSE):
		return "EADDRINUSE"
	default:
		return "err:" + strings.ReplaceAll(err.Error(), " ", "_")
	}
}

func dialOnce(port int) string {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err == nil {
		c.Close()
		return "ok"
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return "denied"
	}
	return "err:" + strings.ReplaceAll(err.Error(), " ", "_")
}

// app is the caged service. It binds (and serves) what it is asked to, spawns a
// child that tries the same, dials the outbound endpoints once, then loops
// dialing them until the stop file appears and dumps the timestamped log.
func app() {
	var lines []string
	var closers []func()
	for _, spec := range strings.Split(os.Getenv("XEG_BINDS"), ",") {
		if spec == "" {
			continue
		}
		res, closeFn := bindTry(spec)
		lines = append(lines, spec+"="+res)
		if closeFn != nil {
			closers = append(closers, closeFn)
		}
	}
	if child := os.Getenv("XEG_CHILD_BINDS"); child != "" {
		out, _ := exec.Command(os.Args[0], append([]string{"bindprobe"}, strings.Split(child, ",")...)...).Output()
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if l != "" {
				lines = append(lines, "child:"+l)
			}
		}
	}
	for _, p := range []int{portA, portB, portC, portZ} {
		lines = append(lines, fmt.Sprintf("dial:%d=%s", p, dialOnce(p)))
	}
	cg, _ := os.ReadFile("/proc/self/cgroup")
	lines = append(lines, "cgroup="+strings.TrimPrefix(strings.TrimSpace(string(cg)), "0::"))
	tmp := workDir + "/bind.out.tmp"
	_ = os.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	_ = os.Rename(tmp, workDir+"/bind.out")

	if os.Getenv("XEG_LOOP") != "1" {
		time.Sleep(2 * time.Second)
		return
	}
	var stop atomic.Bool
	go func() {
		for !stop.Load() {
			if _, err := os.Stat(workDir + "/stop"); err == nil {
				stop.Store(true)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	type rec struct {
		ts   int64
		port int
		res  byte // 'o' ok, 'd' denied, 'e' other
	}
	var mu sync.Mutex
	var all []rec
	var wg sync.WaitGroup
	for _, p := range []int{portA, portB, portC, portZ} {
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func(port int) {
				defer wg.Done()
				var mine []rec
				for !stop.Load() {
					ts := time.Now().UnixNano()
					r := byte('e')
					switch res := dialOnce(port); res {
					case "ok":
						r = 'o'
					case "denied":
						r = 'd'
					}
					mine = append(mine, rec{ts, port, r})
					time.Sleep(150 * time.Microsecond)
				}
				mu.Lock()
				all = append(all, mine...)
				mu.Unlock()
			}(p)
		}
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
	var sb strings.Builder
	for _, r := range all {
		fmt.Fprintf(&sb, "%d %d %c\n", r.ts, r.port, r.res)
	}
	_ = os.WriteFile(workDir+"/conn.log.tmp", []byte(sb.String()), 0o644)
	_ = os.Rename(workDir+"/conn.log.tmp", workDir+"/conn.log")
	for _, c := range closers {
		c()
	}
}

// ---------------------------------------------------------------- driver side

type fixedPolicy struct{ p cagepolicy.Policy }

func (f fixedPolicy) ActivePolicy(key, sha string) (cagepolicy.Policy, error) {
	if key != f.p.Unit {
		return cagepolicy.Policy{}, errors.New("no active policy")
	}
	return f.p, nil
}

func ep(port uint16) egressguard.Endpoint {
	return egressguard.Endpoint{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: port}
}

func readKV(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = v
		}
	}
	return out
}

func waitFile(path string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func drive(phase2 bool) {
	comm, _ := os.ReadFile("/proc/1/comm")
	check("egx_pid1_is_systemd", strings.TrimSpace(string(comm)) == "systemd", strings.TrimSpace(string(comm)))
	if st, _ := run("systemctl", "is-active", "xhelix"); st == "active" {
		fatal("the xhelix daemon is running on this VM; stop it first (it would own the egress custody lock)", errors.New(st))
	}
	if err := os.MkdirAll("/run/xhelix-runtime", 0o755); err != nil {
		fatal("custody lock dir", err)
	}
	for _, d := range []string{workDir, "/var/lib/xhelix/cage", regDir} {
		_ = os.MkdirAll(d, 0o755)
	}
	_ = os.Chmod(workDir, 0o1777)

	// --- real registry, slice unit and drop-in from xhelixctl (phase 1; they persist across the reboot) ---
	if !phase2 {
		if out, err := run("xhelixctl", "cage", "workload", "--dir", regDir, "add", "--name", "xegx", "--kind", "systemd", "--unit", "xegx.service"); err != nil {
			fatal("xhelixctl cage workload add: "+out, err)
		}
	}
	show, err := run("xhelixctl", "cage", "workload", "--dir", regDir, "show", "xegx")
	if err != nil {
		fatal("xhelixctl cage workload show", err)
	}
	files := parseShown(show)
	reg, err := cageworkload.Load(regDir)
	if err != nil {
		fatal("load registry", err)
	}
	wl, ok := reg.ByName("xegx")
	if !ok {
		fatal("registry", errors.New("xegx missing"))
	}
	if !phase2 {
		check("egx_show_prints_slice_unit_and_dropin", len(files) == 2 && files[cageworkload.SliceUnitPath("xegx")] != "" && files[cageworkload.DropInPath(wl)] != "", fmt.Sprintf("files=%d", len(files)))
		app := "[Unit]\nDescription=xegx caged app\n[Service]\nType=simple\nUser=nobody\nEnvironmentFile=/run/xegx/env\nExecStart=" + binPath + " app\n"
		files["/etc/systemd/system/xegx.service"] = app
		for path, text := range files {
			_ = os.MkdirAll(dirOf(path), 0o755)
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				fatal("write "+path, err)
			}
		}
	}
	setEnv := func(loop bool) {
		binds := fmt.Sprintf("tcp:%d,tcp:%d,tcp:%d,udp:%d,udp:%d,tcp:0,udp:0,tcp6:%d,tcp6:%d", tcpAllowed, tcpDenied, tcpPeer, udpAllowed, udpDenied, tcpAllowed, tcpDenied)
		child := fmt.Sprintf("tcp:%d,tcp:%d,udp:%d", tcpDenied, tcpAllowed+100, udpDenied) // child: forbidden ports (+ one more not in policy)
		env := "XEG_BINDS=" + binds + "\nXEG_CHILD_BINDS=" + child + "\n"
		if loop {
			env += "XEG_LOOP=1\n"
		}
		_ = os.WriteFile(workDir+"/env", []byte(env), 0o644)
	}
	if !phase2 {
		if out, err := run("systemctl", "daemon-reload"); err != nil {
			fatal("daemon-reload: "+out, err)
		}
		if out, err := run("systemctl", "start", wl.SliceUnit()); err != nil {
			fatal("start slice: "+out, err)
		}
	}

	// --- outbound listeners in the uncaged driver ---
	var accepts [65536]atomic.Int64
	for _, p := range []int{portA, portB, portC, portZ} {
		l, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(p))
		if err != nil {
			fatal("driver listener", err)
		}
		go func(port int) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				accepts[port].Add(1)
				c.Close()
			}
		}(p)
	}
	v6 := true
	if l, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		v6 = false
		note("IPv6 loopback unavailable on this VM: tcp6 checks are skipped (%v)", err)
	} else {
		l.Close()
	}

	// --- the sealed policy: egress set 1 {A, C}; listen tcp/udp allowed + one peer-scoped entry ---
	pol := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 4, Unit: wl.LearningKey(),
		SHA256: strings.Repeat("d", 64),
		Egress: []cagepolicy.EgressAllow{{IP: "127.0.0.1", Port: portA, Proto: "tcp"}, {IP: "127.0.0.1", Port: portC, Proto: "tcp"}},
		Listen: []cagepolicy.ListenAllow{{Proto: "tcp", Port: tcpAllowed}, {Proto: "udp", Port: udpAllowed}, {Proto: "tcp", Port: tcpPeer, PeerClass: "lan"}}}
	pol.Hash = pol.ComputeHash()

	rawBoot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	bootID := strings.TrimSpace(string(rawBoot))
	openArmer := func() (*cagearm.Armer, func()) {
		backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, cgRoot+"/xhelix.slice")
		if name != "ebpf-cgroup-connect" {
			fatal("backend", fmt.Errorf("selected %q (is /usr/lib/xhelix/xhelix-egressguard.o installed?)", name))
		}
		guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
		if r, ok := backend.(interface{ Reconcile() error }); ok {
			if err := r.Reconcile(); err != nil {
				fatal("reconcile kernel custody", err)
			}
		}
		inst, ok := guard.(cagearm.Installer)
		if !ok {
			fatal("guard", errors.New("not an installer"))
		}
		return &cagearm.Armer{Dir: cagearm.DefaultDir, CgroupFS: cgRoot, Registry: func() *cageworkload.Registry { return reg },
				Policies: fixedPolicy{pol}, Guard: inst, BootID: func() string { return bootID },
				StartSlice: func(unit string) error { _, err := run("systemctl", "start", "--", unit); return err }},
			func() { _ = guard.Close() }
	}
	if phase2 {
		// On a fresh boot /sys/fs/cgroup/xhelix.slice does not exist until a cage slice
		// is started, and the backend refuses to select without its dedicated root.
		// Nothing in the package creates it (found by this fixture, reported): start
		// the slice before opening the backend, as an operator-provided xhelix.slice
		// unit would.
		note("fresh boot: starting the cage slice so the dedicated cgroup root exists before the backend opens")
		if out, err := run("systemctl", "start", wl.SliceUnit()); err != nil {
			fatal("start slice: "+out, err)
		}
	}
	armer, closeGuard := openArmer()

	startApp := func(loop bool) map[string]string {
		setEnv(loop)
		_ = os.Remove(workDir + "/bind.out")
		_ = os.Remove(workDir + "/stop")
		_ = os.Remove(workDir + "/conn.log")
		if out, err := run("systemctl", "start", "xegx.service"); err != nil {
			fatal("start xegx.service: "+out, err)
		}
		if !waitFile(workDir+"/bind.out", 10*time.Second) {
			st, _ := run("systemctl", "status", "xegx.service", "--no-pager", "-l")
			fatal("the service wrote no bind.out", errors.New(st))
		}
		return readKV(workDir + "/bind.out")
	}
	stopApp := func() {
		_ = os.WriteFile(workDir+"/stop", nil, 0o644)
		_, _ = run("systemctl", "stop", "xegx.service")
		_ = os.Remove(workDir + "/stop")
	}

	if phase2 {
		afterReboot(armer, closeGuard, wl, startApp, stopApp)
		return
	}

	// ---- baseline: not armed, the app can bind anything and dial anything ----
	res := startApp(false)
	check("egx_baseline_uncaged_app_binds_forbidden_port", res[fmt.Sprintf("tcp:%d", tcpDenied)] == "ok" && res[fmt.Sprintf("udp:%d", udpDenied)] == "ok" && res[fmt.Sprintf("dial:%d", portZ)] == "ok",
		fmt.Sprintf("%v", res))
	stopApp()

	// ---- arm ----
	accZ0 := accepts[portZ].Load() // the uncaged baseline above legitimately reached Z once
	rec, err := armer.Arm(wl.Name, "")
	wantPorts := []egressguard.InboundPort{{Protocol: 6, Port: tcpAllowed}, {Protocol: 17, Port: udpAllowed}}
	okRec := err == nil && rec.Version == 2 && rec.Receipt.Inbound != nil && rec.Entries == 2 && rec.InboundPeerScopedNotEnforced == 1
	if okRec {
		got := rec.Receipt.Inbound.Ports
		okRec = len(got) == 2 && got[0] == wantPorts[0] && got[1] == wantPorts[1]
	}
	check("egx_arm_records_inbound_entries_in_receipt", okRec, fmt.Sprintf("err=%v rec=%+v", err, rec))
	check("egx_verify_armed_with_inbound", armer.Verify(wl.Name).State == cagearm.StateArmed, fmt.Sprintf("%+v", armer.Verify(wl.Name)))

	// ================= (a) inbound =================
	res = startApp(true)
	k := func(f string, a ...any) string { return res[fmt.Sprintf(f, a...)] }
	check("egx_a1_allowed_tcp_port_binds", k("tcp:%d", tcpAllowed) == "ok", k("tcp:%d", tcpAllowed))
	check("egx_a2_forbidden_tcp_port_is_EPERM", k("tcp:%d", tcpDenied) == "EPERM", k("tcp:%d", tcpDenied))
	check("egx_a3_allowed_udp_port_binds", k("udp:%d", udpAllowed) == "ok", k("udp:%d", udpAllowed))
	check("egx_a4_forbidden_udp_port_is_EPERM", k("udp:%d", udpDenied) == "EPERM", k("udp:%d", udpDenied))
	check("egx_a5_peer_scoped_entry_is_not_widened_to_a_port_allow", k("tcp:%d", tcpPeer) == "EPERM", k("tcp:%d", tcpPeer))
	check("egx_a6_tcp_ephemeral_listener_is_EPERM", k("tcp:0") == "EPERM", k("tcp:0"))
	note("udp bind(0) (client sockets) result=%s (allowed by design)", k("udp:0"))
	check("egx_a7_udp_port0_client_bind_allowed", k("udp:0") == "ok", k("udp:0"))
	if v6 {
		check("egx_a8_bind6_allowed_port_ok", k("tcp6:%d", tcpAllowed) == "ok", k("tcp6:%d", tcpAllowed))
		check("egx_a9_bind6_forbidden_port_EPERM", k("tcp6:%d", tcpDenied) == "EPERM", k("tcp6:%d", tcpDenied))
	}
	check("egx_a10_child_process_covered", res["child:tcp:"+strconv.Itoa(tcpDenied)] == "EPERM" && res["child:udp:"+strconv.Itoa(udpDenied)] == "EPERM", fmt.Sprintf("child=%v", filterPrefix(res, "child:")))
	check("egx_a11_outbound_unaffected_by_inbound_policy", k("dial:%d", portA) == "ok" && k("dial:%d", portC) == "ok" && k("dial:%d", portB) == "denied" && k("dial:%d", portZ) == "denied",
		fmt.Sprintf("dial=%v", filterPrefix(res, "dial:")))
	check("egx_a12_service_really_runs_in_the_cage_slice", strings.HasPrefix(res["cgroup"], wl.SlicePath()+"/"), res["cgroup"])
	// The allowed listener really serves: connect from the (uncaged) driver.
	c, derr := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(tcpAllowed), 2*time.Second)
	served := ""
	if derr == nil {
		buf := make([]byte, 16)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c.Read(buf)
		served = strings.TrimSpace(string(buf[:n]))
		c.Close()
	}
	check("egx_a13_allowed_listener_serves_an_inbound_client", served == "hello", fmt.Sprintf("err=%v read=%q", derr, served))

	// ================= (b) atomic replacement under a running loop =================
	var swaps []swap
	upd := cagearm.NewAllowUpdater(armer)
	set1 := []egressguard.Endpoint{ep(portA), ep(portC)}
	set2 := []egressguard.Endpoint{ep(portB), ep(portC)}
	replace := func(set int) error {
		eps := set1
		if set == 2 {
			eps = set2
		}
		t0 := time.Now().UnixNano()
		err := upd.ReplaceAllows(wl.Name, eps)
		swaps = append(swaps, swap{t0, time.Now().UnixNano(), set})
		return err
	}
	time.Sleep(600 * time.Millisecond) // stable phase on set 1
	var rerr error
	for _, set := range []int{2, 1, 2, 1, 2} {
		if err := replace(set); err != nil && rerr == nil {
			rerr = err
		}
		time.Sleep(500 * time.Millisecond)
	}
	slowSwaps := len(swaps)
	for i := 0; i < 20 && rerr == nil; i++ { // rapid phase: back to back
		set := 1 + i%2
		if i == 19 {
			set = 2 // end on set 2
		}
		if err := replace(set); err != nil {
			rerr = err
		}
	}
	time.Sleep(500 * time.Millisecond)
	// An invalid replacement must leave the current set (set 2) in force.
	badErr := upd.ReplaceAllows(wl.Name, []egressguard.Endpoint{ep(portA), ep(portA)})
	time.Sleep(300 * time.Millisecond)
	_ = os.WriteFile(workDir+"/stop", nil, 0o644)
	if !waitFile(workDir+"/conn.log", 15*time.Second) {
		fatal("connection loop produced no log", errors.New("timeout"))
	}
	analyse(workDir+"/conn.log", swaps, slowSwaps, rerr, badErr, accepts[portZ].Load()-accZ0, armer.Verify(wl.Name))
	stopApp()

	// ================= (c) daemon restart =================
	closeGuard()
	armer, closeGuard = openArmer()
	st := armer.Verify(wl.Name)
	check("egx_c1_after_daemon_restart_verify_armed_with_replaced_set_and_inbound", st.State == cagearm.StateArmed && st.Record != nil && st.Record.Receipt.Inbound != nil && st.Record.Entries == 2, fmt.Sprintf("state=%s reason=%q", st.State, st.Reason))
	res = startApp(false)
	check("egx_c2_inbound_still_enforced_after_restart", k("tcp:%d", tcpAllowed) == "ok" && k("tcp:%d", tcpDenied) == "EPERM" && k("udp:%d", udpDenied) == "EPERM" && res["child:tcp:"+strconv.Itoa(tcpDenied)] == "EPERM",
		fmt.Sprintf("%v", res))
	check("egx_c3_replaced_egress_set_still_enforced_after_restart", k("dial:%d", portB) == "ok" && k("dial:%d", portC) == "ok" && k("dial:%d", portA) == "denied" && k("dial:%d", portZ) == "denied",
		fmt.Sprintf("dial=%v (set 2 = B,C is the replaced set)", filterPrefix(res, "dial:")))
	stopApp()

	// The cage stays armed (receipt on disk, kernel pins): the VM is rebooted next
	// and this binary is run again as `afterreboot`.
	fmt.Println("EGX_PHASE1_DONE armed cage left in place; reboot the VM, then run the fixture with the argument afterreboot")
	closeGuard()
	finish()
}

// afterReboot is phase 2, run in a fresh boot: the kernel cage is gone, the
// receipt is not. Reconcile must re-arm it (creating the slice) with the
// inbound policy; disarm must lift both.
func afterReboot(armer *cagearm.Armer, closeGuard func(), wl cageworkload.Workload, startApp func(bool) map[string]string, stopApp func()) {
	st := armer.Verify(wl.Name)
	check("egx_d1_after_reboot_before_rearm_gate_refuses", st.State == cagearm.StateBroken && st.Record != nil && strings.Contains(st.Reason, "earlier boot"), fmt.Sprintf("state=%s reason=%q", st.State, st.Reason))
	old := st.Record
	out := armer.Reconcile()
	rearmed := len(out) == 1 && out[0].State == cagearm.StateArmed && out[0].Record != nil && out[0].Record.BootID != old.BootID && out[0].Record.Receipt.Inbound != nil
	check("egx_d2_reconcile_rearms_with_inbound", rearmed, fmt.Sprintf("%+v", out))
	res := startApp(false)
	k := func(f string, a ...any) string { return res[fmt.Sprintf(f, a...)] }
	check("egx_d3_inbound_enforced_after_reconcile", k("tcp:%d", tcpAllowed) == "ok" && k("tcp:%d", tcpDenied) == "EPERM" && k("udp:%d", udpDenied) == "EPERM" && res["child:tcp:"+strconv.Itoa(tcpDenied)] == "EPERM", fmt.Sprintf("%v", res))
	check("egx_d4_reconcile_restores_the_signed_policy_egress_set", k("dial:%d", portA) == "ok" && k("dial:%d", portB) == "denied" && k("dial:%d", portC) == "ok" && k("dial:%d", portZ) == "denied", fmt.Sprintf("dial=%v (the replaced set of phase 1 is NOT carried over a reboot)", filterPrefix(res, "dial:")))
	stopApp()
	derr := armer.Disarm(wl.Name)
	res = startApp(false)
	check("egx_e1_disarm_lifts_inbound_and_egress", derr == nil && k("tcp:%d", tcpDenied) == "ok" && k("dial:%d", portZ) == "ok", fmt.Sprintf("disarm=%v %v", derr, res))
	stopApp()
	closeGuard()
	finish()
}

func filterPrefix(m map[string]string, p string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if strings.HasPrefix(k, p) {
			out[k] = v
		}
	}
	return out
}

type swap struct {
	t0, t1 int64
	set    int
}

type ent struct {
	ts   int64
	port int
	res  byte
}

func analyse(path string, swaps []swap, slow int, rerr, badErr error, zAccepts int64, st cagearm.Status) {
	data, err := os.ReadFile(path)
	if err != nil {
		fatal("read conn.log", err)
	}
	var log []ent
	for _, l := range strings.Split(string(data), "\n") {
		var e ent
		var r string
		if n, _ := fmt.Sscanf(l, "%d %d %s", &e.ts, &e.port, &r); n == 3 {
			e.res = r[0]
			log = append(log, e)
		}
	}
	const margin = int64(20 * time.Millisecond)
	inWindow := func(ts int64) bool {
		for _, s := range swaps {
			if ts >= s.t0-margin && ts <= s.t1+margin {
				return true
			}
		}
		return false
	}
	setAt := func(ts int64) int {
		cur := 1
		for _, s := range swaps {
			if s.t1+margin < ts {
				cur = s.set
			}
		}
		return cur
	}
	var zOK, cBad, other, stableBad, stable, inTransition, aOKinWin, aDenInWin int
	for _, e := range log {
		if e.res == 'e' {
			other++
		}
		if e.port == portZ && e.res == 'o' {
			zOK++
		}
		if e.port == portC && e.res != 'o' {
			cBad++
		}
		if inWindow(e.ts) {
			inTransition++
			if e.port == portA {
				if e.res == 'o' {
					aOKinWin++
				} else {
					aDenInWin++
				}
			}
			continue
		}
		stable++
		set := setAt(e.ts)
		switch e.port {
		case portA:
			if (e.res == 'o') != (set == 1) {
				stableBad++
			}
		case portB:
			if (e.res == 'o') != (set == 2) {
				stableBad++
			}
		}
	}
	note("connection log: %d attempts, %d in swap windows (%d slow swaps + %d rapid), %d stable; A ok/denied inside windows=%d/%d", len(log), inTransition, slow, len(swaps)-slow, stable, aOKinWin, aDenInWin)
	check("egx_b1_all_swaps_succeeded", rerr == nil && len(swaps) == slow+20, fmt.Sprintf("swaps=%d err=%v", len(swaps), rerr))
	check("egx_b2_loop_ran_through_the_swaps", len(log) > 2000 && inTransition > 100 && stable > 1000, fmt.Sprintf("attempts=%d transition=%d stable=%d", len(log), inTransition, stable))
	check("egx_b3_set_A_stops_set_B_starts_in_every_stable_segment", stableBad == 0, fmt.Sprintf("violations=%d of %d stable attempts", stableBad, stable))
	check("egx_b4_never_allowed_endpoint_never_succeeds_at_any_instant", zOK == 0 && zAccepts == 0, fmt.Sprintf("client-side successes=%d server-side accepts at the never-allowed listener=%d", zOK, zAccepts))
	check("egx_b5_endpoint_in_both_sets_never_denied", cBad == 0, fmt.Sprintf("denied/failed attempts of the common endpoint=%d of %d", cBad, countPort(log, portC)))
	check("egx_b6_no_other_error_kind_seen", other == 0, fmt.Sprintf("errors=%d", other))
	check("egx_b7_invalid_replacement_rejected_and_old_set_kept", badErr != nil && st.State == cagearm.StateArmed, fmt.Sprintf("err=%v state=%s", badErr, st.State))
	// the old set after the last (invalid) replacement is still set 2
	last := log[len(log)-1].ts
	var lateA, lateB int
	for _, e := range log {
		if e.ts > last-int64(300*time.Millisecond) && e.ts < last {
			if e.port == portA && e.res == 'o' {
				lateA++
			}
			if e.port == portB && e.res != 'o' {
				lateB++
			}
		}
	}
	check("egx_b8_set_unchanged_by_the_rejected_replacement", lateA == 0 && lateB == 0, fmt.Sprintf("A ok=%d B not ok=%d in the final 300ms", lateA, lateB))
}

func countPort(log []ent, p int) int {
	n := 0
	for _, e := range log {
		if e.port == p {
			n++
		}
	}
	return n
}

// parseShown extracts the "--- <path>" blocks of `xhelixctl cage workload show`
// that precede the optional-sandboxing section. A block ends at a blank line.
func parseShown(out string) map[string]string {
	files := map[string]string{}
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		if strings.HasPrefix(lines[i], "Optional sandboxing") {
			break
		}
		if !strings.HasPrefix(lines[i], "--- /") {
			continue
		}
		path := strings.TrimPrefix(lines[i], "--- ")
		var body []string
		for i++; i < len(lines) && lines[i] != ""; i++ {
			body = append(body, lines[i])
		}
		files[path] = strings.Join(body, "\n") + "\n"
	}
	return files
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "/"
}
