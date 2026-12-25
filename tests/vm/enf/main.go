//go:build linux && xhelix_vm

// Guest-only proof fixture for INBOUND PEER FILTERING of the workload cage
// (egressguard xh_peer_ingress, cgroup_skb/ingress). Run as a child of
// systemd with XHELIX_DISPOSABLE_ENF=1:
//
//	sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_ENF=1 /tmp/vm-enf
//
// It needs /usr/lib/xhelix/xhelix-egressguard.o built from this tree, and
// root. It creates its own dedicated cgroup root (/sys/fs/cgroup/xh-enf.slice)
// and four extra addresses on lo; both are removed at the end. Every check is
// printed; a denied connection is a SYN that is silently dropped (timeout),
// distinguished here from a refused one.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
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
	fmt.Printf("ENF_CHECK %s=%s %s\n", name, state, detail)
}

func fatal(msg string, err error) {
	fmt.Printf("ENF_FATAL %s: %v\n", msg, err)
	fmt.Println("XHELIX_VM_ENF_RESULT=FAIL")
	os.Exit(1)
}

func sh(args ...string) string {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)) + " err=" + err.Error()
	}
	return strings.TrimSpace(string(out))
}

// listenerChild: enter the cgroup, listen dual-stack on the ports, answer "hi".
func listenerChild() {
	if cg := os.Getenv("ENF_ENTER"); cg != "" {
		if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o200); err != nil {
			fmt.Println("CHILD enter_error", err)
			os.Exit(3)
		}
	}
	// Explicit tcp4 + tcp6 sockets: Go's dual-stack probe binds port 0, which the
	// cage refuses for TCP, and would silently fall back to IPv4 only.
	for _, p := range strings.Split(os.Getenv("ENF_PORTS"), ",") {
		for _, nw := range []string{"tcp4", "tcp6"} {
			l, err := net.Listen(nw, ":"+p)
			if err != nil {
				fmt.Printf("CHILD listen %s %s: %v\n", nw, p, err)
				os.Exit(4)
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Write([]byte("hi"))
					c.Close()
				}
			}()
		}
	}
	fmt.Println("READY")
	select {}
}

// dial: "ok", "timeout" (SYN dropped), "refused", or "err:...".
func dial(src, dst string, port int) string {
	d := net.Dialer{Timeout: 700 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", net.JoinHostPort(dst, strconv.Itoa(port)))
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "timeout"
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "refused"
		}
		return "err:" + err.Error()
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 2)
	if n, _ := c.Read(b); n == 2 {
		return "ok"
	}
	return "noread"
}

func cgroupID(path string) uint64 {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		fatal("stat "+path, err)
	}
	return st.Ino
}

func startListener(enter string, ports []int) *exec.Cmd {
	ps := make([]string, len(ports))
	for i, p := range ports {
		ps[i] = strconv.Itoa(p)
	}
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), "ENF_CHILD=listener", "ENF_ENTER="+enter, "ENF_PORTS="+strings.Join(ps, ","))
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		fatal("start listener", err)
	}
	buf := make([]byte, 64)
	n, _ := out.Read(buf)
	if !strings.Contains(string(buf[:n]), "READY") {
		fatal("listener not ready", errors.New(string(buf[:n])))
	}
	return c
}

func rmdirRetry(p string) error {
	var err error
	for i := 0; i < 300; i++ {
		if err = unix.Rmdir(p); err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}

type src struct{ class, src, dst string }

var sources = []src{
	{"loopback", "127.0.0.1", "127.0.0.1"},
	{"private", "10.77.0.5", "10.77.0.9"},
	{"public", "203.0.113.7", "203.0.113.9"},
	{"link_local", "169.254.9.9", "169.254.9.10"},
	{"loopback6", "::1", "::1"},
	{"private6", "fd00::7", "fd00::9"},
	{"public6", "2001:db8::7", "2001:db8::9"},
}

// autoListenChild: enter the cage, then socket()+listen() WITHOUT bind(): the
// kernel autobinds an ephemeral port and runs no cgroup/bind hook.
func autoListenChild() {
	if cg := os.Getenv("ENF_ENTER"); cg != "" {
		if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o200); err != nil {
			os.Exit(3)
		}
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		os.Exit(4)
	}
	if bp := os.Getenv("ENF_BIND"); bp != "" {
		// regression: bind() of an UNLISTED port must still be EPERM
		n, _ := strconv.Atoi(bp)
		fmt.Printf("BIND %v\n", unix.Bind(fd, &unix.SockaddrInet4{Port: n}))
		os.Exit(0)
	}
	if err := unix.Listen(fd, 8); err != nil {
		fmt.Println("listen error", err)
		os.Exit(5)
	}
	sa, _ := unix.Getsockname(fd)
	fmt.Printf("PORT %d\n", sa.(*unix.SockaddrInet4).Port)
	for {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			continue
		}
		unix.Write(nfd, []byte("hi"))
		unix.Close(nfd)
	}
}

func main() {
	if os.Getenv("ENF_CHILD") == "autolisten" {
		autoListenChild()
		return
	}
	if os.Getenv("ENF_CHILD") == "listener" {
		listenerChild()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_ENF") != "1" {
		fmt.Println("REFUSED: enf fixture must be a child of systemd with XHELIX_DISPOSABLE_ENF=1")
		os.Exit(125)
	}
	// Addresses of every class on lo (removed at the end).
	addrs := [][]string{{"10.77.0.5/32", "10.77.0.9/32", "203.0.113.7/32", "203.0.113.9/32", "169.254.9.9/32", "169.254.9.10/32"},
		{"fd00::7/128", "fd00::9/128", "2001:db8::7/128", "2001:db8::9/128"}}
	for _, a := range addrs[0] {
		sh("ip", "addr", "add", a, "dev", "lo")
	}
	for _, a := range addrs[1] {
		sh("ip", "-6", "addr", "add", a, "dev", "lo", "nodad")
	}
	defer func() {
		for _, a := range addrs[0] {
			sh("ip", "addr", "del", a, "dev", "lo")
		}
		for _, a := range addrs[1] {
			sh("ip", "-6", "addr", "del", a, "dev", "lo")
		}
	}()

	const (
		pAny, pPriv, pLoPriv, pPub, pLL, pNone = 7101, 7102, 7103, 7104, 7105, 7106
	)
	allPorts := []int{pAny, pPriv, pLoPriv, pPub, pLL, pNone}

	root := "/sys/fs/cgroup/xhelix.slice"
	slice := filepath.Join(root, "xhelix-enf.slice")
	unit := filepath.Join(slice, "enf.service")
	for _, d := range []string{root, slice, unit} {
		if err := os.Mkdir(d, 0o755); err != nil && !(d == root && errors.Is(err, os.ErrExist)) {
			fatal("mkdir "+d, err)
		}
	}

	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		fatal("backend selection", errors.New(name+" (is /usr/lib/xhelix/xhelix-egressguard.o installed?)"))
	}
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	defer guard.Close()
	inst := guard.(cagearm.Installer)
	peer := guard.(cagearm.InboundPeerInstaller)
	hex64 := strings.Repeat("a", 64)

	// ---- overhead: three listeners/cages, same client loop ----
	connLoop := func(n int) time.Duration {
		t0 := time.Now()
		for i := 0; i < n; i++ {
			c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(pAny), time.Second)
			if err != nil {
				fatal("loop dial", err)
			}
			b := make([]byte, 2)
			c.Read(b)
			c.Close()
		}
		return time.Since(t0)
	}
	median := func(f func() time.Duration) time.Duration {
		r := []time.Duration{f(), f(), f()}
		sort.Slice(r, func(i, j int) bool { return r[i] < r[j] })
		return r[1]
	}
	const nLoop = 6000
	l0 := startListener("", allPorts)
	connLoop(500)
	tNone := median(func() time.Duration { return connLoop(nLoop) })
	l0.Process.Kill()
	l0.Wait()

	receipt, err := inst.InstallWorkloadPolicy("workload:enf", hex64, hex64, cgroupID(slice), nil)
	if err != nil {
		fatal("arm egress", err)
	}
	l1 := startListener(unit, allPorts)
	connLoop(500)
	tEgress := median(func() time.Duration { return connLoop(nLoop) })
	l1.Process.Kill()
	l1.Wait()
	time.Sleep(300 * time.Millisecond)

	// ---- inbound policy with peer rules ----
	var ports []egressguard.InboundPort
	for _, p := range allPorts {
		ports = append(ports, egressguard.InboundPort{Protocol: 6, Port: uint16(p)})
	}
	rules := []egressguard.InboundPeerRule{
		{Port: pAny},
		{Port: pPriv, Class: "private"},
		{Port: pLoPriv, Class: "loopback"}, {Port: pLoPriv, Class: "private"},
		{Port: pPub, Class: "public"},
		{Port: pLL, Class: "link_local"},
		// pNone: bindable but NO rule: every peer must be refused (fail closed).
	}
	withPeers, err := peer.InstallWorkloadInboundPeers(receipt, ports, rules)
	if err != nil {
		fatal("install inbound peers", err)
	}
	in := withPeers.Inbound
	check("enf_install_receipt_records_rules_and_ingress_program", in != nil && len(in.Peers) == 6 && in.PeerProgramID != 0, fmt.Sprintf("%+v", in))
	check("enf_verify_receipt_against_kernel", guard.(interface {
		VerifyWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error
	}).VerifyWorkloadPolicy(withPeers) == nil, "")
	tampered := withPeers
	cp := *in
	cp.Peers = append([]egressguard.InboundPeerRule(nil), in.Peers[:len(in.Peers)-1]...)
	tampered.Inbound = &cp
	check("enf_verify_rejects_receipt_with_a_rule_removed", guard.(interface {
		VerifyWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error
	}).VerifyWorkloadPolicy(tampered) != nil, "")

	// F1: a listener that never called bind() must not complete a handshake
	// with an outside client; a listed port keeps working.
	ac := exec.Command(os.Args[0])
	ac.Env = append(os.Environ(), "ENF_CHILD=autolisten", "ENF_ENTER="+unit)
	aout, _ := ac.StdoutPipe()
	if err := ac.Start(); err != nil {
		fatal("autolisten", err)
	}
	abuf := make([]byte, 64)
	an, _ := aout.Read(abuf)
	var autoPort int
	fmt.Sscanf(string(abuf[:an]), "PORT %d", &autoPort)
	if autoPort == 0 {
		fatal("autolisten port", errors.New(string(abuf[:an])))
	}
	bc := exec.Command(os.Args[0])
	bc.Env = append(os.Environ(), "ENF_CHILD=autolisten", "ENF_ENTER="+unit, "ENF_BIND=7199")
	bout, _ := bc.CombinedOutput()
	check("enf_regress_bind_of_unlisted_port_is_EPERM", strings.Contains(string(bout), "operation not permitted"), strings.TrimSpace(string(bout)))
	got := dial("127.0.0.1", "127.0.0.1", autoPort)
	check("enf_f1_listen_without_bind_does_not_handshake", got == "timeout", fmt.Sprintf("port=%d got=%s", autoPort, got))
	ac.Process.Kill()
	ac.Wait()
	if os.Getenv("ENF_ONLY_AUTOBIND") == "1" {
		time.Sleep(300 * time.Millisecond)
		_ = inst.RemoveWorkloadPolicy(withPeers)
		for _, d := range []string{unit, slice} {
			_ = rmdirRetry(d)
		}
		if failed > 0 {
			fmt.Printf("XHELIX_VM_ENF_RESULT=FAIL failed=%d\n", failed)
			os.Exit(1)
		}
		fmt.Println("XHELIX_VM_ENF_RESULT=PASS")
		return
	}

	l2 := startListener(unit, allPorts)
	connLoop(500)
	tPeer := median(func() time.Duration { return connLoop(nLoop) })

	// ---- the matrix ----
	allow := map[int]map[string]bool{
		pAny:    {"loopback": true, "private": true, "public": true, "link_local": true, "loopback6": true, "private6": true, "public6": true},
		pPriv:   {"private": true, "private6": true},
		pLoPriv: {"loopback": true, "private": true, "loopback6": true, "private6": true},
		pPub:    {"public": true, "public6": true},
		pLL:     {"link_local": true},
		pNone:   {},
	}
	names := map[int]string{pAny: "any", pPriv: "private", pLoPriv: "loopback+private", pPub: "public", pLL: "link_local", pNone: "no_rule"}
	type tk struct {
		ip   netip.Addr
		port uint16
	}
	deniedWant := map[tk]int{} // (peer, local port) -> attempts we expect refused
	for _, p := range allPorts {
		for _, s := range sources {
			want := "timeout"
			if allow[p][s.class] {
				want = "ok"
			}
			got := dial(s.src, s.dst, p)
			if want == "timeout" {
				deniedWant[tk{netip.MustParseAddr(s.src), uint16(p)}]++
			}
			check(fmt.Sprintf("enf_peer_%s_port_%s_from_%s", names[p], strconv.Itoa(p), s.class), got == want, fmt.Sprintf("want=%s got=%s", want, got))
		}
	}

	// ---- deny marker: counted per (peer, local port), kind peer ----
	snap, err := backend.(egressguard.DenyStatsBackend).DenyStats()
	if err != nil {
		fatal("deny stats", err)
	}
	gotDenied := map[tk]uint64{}
	var allowedPeerTuples int
	for _, t := range snap.Tuples {
		if t.Kind != egressguard.StatKindPeer {
			continue
		}
		fmt.Printf("ENF_TUPLE peer=%v local_port=%d denied=%d allowed=%d\n", t.IP, t.Port, t.Denied, t.Allowed)
		if t.Denied > 0 {
			gotDenied[tk{t.IP, t.Port}] += t.Denied
		}
		if t.Allowed > 0 {
			allowedPeerTuples++
		}
	}
	missing := 0
	for k := range deniedWant {
		if gotDenied[k] == 0 {
			missing++
			fmt.Printf("ENF_NOTE missing deny counter for %v\n", k)
		}
	}
	check("enf_every_refused_peer_has_a_deny_counter", missing == 0 && len(deniedWant) > 0, fmt.Sprintf("refused tuples=%d missing=%d", len(deniedWant), missing))
	// the counters are ATTRIBUTED to the cage: allowed tuples must not appear as denied
	falseDeny := 0
	for _, s := range sources {
		for _, p := range allPorts {
			if allow[p][s.class] && gotDenied[tk{netip.MustParseAddr(s.src), uint16(p)}] > 0 {
				falseDeny++
			}
		}
	}
	check("enf_allowed_peers_are_never_counted_as_denied", falseDeny == 0, fmt.Sprintf("false denials=%d", falseDeny))

	// ---- established connection survives; replies are not judged ----
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(pAny), time.Second)
	okEst := err == nil
	if okEst {
		b := make([]byte, 2)
		n, _ := c.Read(b)
		okEst = n == 2
		c.Close()
	}
	check("enf_allowed_connection_carries_data", okEst, "")

	l2.Process.Kill()
	l2.Wait()
	fmt.Printf("ENF_OVERHEAD connect_loop_us_per_conn no_cage=%.1f cage_egress_only=%.1f cage_egress_inbound_peer=%.1f (n=%d, median of 3)\n",
		float64(tNone.Microseconds())/nLoop, float64(tEgress.Microseconds())/nLoop, float64(tPeer.Microseconds())/nLoop, nLoop)

	// ---- remove: the whole cage (incl. peer rules and the ingress hook) goes ----
	time.Sleep(300 * time.Millisecond)
	check("enf_remove_cage_clears_inbound_and_peer_rules", inst.RemoveWorkloadPolicy(withPeers) == nil, "")
	for _, d := range []string{unit, slice} {
		_ = rmdirRetry(d)
	}
	if failed > 0 {
		fmt.Printf("XHELIX_VM_ENF_RESULT=FAIL failed=%d\n", failed)
		os.Exit(1)
	}
	fmt.Println("XHELIX_VM_ENF_RESULT=PASS")
}
