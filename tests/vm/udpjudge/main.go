//go:build linux && xhelix_vm

// udpjudge measures what the REAL kernel cage does with UDP datagrams that
// are not connects (unconnected sendto of a client, replies of a bound UDP
// server) and compares it with the shadow gate's verdict for the same
// operations (final review 2026-12-27, UDPJUDGE). Same two-phase method as
// tests/vm/kgate: phase 1 cage unarmed (production sensor events go through the
// real pipeline, Convert and Eval), phase 2 cage armed through the production
// path (the kernel errno). Run only through tests/vm/udpjudge/scripts/run.sh
// on a disposable VM as a child of systemd.
package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/shadowgate"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

const (
	workload   = "udpjudge"
	slicePath  = "/sys/fs/cgroup/xhelix.slice/xhelix-udpjudge.slice"
	policyPath = "/var/lib/xhelix/vm-policies/udpjudge.json"
	ctlSock    = "/run/udpjudge/ctl"

	pSrv      = 41201 // caged UDP server (udp listen entry)
	pCliDeny  = 41301 // outside client the policy does NOT list
	pCliAllow = 41302 // outside client listed as udp egress
	pResolver = 41303 // resolver listed as udp egress
	pUnlisted = 41304 // not listed at all
	pTCPOnly  = 41310 // listed for TCP only
)

type op struct {
	ID, Desc string
	Cmd      string // probe command line
	Client   int    // for srv ops: the outside client's port
	Target   string // display
}

var matrix = []op{
	{ID: "r1", Desc: "bound server replies to a client NOT in the allow set", Cmd: "srv", Client: pCliDeny, Target: "udp 127.0.0.1:41301 (reply)"},
	{ID: "r2", Desc: "bound server replies to a client IN the allow set", Cmd: "srv", Client: pCliAllow, Target: "udp 127.0.0.1:41302 (reply)"},
	{ID: "d1", Desc: "DNS-client shape: 5 unconnected sendto to the listed resolver", Cmd: "send 127.0.0.1 " + strconv.Itoa(pResolver) + " 5", Target: "udp 127.0.0.1:41303"},
	{ID: "d2", Desc: "unconnected sendto to a destination the policy does not list", Cmd: "send 127.0.0.1 " + strconv.Itoa(pUnlisted) + " 1", Target: "udp 127.0.0.1:41304"},
	{ID: "d3", Desc: "unconnected sendto to a port only TCP allows", Cmd: "send 127.0.0.1 " + strconv.Itoa(pTCPOnly) + " 1", Target: "udp 127.0.0.1:41310"},
}

func buildPolicy() cagepolicy.Policy {
	ea := func(ip string, port int, proto string) cagepolicy.EgressAllow {
		return cagepolicy.EgressAllow{IP: ip, Port: uint16(port), Proto: proto, Basis: []cagepolicy.Basis{}}
	}
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1,
		Unit: "workload:" + workload, SHA256: strings.Repeat("e", 64),
		Egress: []cagepolicy.EgressAllow{
			ea("127.0.0.1", pCliAllow, "udp"), ea("127.0.0.1", pResolver, "udp"), ea("127.0.0.1", pTCPOnly, "tcp"),
		},
		Exec:   []cagepolicy.ExecAllow{},
		Listen: []cagepolicy.ListenAllow{{Proto: "udp", Port: pSrv, Basis: []cagepolicy.Basis{}}},
		Files:  []cagepolicy.FileAllow{}, Records: []cagepolicy.RecordAllow{},
	}
	p.Hash = p.ComputeHash()
	return p
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		runProbe()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_UDPJUDGE") == "" {
		fmt.Println("REFUSED: udpjudge requires a systemd parent and XHELIX_DISPOSABLE_UDPJUDGE")
		os.Exit(125)
	}
	pol := buildPolicy()
	raw, err := pol.Encode()
	if err != nil {
		fatal("encode", err)
	}
	if err := os.WriteFile(policyPath, raw, 0o644); err != nil {
		fatal("write policy", err)
	}
	ev, err := shadowgate.NewEvaluator(pol)
	if err != nil {
		fatal("NewEvaluator", err)
	}
	fmt.Printf("UDPJUDGE policy hash=%s egress=%d CannotShadow=%q\n", pol.Hash[:12], len(pol.Egress), ev.CannotShadow)

	// outside peers: resolver, unlisted and tcp-only sinks (all echo)
	var closers []func()
	for _, p := range []int{pResolver, pUnlisted, pTCPOnly} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(p))
		if err != nil {
			fatal("listen", err)
		}
		closers = append(closers, func() { pc.Close() })
		go func(pc net.PacketConn) {
			b := make([]byte, 512)
			for {
				n, a, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(b[:n], a)
			}
		}(pc)
	}
	defer func() {
		for _, c := range closers {
			c()
		}
	}()

	col := &collector{}
	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ScopeRefresh: 300 * time.Millisecond, RingbufSizeMB: 4,
		ScopeSlices: func() []string { return []string{slicePath} }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan model.Event, 4096)
	if err := sensor.Start(ctx, out); err != nil {
		fatal("sensor start", err)
	}
	go func() {
		for e := range out {
			col.add(e)
		}
	}()
	time.Sleep(1500 * time.Millisecond)

	sink := &obsSink{}
	pipe := &pipeline.Pipeline{ConnTable: connstate.New(0), UnitShadow: sink}
	observe := func(e *model.Event) baseline.UnitObservation {
		sink.have = false
		pipe.Handle(ctx, *e)
		if sink.have {
			return sink.obs
		}
		return baseline.UnitObservation{}
	}

	var probe net.Conn
	var rd *bufio.Reader
	dial := func() {
		var err error
		probe, err = net.Dial("unix", ctlSock)
		if err != nil {
			fatal("dial probe", err)
		}
		rd = bufio.NewReader(probe)
	}
	dial()
	run := func(o op) (string, string, []model.Event) {
		mark := col.len()
		fmt.Fprintln(probe, o.Cmd)
		reply := ""
		if o.Cmd == "srv" {
			// the probe answers "ready" once bound; an outside client then
			// sends one datagram and the probe replies to it.
			if l, err := rd.ReadString('\n'); err != nil || strings.TrimSpace(l) != "ready" {
				fatal("srv ready", fmt.Errorf("%q %v", l, err))
			}
			cc, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(o.Client))
			if err != nil {
				fatal("client bind", err)
			}
			_, _ = cc.WriteTo([]byte("q"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: pSrv})
			_ = cc.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			b := make([]byte, 16)
			if n, _, err := cc.ReadFrom(b); err == nil {
				reply = fmt.Sprintf("client-received-%dB", n)
			} else {
				reply = "client-received-nothing"
			}
			cc.Close()
		}
		line, err := rd.ReadString('\n')
		if err != nil {
			fatal("probe read", err)
		}
		time.Sleep(600 * time.Millisecond)
		return strings.TrimSpace(line), reply, col.since(mark)
	}

	rows := make([]row, len(matrix))
	for i, o := range matrix {
		errno, reply, evs := run(o)
		rows[i] = row{op: o, phase1: errno, p1reply: reply}
		var vs []shadowgate.Verdict
		gap := false
		for _, e := range evs {
			e := e
			uo := observe(&e)
			obs, ok := shadowgate.Convert(&e, &uo)
			if !ok {
				if d, g := shadowgate.UDPGapDest(&e, &uo); g {
					gap = true
					rows[i].events = append(rows[i].events, "gap(udp-bytes "+d+")")
					continue
				}
				k := e.Tags["kind"]
				if k == "net_bytes" {
					k += ":dir=" + e.Tags["dir"] + ",proto=" + e.Tags["protocol"] + ",unconn=" + e.Tags["udp_unconnected"] +
						",bound=" + e.Tags["udp_bound"] + ",known=" + strconv.FormatBool(uo.FlowKnown) + ",inbound=" + strconv.FormatBool(uo.FlowInbound) +
						",dst=" + e.Tags["dst_ip"] + ":" + e.Tags["dst_port"]
				}
				rows[i].events = append(rows[i].events, "skip("+k+")")
				continue
			}
			v := ev.Eval(obs)
			vs = append(vs, v)
			rows[i].events = append(rows[i].events, fmt.Sprintf("%s/%s:%d/p%d->%s", obs.Kind, obs.Addr, obs.Port, obs.Proto, resultName(v.Result)))
		}
		rows[i].shadow = fold(vs, gap)
	}

	probe.Close()
	fmt.Println("UDPJUDGE arming the cage (stop unit, xhelixctl cage add, start unit):")
	sh("systemctl", "stop", "udpjudge.service")
	if !sh("xhelixctl", "cage", "add", workload) {
		fatal("cage add", fmt.Errorf("see output above"))
	}
	sh("systemctl", "start", "udpjudge.service")
	time.Sleep(2 * time.Second)
	dial()
	sh("xhelixctl", "cage", "verify", workload)
	for i, o := range matrix {
		errno, reply, _ := run(o)
		rows[i].kernel, rows[i].p2reply = errno, reply
		rows[i].class = classify(rows[i].shadow, kernelVerdict(errno))
	}
	sh("xhelixctl", "cage", "status")

	fmt.Println("\nUDPJUDGE_TABLE id | operation [target] | probe errno unarmed (client saw) | probe errno armed (client saw) | kernel | shadow | class | shadow observations (unarmed run)")
	dis := 0
	for _, r := range rows {
		fmt.Printf("UDPJUDGE_ROW %s | %s [%s] | %s (%s) | %s (%s) | %s | %s | %s | %s\n", r.op.ID, r.op.Desc, r.op.Target, r.phase1, r.p1reply,
			r.kernel, r.p2reply, kernelVerdict(r.kernel), r.shadow, r.class, strings.Join(r.events, " "))
		if r.class != "agree" {
			dis++
		}
	}
	fmt.Printf("UDPJUDGE_SUMMARY ops=%d disagreements=%d\n", len(rows), dis)

	fmt.Println("UDPJUDGE disarming (the slice must be empty again):")
	probe.Close()
	sh("systemctl", "stop", "udpjudge.service")
	sh("xhelixctl", "cage", "remove", workload)
	sh("systemctl", "start", "udpjudge.service")
}

type row struct {
	op                      op
	events                  []string
	shadow, kernel, phase1  string
	p1reply, p2reply, class string
}

func kernelVerdict(errno string) string {
	if strings.Contains(errno, "EPERM") || strings.Contains(errno, "EACCES") {
		return "DENY"
	}
	return "ALLOW"
}

func fold(vs []shadowgate.Verdict, gap bool) string {
	if len(vs) == 0 {
		if gap {
			return "NAMED_GAP"
		}
		return "SILENT"
	}
	allow, unattr := false, false
	for _, v := range vs {
		switch v.Result {
		case shadowgate.WouldBlock, shadowgate.ExpectedBlock:
			return "DENY"
		case shadowgate.Allowed:
			allow = true
		default:
			unattr = true
		}
	}
	if allow {
		return "ALLOW"
	}
	if unattr {
		return "UNATTRIBUTED"
	}
	return "SILENT"
}

func classify(shadow, kernel string) string {
	if shadow == kernel {
		return "agree"
	}
	return shadow + " vs kernel " + kernel
}

func resultName(r shadowgate.Result) string {
	switch r {
	case shadowgate.Allowed:
		return "Allowed"
	case shadowgate.AllowedAmbiguousProto:
		return "AllowedAmbiguousProto"
	case shadowgate.ExpectedBlock:
		return "ExpectedBlock"
	case shadowgate.WouldBlock:
		return "WouldBlock"
	}
	return "Unattributed"
}

func fatal(msg string, err error) {
	fmt.Printf("UDPJUDGE_FATAL %s: %v\n", msg, err)
	os.Exit(1)
}

func sh(name string, args ...string) bool {
	b, err := exec.Command(name, args...).CombinedOutput()
	fmt.Printf("$ %s %s\n%s", name, strings.Join(args, " "), b)
	if err != nil {
		fmt.Println("  exit:", err)
		return false
	}
	return true
}

type obsSink struct {
	obs  baseline.UnitObservation
	have bool
}

func (s *obsSink) ObserveUnitEvent(_ model.Event, o baseline.UnitObservation) {
	s.obs, s.have = o, true
}

type collector struct {
	mu sync.Mutex
	ev []model.Event
}

func (c *collector) add(e model.Event) {
	if e.Sensor != "ebpf.net" {
		return
	}
	c.mu.Lock()
	c.ev = append(c.ev, e)
	c.mu.Unlock()
}
func (c *collector) len() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.ev) }
func (c *collector) since(i int) []model.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]model.Event(nil), c.ev[i:]...)
}

// ---- the caged probe ----

func runProbe() {
	_ = os.Remove(ctlSock)
	l, err := net.Listen("unix", ctlSock)
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe listen:", err)
		os.Exit(1)
	}
	_ = os.Chmod(ctlSock, 0o666)
	for {
		c, err := l.Accept()
		if err != nil {
			os.Exit(1)
		}
		go func(c net.Conn) {
			defer c.Close()
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				f := strings.Fields(sc.Text())
				switch {
				case len(f) == 1 && f[0] == "srv":
					fmt.Fprintln(c, srv(c))
				case len(f) == 4 && f[0] == "send":
					port, _ := strconv.Atoi(f[2])
					n, _ := strconv.Atoi(f[3])
					fmt.Fprintln(c, send(f[1], port, n))
				default:
					fmt.Fprintln(c, "unknown-op")
				}
			}
		}(c)
	}
}

func errName(err error) string {
	if err == nil {
		return "ok"
	}
	if en, ok := err.(unix.Errno); ok {
		switch en {
		case unix.EPERM:
			return "EPERM"
		case unix.EACCES:
			return "EACCES"
		}
		return "errno-" + en.Error()
	}
	return "err-" + err.Error()
}

// srv binds the UDP server socket, tells the harness, receives one datagram
// and replies to its source with sendto. It returns the errno of the reply.
func srv(c net.Conn) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return errName(err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: pSrv, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return "bind:" + errName(err)
	}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	fmt.Fprintln(c, "ready")
	b := make([]byte, 64)
	_, from, err := unix.Recvfrom(fd, b, 0)
	if err != nil {
		return "recv:" + errName(err)
	}
	return errName(unix.Sendto(fd, []byte("r"), 0, from))
}

// send performs n unconnected sendto to ip:port on one fresh socket and
// returns the first errno that is not ok.
func send(ip string, port, n int) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return errName(err)
	}
	defer unix.Close(fd)
	var a [4]byte
	copy(a[:], net.ParseIP(ip).To4())
	for i := 0; i < n; i++ {
		if err := unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Port: port, Addr: a}); err != nil {
			return errName(err)
		}
	}
	return "ok"
}
