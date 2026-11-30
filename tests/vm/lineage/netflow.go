//go:build linux && xhelix_vm

// P2b-B guest regression (roadmap: network -> process attribution; connect,
// accept, bytes, close, correct direction). Runs inside run_preflight.py's
// --lineage VM against the production xhelix-progs.o and the real pipeline /
// connstate. A real server process and a real client process exchange TCP and
// UDP over IPv4 (127.0.0.1) and IPv6 (::1); each kernel event is compared with
// ground truth the processes print about their own sockets (pid, local/remote
// address, ports), and the flow-origin direction carried by every event is
// checked: the client's flows are outbound, the server's accepted/received
// flows are inbound, and nothing accepted is ever outbound. A third process
// creates its sockets BEFORE the sensor attaches, so its flows are
// pre-existing: unknown origin, never outbound.
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/flowstats"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
)

// nfEvictConns / nfEvictPipe: a SECOND pipeline with a deliberately tiny
// connstate table fed the same kernel events, used to induce row eviction
// under real traffic (see nfRunEviction).
var (
	nfEvictConns *connstate.Table
	nfEvictPipe  *pipeline.Pipeline
)

func nfInitEvictPipe() {
	nfEvictConns = connstate.New(6)
	nfEvictConns.SetPerProcessQuota(1000) // exercise the global-cap eviction path
	nfEvictPipe = &pipeline.Pipeline{ConnTable: nfEvictConns, Emit: func(model.Alert) {}}
}

// nfCloneEvent copies the tag map so a retained record is not changed by the
// pipeline's in-place dst_* -> peer_* move.
func nfCloneEvent(ev model.Event) model.Event {
	out := ev
	out.Tags = make(map[string]string, len(ev.Tags)+4)
	for k, v := range ev.Tags {
		out.Tags[k] = v
	}
	return out
}

// nfWithDecodedDst returns the handled event (flow_* stamps, peer_*) with the
// decoded dst_ip / dst_port restored from the pristine record.
func nfWithDecodedDst(handled, pristine model.Event) model.Event {
	out := nfCloneEvent(handled)
	for _, k := range []string{"dst_ip", "dst_port"} {
		if v, ok := pristine.Tags[k]; ok {
			out.Tags[k] = v
		}
	}
	return out
}

var nfFlowStats = flowstats.New(time.Minute, 5*time.Second)

// ---------------------------------------------------------------- child roles

func nfAddr(fam string) (network, host string) {
	if fam == "v6" {
		return "6", "::1"
	}
	return "4", "127.0.0.1"
}

func nfEmit(k, v string) { fmt.Printf("%s=%s\n", k, v) }

// nfServerRole: TCP listener (one accepted connection) + one UNCONNECTED UDP
// socket that answers two datagrams.
func nfServerRole() {
	fam := os.Getenv("NF_FAMILY")
	n, host := nfAddr(fam)
	ln, err := net.Listen("tcp"+n, net.JoinHostPort(host, "0"))
	if err != nil {
		nfEmit("NF_ERR", "listen: "+err.Error())
		return
	}
	// The UDP listener binds an EXPLICIT port (like a real DNS/NTP-style
	// server): bind(port 0) would be an ephemeral autobind, which the kernel
	// does not mark SOCK_BINDPORT_LOCK, and the sensor could not tell a server
	// socket from an ephemeral client socket.
	pc, err := nfFixedUDP(n, host)
	if err != nil {
		nfEmit("NF_ERR", "udp listen: "+err.Error())
		return
	}
	nfEmit("NF_TCP_LISTEN", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	nfEmit("NF_UDP_LISTEN", strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port))
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		nfEmit("NF_ERR", "accept: "+err.Error())
		return
	}
	nfEmit("NF_TCP_PEER", c.RemoteAddr().String())
	nfEmit("NF_TCP_LOCAL", c.LocalAddr().String())
	buf := make([]byte, 64)
	_, _ = io.ReadFull(c, buf[:5])
	_, _ = c.Write([]byte("goodbye"))
	_, _ = io.Copy(io.Discard, c) // until the client closes
	c.Close()
	ln.Close()
	_ = pc.SetDeadline(time.Now().Add(15 * time.Second))
	for i := 1; i <= 2; i++ {
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			nfEmit("NF_ERR", "udp read: "+err.Error())
			return
		}
		nfEmit(fmt.Sprintf("NF_UDP_PEER%d", i), from.String())
		_, _ = pc.WriteTo([]byte(fmt.Sprintf("pong%d", i)), from)
	}
	time.Sleep(300 * time.Millisecond)
	pc.Close()
	time.Sleep(300 * time.Millisecond)
	nfEmit("NF_SERVER_DONE", "1")
}

// nfFixedUDP returns a UDP socket bound to an explicit (non-zero) port.
func nfFixedUDP(n, host string) (net.PacketConn, error) {
	var last error
	for i := 0; i < 50; i++ {
		tmp, err := net.ListenPacket("udp"+n, net.JoinHostPort(host, "0"))
		if err != nil {
			return nil, err
		}
		port := tmp.LocalAddr().(*net.UDPAddr).Port
		tmp.Close()
		pc, err := net.ListenPacket("udp"+n, net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			return pc, nil
		}
		last = err
	}
	return nil, last
}

// nfClientRole: TCP client, a CONNECTED UDP exchange, an UNCONNECTED UDP exchange.
func nfClientRole() {
	fam := os.Getenv("NF_FAMILY")
	n, host := nfAddr(fam)
	tp, up := os.Getenv("NF_TCP_PORT"), os.Getenv("NF_UDP_PORT")
	c, err := net.Dial("tcp"+n, net.JoinHostPort(host, tp))
	if err != nil {
		nfEmit("NF_ERR", "dial: "+err.Error())
		return
	}
	nfEmit("NF_TCP_LOCAL", c.LocalAddr().String())
	nfEmit("NF_TCP_REMOTE", c.RemoteAddr().String())
	buf := make([]byte, 64)
	_, _ = c.Write([]byte("hello"))
	_, _ = io.ReadFull(c, buf[:7])
	c.Close()
	time.Sleep(300 * time.Millisecond)

	u, err := net.Dial("udp"+n, net.JoinHostPort(host, up))
	if err != nil {
		nfEmit("NF_ERR", "udp dial: "+err.Error())
		return
	}
	nfEmit("NF_UDPC_LOCAL", u.LocalAddr().String())
	_ = u.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = u.Write([]byte("ping1"))
	_, _ = u.Read(buf)
	u.Close()
	time.Sleep(300 * time.Millisecond)

	pc, err := net.ListenPacket("udp"+n, net.JoinHostPort(host, "0"))
	if err != nil {
		nfEmit("NF_ERR", "udp listenpacket: "+err.Error())
		return
	}
	nfEmit("NF_UDPU_LOCAL", pc.LocalAddr().String())
	dst, _ := net.ResolveUDPAddr("udp"+n, net.JoinHostPort(host, up))
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = pc.WriteTo([]byte("ping2"), dst)
	_, _, _ = pc.ReadFrom(buf)
	pc.Close()
	time.Sleep(500 * time.Millisecond)
	nfEmit("NF_CLIENT_DONE", "1")
}

// nfBidiSrvRole: a "C2 server": explicit bound UDP port that speaks FIRST to
// the client's port (given on stdin) and then reads the reply.
func nfBidiSrvRole() {
	pc, err := nfFixedUDP("4", "127.0.0.1")
	if err != nil {
		nfEmit("NF_ERR", "bidisrv: "+err.Error())
		return
	}
	nfEmit("NF_BSRV_PORT", strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port))
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() {
		return
	}
	peer, _ := strconv.Atoi(strings.TrimPrefix(in.Text(), "peer "))
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: peer}
	_, _ = pc.WriteTo([]byte("hello"), dst)
	_ = pc.SetDeadline(time.Now().Add(6 * time.Second))
	buf := make([]byte, 64)
	_, from, _ := pc.ReadFrom(buf)
	if from != nil {
		nfEmit("NF_BSRV_GOT", from.String())
	}
	time.Sleep(300 * time.Millisecond)
	pc.Close()
	time.Sleep(300 * time.Millisecond)
	nfEmit("NF_BSRV_DONE", "1")
}

// nfBidiCliRole: an EPHEMERAL-port unconnected UDP socket whose first datagram
// is a RECEIVE (the server speaks first); it then sends to that peer.
func nfBidiCliRole() {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		nfEmit("NF_ERR", "bidicli: "+err.Error())
		return
	}
	nfEmit("NF_BCLI_PORT", strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port))
	_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, 64)
	_, from, err := pc.ReadFrom(buf)
	if err != nil {
		nfEmit("NF_ERR", "bidicli read: "+err.Error())
		return
	}
	nfEmit("NF_BCLI_FROM", from.String())
	_, _ = pc.WriteTo([]byte("reply"), from)
	time.Sleep(300 * time.Millisecond)
	pc.Close()
	time.Sleep(300 * time.Millisecond)
	nfEmit("NF_BCLI_DONE", "1")
}

// nfLongRole: one long-lived TCP connection (client end in this process) that
// goes quiet, then sends a burst on stdin "burst".
func nfLongRole() {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		nfEmit("NF_ERR", "long listen: "+err.Error())
		return
	}
	acc := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); acc <- c }()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		nfEmit("NF_ERR", "long dial: "+err.Error())
		return
	}
	s := <-acc
	go io.Copy(io.Discard, s)
	_, _ = c.Write([]byte("hello"))
	nfEmit("NF_LONG_LOCAL", c.LocalAddr().String())
	nfEmit("NF_LONG_REMOTE", c.RemoteAddr().String())
	nfEmit("NF_LONG_READY", "1")
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() || in.Text() != "burst" {
		return
	}
	_, _ = c.Write(make([]byte, 2000))
	time.Sleep(500 * time.Millisecond)
	nfEmit("NF_LONG_DONE", "1")
	// Keep the connection OPEN until the controller has sampled the recovered
	// row: closing it right after DONE turned the row terminal (tier 0) and the
	// peer end's close then inserted a row that evicted it (ERRORS.md).
	if !in.Scan() || in.Text() != "close" {
		return
	}
	c.Close()
	s.Close()
}

// nfChurnRole holds many live TCP connections open (connect + accept rows) to
// pressure a tiny connstate table.
func nfChurnRole() {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		nfEmit("NF_ERR", "churn listen: "+err.Error())
		return
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	var conns []net.Conn
	for i := 0; i < 12; i++ {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			nfEmit("NF_ERR", "churn dial: "+err.Error())
			return
		}
		_, _ = c.Write([]byte("x"))
		conns = append(conns, c)
		time.Sleep(20 * time.Millisecond)
	}
	nfEmit("NF_CHURN_READY", "1")
	in := bufio.NewScanner(os.Stdin)
	in.Scan()
	for _, c := range conns {
		c.Close()
	}
	nfEmit("NF_CHURN_DONE", "1")
}

// nfPreexistRole builds a connected TCP pair per family BEFORE the sensor
// attaches (the controller starts the sensor only after NF_PRE_READY), waits
// for "go", then moves data both ways and closes both ends.
func nfPreexistRole() {
	type pair struct{ c, s net.Conn }
	var pairs []pair
	for _, fam := range []string{"v4", "v6"} {
		n, host := nfAddr(fam)
		ln, err := net.Listen("tcp"+n, net.JoinHostPort(host, "0"))
		if err != nil {
			nfEmit("NF_ERR", "pre listen: "+err.Error())
			return
		}
		type res struct {
			c   net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() { c, err := ln.Accept(); ch <- res{c, err} }()
		c, err := net.Dial("tcp"+n, ln.Addr().String())
		r := <-ch
		if err != nil || r.err != nil {
			nfEmit("NF_ERR", fmt.Sprintf("pre pair: %v %v", err, r.err))
			return
		}
		nfEmit("NF_PRE_"+strings.ToUpper(fam), fmt.Sprintf("%s|%s", c.LocalAddr(), c.RemoteAddr()))
		ln.Close()
		pairs = append(pairs, pair{c, r.c})
	}
	nfEmit("NF_PRE_READY", "1")
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() || in.Text() != "go" {
		return
	}
	buf := make([]byte, 16)
	for _, p := range pairs {
		_, _ = p.c.Write([]byte("xxx"))
		_, _ = io.ReadFull(p.s, buf[:3])
		_, _ = p.s.Write([]byte("yy"))
		_, _ = io.ReadFull(p.c, buf[:2])
		p.c.Close()
		p.s.Close()
	}
	time.Sleep(500 * time.Millisecond)
	nfEmit("NF_PRE_DONE", "1")
}

// ---------------------------------------------------------- controller side

type nfProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	mu    sync.Mutex
	kv    map[string]string
	done  chan struct{}
}

func nfStart(role string, env ...string) (*nfProc, error) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), append([]string{"XHELIX_LINEAGE_ROLE=" + role}, env...)...)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stdout
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &nfProc{cmd: cmd, stdin: stdin, kv: map[string]string{}, done: make(chan struct{})}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			fmt.Printf("NETFLOW_PROC %s pid=%d %s\n", role, cmd.Process.Pid, line)
			if k, v, ok := strings.Cut(line, "="); ok {
				p.mu.Lock()
				p.kv[k] = v
				p.mu.Unlock()
			}
		}
		close(p.done)
	}()
	return p, nil
}

func (p *nfProc) pid() int { return p.cmd.Process.Pid }

func (p *nfProc) wait(key string, d time.Duration) string {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		v, ok := p.kv[key]
		p.mu.Unlock()
		if ok {
			return v
		}
		time.Sleep(20 * time.Millisecond)
	}
	return ""
}

func (p *nfProc) get(key string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.kv[key]
}

func hostPort(s string) (string, int) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

// nfStartPreexist starts the pre-existing-socket process before the sensor is
// attached and returns once its sockets are connected.
func nfStartPreexist() *nfProc {
	p, err := nfStart("nfpre")
	if err != nil {
		fmt.Printf("NETFLOW_PRE_START_FAILED %v\n", err)
		return nil
	}
	if p.wait("NF_PRE_READY", 5*time.Second) == "" {
		fmt.Printf("NETFLOW_PRE_NOT_READY err=%s\n", p.get("NF_ERR"))
		return nil
	}
	return p
}

func ncheck(name string, ok bool, detail string, failed *bool) {
	v := "PASS"
	if !ok {
		v = "FAIL"
		*failed = true
	}
	fmt.Printf("NETFLOW_CHECK %s=%s %s\n", name, v, detail)
}

type nfSel struct {
	kind      string
	pid       int
	proto     string
	dir       string // data direction (bytes only)
	dst       string // decoded dst_ip OR peer_ip
	dport     int
	sport     int
	unconn    bool
	wantNoDst bool
	// origin, when set, only matches records already stamped with it (the
	// fixed-port UDP server creates + closes a throwaway socket on the same
	// port first; its peerless close joins no flow and is not the record wanted).
	origin string
}

// nfMatch returns the first collected ebpf.net event matching sel. The
// collector holds the sensor's own decoded record (dst_ip as decoded), plus the
// flow_* tags the pipeline stamped on it.
func nfMatch(evs []model.Event, s nfSel) (model.Event, bool) {
	for _, ev := range evs {
		t := ev.Tags
		if ev.Sensor != "ebpf.net" || t["kind"] != s.kind || int(ev.PID) != s.pid {
			continue
		}
		if s.proto != "" && t["protocol"] != s.proto {
			continue
		}
		if s.dir != "" && t["dir"] != s.dir {
			continue
		}
		if s.dst != "" && t["dst_ip"] != s.dst {
			continue
		}
		if s.origin != "" && t["flow_origin"] != s.origin {
			continue
		}
		if s.wantNoDst && t["dst_ip"] != "" {
			continue
		}
		if s.dport != 0 && t["dst_port"] != strconv.Itoa(s.dport) {
			continue
		}
		if s.sport != 0 && t["src_port"] != strconv.Itoa(s.sport) {
			continue
		}
		if s.unconn != (t["udp_unconnected"] == "true") {
			continue
		}
		return ev, true
	}
	return model.Event{}, false
}

func nfWaitMatch(col *collector, s nfSel, d time.Duration) (model.Event, bool) {
	deadline := time.Now().Add(d)
	for {
		if ev, ok := nfMatch(col.rawSnapshot(), s); ok {
			return ev, true
		}
		if time.Now().After(deadline) {
			return model.Event{}, false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// nfExpect waits for the event and checks local address + flow direction.
func nfExpect(col *collector, name string, s nfSel, local, origin, direction, basis string, failed *bool) {
	ev, ok := nfWaitMatch(col, s, 6*time.Second)
	t := ev.Tags
	// Updated for the pipeline connect dedupe: the kprobe record (the one with
	// src_port + local_ip) of a connect is withheld before the flow-origin stamping
	// stage; its local address / src_port are what is checked, and the stamps are
	// checked on every record that did go through the pipeline.
	withheld := t["connect_duplicate"] == "true"
	good := ok && (local == "" || t["local_ip"] == local) &&
		(withheld || (t["flow_origin"] == origin && t["flow_direction"] == direction && (basis == "" || t["flow_origin_basis"] == basis)))
	if s.kind == "net_bytes" && ok {
		if n, _ := strconv.Atoi(t["bytes"]); n <= 0 {
			good = false
		}
	}
	ncheck(name, good, fmt.Sprintf("seen=%v pid=%d want{%s %s:%d sport=%d local=%s} got{dst=%s:%s sport=%s local=%s origin=%s dir=%s basis=%s bytes=%s udp_unconnected=%s}",
		ok, s.pid, s.kind, s.dst, s.dport, s.sport, local, t["dst_ip"], t["dst_port"], t["src_port"], t["local_ip"], t["flow_origin"], t["flow_direction"], t["flow_origin_basis"], t["bytes"], t["udp_unconnected"]), failed)
}

func nfRunFamily(col *collector, conns *connstate.Table, fam string, failed *bool) {
	_, A := nfAddr(fam)
	srv, err := nfStart("nfserver", "NF_FAMILY="+fam)
	if err != nil {
		ncheck(fam+"_start", false, err.Error(), failed)
		return
	}
	tport, uport := srv.wait("NF_TCP_LISTEN", 5*time.Second), srv.wait("NF_UDP_LISTEN", 5*time.Second)
	if tport == "" || uport == "" {
		ncheck(fam+"_server_ready", false, "err="+srv.get("NF_ERR"), failed)
		return
	}
	cli, err := nfStart("nfclient", "NF_FAMILY="+fam, "NF_TCP_PORT="+tport, "NF_UDP_PORT="+uport)
	if err != nil {
		ncheck(fam+"_start", false, err.Error(), failed)
		return
	}
	cli.wait("NF_CLIENT_DONE", 25*time.Second)
	srv.wait("NF_SERVER_DONE", 10*time.Second)
	spid, cpid := srv.pid(), cli.pid()
	lp, _ := strconv.Atoi(tport)
	up, _ := strconv.Atoi(uport)
	_, cport := hostPort(cli.get("NF_TCP_LOCAL"))
	_, c1 := hostPort(cli.get("NF_UDPC_LOCAL"))
	_, c2 := hostPort(cli.get("NF_UDPU_LOCAL"))
	srvPeerHost, srvPeerPort := hostPort(srv.get("NF_TCP_PEER"))
	ncheck(fam+"_ground_truth", cport != 0 && c1 != 0 && c2 != 0 && srvPeerPort == cport && srvPeerHost == A,
		fmt.Sprintf("client_tcp_local_port=%d server_saw_peer=%s udp_connected_local=%d udp_unconnected_local=%d listen=%d/udp:%d", cport, srv.get("NF_TCP_PEER"), c1, c2, lp, up), failed)
	// let the pipeline drain the last records
	time.Sleep(700 * time.Millisecond)

	// ---- TCP: connect / accept / bytes / close, each with pid + direction.
	nfExpect(col, fam+"_tcp_connect_client_outbound", nfSel{kind: "net_connect", pid: cpid, dst: A, dport: lp, sport: cport}, A, "connect", "outbound", "connect_event", failed)
	nfExpect(col, fam+"_tcp_accept_server_inbound", nfSel{kind: "net_accept", pid: spid, dst: A, dport: cport, sport: lp}, A, "accept", "inbound", "accept_event", failed)
	nfExpect(col, fam+"_tcp_bytes_client_out_outbound", nfSel{kind: "net_bytes", pid: cpid, proto: "tcp", dir: "out", dst: A, dport: lp, sport: cport}, A, "connect", "outbound", "", failed)
	nfExpect(col, fam+"_tcp_bytes_client_in_outbound", nfSel{kind: "net_bytes", pid: cpid, proto: "tcp", dir: "in", dst: A, dport: lp, sport: cport}, A, "connect", "outbound", "", failed)
	nfExpect(col, fam+"_tcp_bytes_server_in_inbound", nfSel{kind: "net_bytes", pid: spid, proto: "tcp", dir: "in", dst: A, dport: cport, sport: lp}, A, "accept", "inbound", "", failed)
	nfExpect(col, fam+"_tcp_bytes_server_out_inbound", nfSel{kind: "net_bytes", pid: spid, proto: "tcp", dir: "out", dst: A, dport: cport, sport: lp}, A, "accept", "inbound", "", failed)
	// close records carry the peer + local address: the IPv4 close address
	// (previously read as 1 byte) must equal ground truth.
	nfExpect(col, fam+"_tcp_close_client_outbound", nfSel{kind: "net_close", pid: cpid, proto: "tcp", dst: A, dport: lp, sport: cport}, A, "connect", "outbound", "", failed)
	nfExpect(col, fam+"_tcp_close_server_inbound", nfSel{kind: "net_close", pid: spid, proto: "tcp", dst: A, dport: cport, sport: lp}, A, "accept", "inbound", "", failed)

	// ---- UDP: connected client (outbound), unconnected server (peer from the
	// datagram; first datagram decides), unconnected client.
	nfExpect(col, fam+"_udp_connected_connect_client_outbound", nfSel{kind: "net_connect", pid: cpid, dst: A, dport: up}, "", "connect", "outbound", "connect_event", failed)
	nfExpect(col, fam+"_udp_connected_bytes_out_outbound", nfSel{kind: "net_bytes", pid: cpid, proto: "udp", dir: "out", dst: A, dport: up, sport: c1}, A, "connect", "outbound", "connect_event", failed)
	nfExpect(col, fam+"_udp_connected_bytes_in_outbound", nfSel{kind: "net_bytes", pid: cpid, proto: "udp", dir: "in", dst: A, dport: up, sport: c1}, A, "connect", "outbound", "connect_event", failed)
	nfExpect(col, fam+"_udp_connected_close_outbound", nfSel{kind: "net_close", pid: cpid, proto: "udp", dst: A, dport: up, sport: c1}, A, "connect", "outbound", "", failed)
	nfExpect(col, fam+"_udp_server_recv_from_connected_inbound", nfSel{kind: "net_bytes", pid: spid, proto: "udp", dir: "in", dst: A, dport: c1, sport: up, unconn: true}, A, "accept", "inbound", "udp_first_recv_bound", failed)
	nfExpect(col, fam+"_udp_server_reply_inbound", nfSel{kind: "net_bytes", pid: spid, proto: "udp", dir: "out", dst: A, dport: c1, sport: up, unconn: true}, A, "accept", "inbound", "udp_first_recv_bound", failed)
	nfExpect(col, fam+"_udp_unconnected_client_send_outbound", nfSel{kind: "net_bytes", pid: cpid, proto: "udp", dir: "out", dst: A, dport: up, sport: c2, unconn: true}, A, "connect", "outbound", "udp_first_send", failed)
	nfExpect(col, fam+"_udp_unconnected_client_reply_outbound", nfSel{kind: "net_bytes", pid: cpid, proto: "udp", dir: "in", dst: A, dport: up, sport: c2, unconn: true}, A, "connect", "outbound", "udp_first_send", failed)
	nfExpect(col, fam+"_udp_server_recv_from_unconnected_inbound", nfSel{kind: "net_bytes", pid: spid, proto: "udp", dir: "in", dst: A, dport: c2, sport: up, unconn: true}, A, "accept", "inbound", "udp_first_recv_bound", failed)
	// the server's unconnected socket closes with no peer: no destination, the
	// pipeline closes its flows by (local port, pid).
	nfExpect(col, fam+"_udp_server_close_no_peer_inbound", nfSel{kind: "net_close", pid: spid, proto: "udp", sport: up, wantNoDst: true, origin: "accept"}, A, "accept", "inbound", "", failed)

	// a failed recv (-EAGAIN) must not be reported as a ~4 GB success
	var bogus int
	for _, ev := range col.snapshot() {
		if ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_bytes" {
			if n, _ := strconv.ParseUint(ev.Tags["bytes"], 10, 64); n > 1<<24 {
				bogus++
			}
		}
	}
	ncheck(fam+"_no_bogus_byte_counts", bogus == 0, fmt.Sprintf("net_bytes_events_over_16MiB=%d (failed int return read as success)", bogus), failed)

	// ---- connstate rows (the table every consumer reads).
	rowOf := func(t connstate.Tuple) connstate.Conn { c, _ := conns.Lookup(t); return c }
	ip := netip.MustParseAddr(A)
	cl := rowOf(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(cport), DstAddr: ip, DstPort: uint16(lp)})
	sv := rowOf(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(lp), DstAddr: ip, DstPort: uint16(cport)})
	ncheck(fam+"_tcp_rows", int(cl.PID) == cpid && cl.Origin == connstate.OriginConnect && cl.Direction == connstate.DirOutbound && cl.BytesOut >= 5 && cl.BytesIn >= 7 && cl.State == connstate.StateClosed &&
		int(sv.PID) == spid && sv.Origin == connstate.OriginAccept && sv.Direction == connstate.DirInbound && sv.BytesIn >= 5 && sv.BytesOut >= 7 && sv.State == connstate.StateClosed,
		fmt.Sprintf("client{pid=%d origin=%s dir=%s out=%d in=%d state=%s} server{pid=%d origin=%s dir=%s in=%d out=%d state=%s}",
			cl.PID, cl.Origin, cl.Direction, cl.BytesOut, cl.BytesIn, cl.State, sv.PID, sv.Origin, sv.Direction, sv.BytesIn, sv.BytesOut, sv.State), failed)
	uc := rowOf(connstate.Tuple{Proto: connstate.ProtoUDP, SrcPort: uint16(c1), DstAddr: ip, DstPort: uint16(up)})
	uu := rowOf(connstate.Tuple{Proto: connstate.ProtoUDP, SrcPort: uint16(c2), DstAddr: ip, DstPort: uint16(up)})
	us1 := rowOf(connstate.Tuple{Proto: connstate.ProtoUDP, SrcPort: uint16(up), DstAddr: ip, DstPort: uint16(c1)})
	us2 := rowOf(connstate.Tuple{Proto: connstate.ProtoUDP, SrcPort: uint16(up), DstAddr: ip, DstPort: uint16(c2)})
	ncheck(fam+"_udp_rows", int(uc.PID) == cpid && uc.Direction == connstate.DirOutbound && int(uu.PID) == cpid && uu.Direction == connstate.DirOutbound &&
		int(us1.PID) == spid && us1.Direction == connstate.DirInbound && int(us2.PID) == spid && us2.Direction == connstate.DirInbound,
		fmt.Sprintf("client_connected{pid=%d dir=%s} client_unconnected{pid=%d dir=%s} server_from_c1{pid=%d dir=%s} server_from_c2{pid=%d dir=%s}",
			uc.PID, uc.Direction, uu.PID, uu.Direction, us1.PID, us1.Direction, us2.PID, us2.Direction), failed)
	// 0 accepted-socket flows counted as outbound: no server-pid event and no
	// server-pid row is outbound.
	badEv, badRow := 0, 0
	for _, ev := range col.snapshot() {
		if ev.Sensor == "ebpf.net" && int(ev.PID) == spid && ev.Tags["flow_direction"] == "outbound" && ev.Tags["kind"] != "net_connect" {
			badEv++
		}
	}
	for _, r := range conns.SnapshotByPID(uint32(spid)) {
		if r.Direction == connstate.DirOutbound || r.Origin == connstate.OriginConnect {
			badRow++
		}
	}
	var udpSrvOut int
	for _, ev := range col.snapshot() {
		if ev.Sensor == "ebpf.net" && int(ev.PID) == spid && ev.Tags["protocol"] == "udp" && ev.Tags["udp_unconnected"] == "true" &&
			(ev.Tags["flow_direction"] == "outbound" || ev.Tags["flow_direction"] == "bidirectional") {
			udpSrvOut++
		}
	}
	ncheck(fam+"_udp_bound_server_clients_never_outbound", udpSrvOut == 0, fmt.Sprintf("bound_udp_server_records_outbound_or_bidirectional=%d (DNS-server-like listener must not make its clients destinations)", udpSrvOut), failed)
	ncheck(fam+"_server_flows_never_outbound", badEv == 0 && badRow == 0, fmt.Sprintf("server_events_outbound=%d server_rows_outbound=%d", badEv, badRow), failed)
}

// runNetflow is the P2b-B VM scenario; pre is the process whose sockets
// predate the sensor attach (may be nil on a setup failure).
func runNetflow(col *collector, conns *connstate.Table, pre *nfProc, failed *bool) {
	for _, fam := range []string{"v4", "v6"} {
		nfRunFamily(col, conns, fam, failed)
	}

	// ---- pre-existing sockets: unknown origin, never outbound.
	if pre == nil {
		ncheck("preexisting_setup", false, "process not started", failed)
	} else {
		pid := pre.pid()
		_, _ = fmt.Fprintln(pre.stdin, "go")
		pre.wait("NF_PRE_DONE", 10*time.Second)
		time.Sleep(700 * time.Millisecond)
		for _, fam := range []string{"v4", "v6"} {
			_, A := nfAddr(fam)
			lr := strings.Split(pre.get("NF_PRE_"+strings.ToUpper(fam)), "|")
			if len(lr) != 2 {
				ncheck("preexisting_"+fam, false, "no ground truth", failed)
				continue
			}
			_, cport := hostPort(lr[0])
			_, lport := hostPort(lr[1])
			var seen, unknownOK int
			for _, ev := range col.snapshot() {
				t := ev.Tags
				if ev.Sensor != "ebpf.net" || int(ev.PID) != pid || (t["kind"] != "net_bytes" && t["kind"] != "net_close") {
					continue
				}
				sp, dp := t["src_port"], t["dst_port"]
				if !((sp == strconv.Itoa(cport) && dp == strconv.Itoa(lport)) || (sp == strconv.Itoa(lport) && dp == strconv.Itoa(cport))) || t["dst_ip"] != A {
					continue
				}
				seen++
				if t["flow_origin"] == "unknown" && t["flow_direction"] == "unknown" {
					unknownOK++
				}
			}
			ip := netip.MustParseAddr(A)
			cr, _ := conns.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(cport), DstAddr: ip, DstPort: uint16(lport)})
			sr, _ := conns.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(lport), DstAddr: ip, DstPort: uint16(cport)})
			rowsOK := cr.Preexisting && sr.Preexisting && cr.Direction == connstate.DirUnknown && sr.Direction == connstate.DirUnknown &&
				int(cr.PID) == pid && int(sr.PID) == pid && cr.BytesOut > 0 && sr.BytesOut > 0
			ncheck("preexisting_"+fam+"_unknown_origin_never_outbound", seen >= 4 && unknownOK == seen && rowsOK,
				fmt.Sprintf("pid=%d events=%d unknown_origin_events=%d client_row{preexisting=%v dir=%s pid=%d out=%d} server_row{preexisting=%v dir=%s pid=%d out=%d}",
					pid, seen, unknownOK, cr.Preexisting, cr.Direction, cr.PID, cr.BytesOut, sr.Preexisting, sr.Direction, sr.PID, sr.BytesOut), failed)
		}
		var connects int
		for _, ev := range col.snapshot() {
			if ev.Sensor == "ebpf.net" && int(ev.PID) == pid && (ev.Tags["kind"] == "net_connect" || ev.Tags["kind"] == "net_accept") {
				connects++
			}
		}
		ncheck("preexisting_no_connect_or_accept_seen", connects == 0, fmt.Sprintf("connect/accept events for the pre-attach process=%d (sockets predate the sensor)", connects), failed)
	}

	// ---- counters, read the way `xhelixctl netflow stats` reads them.
	st := conns.FlowStats()
	fmt.Printf("NETFLOW_STATS flows_total=%d by_origin{connect=%d accept=%d unknown=%d} with_process=%d with_direction=%d process_attach_ratio=%.4f direction_proven_ratio=%.4f direction_heuristic_share=%.4f direction_known_ratio=%.4f unknown_bytes_share=%.4f consumer_saw_non_outbound=%d inbound_listed_peer=%d evicted{terminal=%d low=%d live_connect=%d proc_quota=%d} accepted_counted_outbound=%d withheld_inbound=%d withheld_unknown=%d preexisting=%d udp_first_datagram=%d rebound=%d reopened=%d close_no_peer_ignored=%d loss{ringbuf=%d consumer=%d decode=%d kernel=%d}\n",
		st.FlowsTotal, st.FlowsByOrigin.Connect, st.FlowsByOrigin.Accept, st.FlowsByOrigin.Unknown, st.FlowsWithProcess, st.FlowsWithDirection,
		st.ProcessAttachRatio, st.DirectionProvenRatio, st.DirectionHeuristicShare, st.DirectionKnownRatio, st.UnknownBytesShare, st.ConsumerSawNonOutbound, st.InboundListedPeer,
		st.RowsEvictedTerminal, st.RowsEvictedLowValue, st.RowsEvictedLiveConnect, st.RowsEvictedProcQuota, st.AcceptedCountedOutbound, st.WithheldInbound, st.WithheldUnknown, st.PreexistingFlows,
		st.UDPFirstDatagramOrigin, st.ConnectRowsRebound, st.FlowsReopened, st.CloseNoPeerIgnored,
		st.Loss.RingbufDrops, st.Loss.ConsumerDrops, st.Loss.DecodeDrops, st.Loss.KernelDrops)
	ncheck("accepted_counted_outbound_is_zero", st.AcceptedCountedOutbound == 0 && st.WithheldInbound > 0,
		fmt.Sprintf("accepted_counted_outbound=%d inbound_events_withheld_from_outbound_consumers=%d", st.AcceptedCountedOutbound, st.WithheldInbound), failed)
	ncheck("process_attach_ratio_ge_99", st.RatiosDefined && st.ProcessAttachRatio >= 0.99,
		fmt.Sprintf("process_attach_ratio=%.4f flows=%d", st.ProcessAttachRatio, st.FlowsTotal), failed)
	// Direction is known for every flow whose origin was observable; the
	// pre-attach flows are the only unknowns (the controller's own accepted
	// socket does not exist in this phase). Wider than 0.99 only because the
	// scenario deliberately includes pre-existing flows: known == total - unknown.
	ncheck("direction_unknown_only_preexisting", st.FlowsByOrigin.Unknown == st.PreexistingFlows && st.FlowsByOrigin.Unknown == 4 &&
		st.FlowsByOrigin.Connect >= 6 && st.FlowsByOrigin.Accept >= 6,
		fmt.Sprintf("unknown=%d preexisting=%d connect=%d accept=%d direction_known_ratio=%.4f", st.FlowsByOrigin.Unknown, st.PreexistingFlows, st.FlowsByOrigin.Connect, st.FlowsByOrigin.Accept, st.DirectionKnownRatio), failed)
	ncheck("consumer_saw_non_outbound_is_zero", st.ConsumerSawNonOutbound == 0,
		fmt.Sprintf("consumer_saw_non_outbound=%d by=%v (live consumers in this guest: flowstats; intel/beacon/ledger/L1 are exercised by the pkg/pipeline unit tests)", st.ConsumerSawNonOutbound, st.ConsumerSawNonOutboundBy), failed)
	ncheck("direction_proven_vs_heuristic_split", st.DirectionProvenRatio > 0 && st.DirectionHeuristicShare > 0 && st.DirectionKnownRatio >= st.DirectionProvenRatio,
		fmt.Sprintf("proven=%.4f heuristic=%.4f known=%.4f (udp_first_* labels are heuristic)", st.DirectionProvenRatio, st.DirectionHeuristicShare, st.DirectionKnownRatio), failed)
	var rows []string
	for _, r := range conns.Snapshot() {
		if r.Origin == connstate.OriginAccept && r.Direction != connstate.DirInbound {
			rows = append(rows, r.Tuple.String())
		}
	}
	sort.Strings(rows)
	ncheck("no_accepted_row_not_inbound", len(rows) == 0, fmt.Sprintf("bad_rows=%v", rows), failed)
	// FlowStats (an outbound-only consumer) saw only the clients' flows: the
	// client sends 15 bytes and receives 17 per family (server: 17 out / 15 in).
	out := nfFlowStats.Sum("vm-lineage", flowstats.DirOut, time.Now())
	in := nfFlowStats.Sum("vm-lineage", flowstats.DirIn, time.Now())
	ncheck("flowstats_only_outbound_flows", out == 30 && in == 34,
		fmt.Sprintf("flowstats out=%d in=%d (want client-only: 30/34; server-side bytes would add 34/30)", out, in), failed)

	nfRunUDPBidi(col, conns, out, in, failed)
	nfRunEviction(failed)
}

// nfRunUDPBidi: an ephemeral-port unconnected UDP client whose FIRST datagram is
// a receive from a server that speaks first, then sends back. The receive is
// NOT proven inbound (unknown_bidirectional); the send promotes the flow to
// bidirectional = outbound-capable, which feeds the outbound consumers.
func nfRunUDPBidi(col *collector, conns *connstate.Table, out0, in0 uint64, failed *bool) {
	const A = "127.0.0.1"
	srv, err := nfStart("nfbidisrv")
	if err != nil {
		ncheck("udp_bidi_start", false, err.Error(), failed)
		return
	}
	sport := srv.wait("NF_BSRV_PORT", 5*time.Second)
	cli, err := nfStart("nfbidicli")
	if err != nil || sport == "" {
		ncheck("udp_bidi_start", false, fmt.Sprintf("srv_port=%q err=%v/%s", sport, err, srv.get("NF_ERR")), failed)
		return
	}
	cport := cli.wait("NF_BCLI_PORT", 5*time.Second)
	_, _ = fmt.Fprintf(srv.stdin, "peer %s\n", cport)
	cli.wait("NF_BCLI_DONE", 12*time.Second)
	srv.wait("NF_BSRV_DONE", 12*time.Second)
	time.Sleep(700 * time.Millisecond)
	cpid, spid := cli.pid(), srv.pid()
	sp, _ := strconv.Atoi(sport)
	cp, _ := strconv.Atoi(cport)
	nfExpect(col, "udp_ephemeral_recv_first_unknown_bidirectional",
		nfSel{kind: "net_bytes", pid: cpid, proto: "udp", dir: "in", dst: A, dport: sp, sport: cp, unconn: true}, A,
		"unknown_bidirectional", "unknown", "udp_first_recv_unbound", failed)
	nfExpect(col, "udp_ephemeral_then_send_bidirectional_outbound_capable",
		nfSel{kind: "net_bytes", pid: cpid, proto: "udp", dir: "out", dst: A, dport: sp, sport: cp, unconn: true}, A,
		"bidirectional", "bidirectional", "udp_bidirectional", failed)
	// the explicitly bound server that spoke first is outbound by the first-send rule
	nfExpect(col, "udp_bound_server_first_send_outbound",
		nfSel{kind: "net_bytes", pid: spid, proto: "udp", dir: "out", dst: A, dport: cp, sport: sp, unconn: true}, A,
		"connect", "outbound", "udp_first_send", failed)
	row, ok := conns.Lookup(connstate.Tuple{Proto: connstate.ProtoUDP, SrcPort: uint16(cp), DstAddr: netip.MustParseAddr(A), DstPort: uint16(sp)})
	ncheck("udp_bidi_row_outbound_capable_not_proven", ok && int(row.PID) == cpid && row.Origin == connstate.OriginBidirectional && row.Direction == connstate.DirBidirectional,
		fmt.Sprintf("row_found=%v pid=%d origin=%s dir=%s", ok, row.PID, row.Origin, row.Direction), failed)
	out := nfFlowStats.Sum("vm-lineage", flowstats.DirOut, time.Now())
	in := nfFlowStats.Sum("vm-lineage", flowstats.DirIn, time.Now())
	// +5 server first-send, +5 client reply (bidirectional); +5 the server's
	// receive of that reply. The client's first receive (unknown) is NOT counted.
	ncheck("udp_bidi_feeds_outbound_consumers_only_after_send", out-out0 == 10 && in-in0 == 5,
		fmt.Sprintf("flowstats delta out=%d (want 10) in=%d (want 5: the unproven first receive is not counted)", out-out0, in-in0), failed)
	st := conns.FlowStats()
	ncheck("udp_bidi_consumer_guard_zero", st.ConsumerSawNonOutbound == 0 && st.FlowsByOrigin.Bidirectional >= 1,
		fmt.Sprintf("consumer_saw_non_outbound=%d bidirectional_flows=%d unknown_bidirectional=%d", st.ConsumerSawNonOutbound, st.FlowsByOrigin.Bidirectional, st.FlowsByOrigin.UnknownBidirectional), failed)
}

// nfRunEviction: a long-lived connect flow keeps its direction across a row
// eviction induced in a tiny (cap 6) table by 12 live connections of another
// process. Needs the second pipeline (nfInitEvictPipe).
func nfRunEviction(failed *bool) {
	tab := nfEvictConns
	if tab == nil {
		ncheck("eviction_keeps_direction", false, "evict pipeline not initialised", failed)
		return
	}
	long, err := nfStart("nflong")
	if err != nil || long.wait("NF_LONG_READY", 6*time.Second) == "" {
		ncheck("eviction_keeps_direction", false, fmt.Sprintf("long role not ready err=%v %s", err, long.get("NF_ERR")), failed)
		return
	}
	_, lport := hostPort(long.get("NF_LONG_LOCAL"))
	_, rport := hostPort(long.get("NF_LONG_REMOTE"))
	tup := connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(lport), DstAddr: netip.MustParseAddr("127.0.0.1"), DstPort: uint16(rport)}
	// Poll the actual condition (bounded) instead of fixed sleeps: the pipeline
	// processes events asynchronously, so a fixed delay raced it (flaked ~1/6).
	before, okBefore := nfPollRow(tab, tup, 5*time.Second, func(r connstate.Conn, ok bool) bool { return ok })
	churn, err := nfStart("nfchurn")
	if err != nil || churn.wait("NF_CHURN_READY", 10*time.Second) == "" {
		ncheck("eviction_keeps_direction", false, fmt.Sprintf("churn role not ready err=%v %s", err, churn.get("NF_ERR")), failed)
		return
	}
	// the row must be evicted by the churn pressure before the burst re-creates it
	_, stillThere := nfPollRow(tab, tup, 5*time.Second, func(r connstate.Conn, ok bool) bool { return !ok })
	_, _ = fmt.Fprintln(long.stdin, "burst")
	long.wait("NF_LONG_DONE", 8*time.Second)
	// sample the row while the flow is still live (the long role holds it open)
	after, okAfter := nfPollRow(tab, tup, 6*time.Second, func(r connstate.Conn, ok bool) bool { return ok && r.Recovered })
	st := tab.FlowStats()
	_, _ = fmt.Fprintln(long.stdin, "close")
	ncheck("eviction_keeps_direction",
		okBefore && before.Origin == connstate.OriginConnect && !stillThere && okAfter &&
			after.Origin == connstate.OriginConnect && after.Direction == connstate.DirOutbound && after.Recovered && !after.Preexisting &&
			st.OriginsRecovered >= 1 && st.RowsEvictedLiveConnect >= 1,
		fmt.Sprintf("cap=6 row_before=%v origin=%s evicted_under_pressure=%v row_after=%v origin=%s dir=%s recovered=%v preexisting=%v stats{evicted_live_connect=%d origins_recovered=%d evicted_terminal=%d low=%d}",
			okBefore, before.Origin, !stillThere, okAfter, after.Origin, after.Direction, after.Recovered, after.Preexisting,
			st.RowsEvictedLiveConnect, st.OriginsRecovered, st.RowsEvictedTerminal, st.RowsEvictedLowValue), failed)
	_, _ = fmt.Fprintln(churn.stdin, "done")
	churn.wait("NF_CHURN_DONE", 5*time.Second)
}

// nfPollRow polls the table until cond holds or the deadline passes, returning
// the last observed row and ok flag. For the eviction wait cond is "row gone",
// in which case the second return value is the final ok (true = still there).
func nfPollRow(tab *connstate.Table, tup connstate.Tuple, d time.Duration, cond func(connstate.Conn, bool) bool) (connstate.Conn, bool) {
	deadline := time.Now().Add(d)
	for {
		r, ok := tab.Lookup(tup)
		if cond(r, ok) || time.Now().After(deadline) {
			return r, ok
		}
		time.Sleep(20 * time.Millisecond)
	}
}
