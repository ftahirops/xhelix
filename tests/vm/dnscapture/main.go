//go:build linux && xhelix_vm

// Guest-only Phase L2.5 DNS-capture regression (docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW
// _2026-11-29.md §12, roadmap P2). Must run only as PID 1's child inside
// run_preflight.py's VM.
//
// It loads the PRODUCTION xhelix-progs.o through the real sensors/ebpf backend
// with DNS capture enabled, feeds every decoded event through the real
// pipeline.Handle (real connstate + dnscapture.Tracker), runs a tiny DNS
// responder on 127.0.0.53:53 (UDP + TCP) and [::1]:53 (UDP), and asserts:
//
//	(a) a client resolving via connected UDP, unconnected UDP (sendto/recvfrom),
//	    TCP with writev + split reads (glibc style) and TCP with single
//	    write/read gets those names → IPs recorded for ITS pid generation: the
//	    next connect to a resolved IP is named in connstate;
//	(b) a different process connecting to a resolved IP gets no name and no
//	    dns_attribution;
//	(c) spoofed responses are rejected: wrong transaction id, a duplicate
//	    (replayed) response after the query was answered, a response from the
//	    wrong source address (127.0.0.1:53) and from the wrong source port
//	    (127.0.0.53:5353, dropped in-kernel);
//	(d) capture never drops or alters packets: the client receives every
//	    datagram/segment the responder sent, byte-identical;
//	(e) health: capture enabled, no DNS rate-guard drops.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

// Names served by the responder. The *_bad addresses are what the spoofed
// responses claim; they must never be attributed.
var answers = map[string]string{
	"alpha.test.": "198.51.100.10", // connected UDP
	"beta.test.":  "198.51.100.11", // unconnected UDP
	"tcp1.test.":  "198.51.100.20", // TCP writev + split reads
	"tcp2.test.":  "198.51.100.21", // TCP single write/read
	"spoof.test.": "198.51.100.67", // connected UDP; preceded by a wrong-id answer, followed by a replay
	"port.test.":  "198.51.100.79", // unconnected UDP; preceded by wrong-addr / wrong-port forgeries
	"six.test.":   "2001:db8::6",   // UDP over [::1]:53 (udpv6 probes)
}

const (
	spoofWrongID = "198.51.100.66"
	spoofReplay  = "198.51.100.68"
	spoofAddr    = "198.51.100.77"
	spoofPort    = "198.51.100.78"
	directIP     = "198.51.100.99" // never resolved: direct-to-IP
)

func msg(id uint16, response bool, name string, typ dnsmessage.Type, ip string) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: response, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	if response && ip != "" {
		_ = b.StartAnswers()
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60}
		a := netip.MustParseAddr(ip)
		if a.Is4() {
			_ = b.AResource(h, dnsmessage.AResource{A: a.As4()})
		} else {
			_ = b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
	}
	out, err := b.Finish()
	if err != nil {
		panic(err)
	}
	return out
}

func parseQ(b []byte) (uint16, string, dnsmessage.Type, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return 0, "", 0, false
	}
	q, err := p.Question()
	if err != nil {
		return 0, "", 0, false
	}
	return h.ID, strings.ToLower(q.Name.String()), q.Type, true
}

// ---------------------------------------------------------------- responder

func responderRole() {
	udp4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.53"), Port: 53})
	if err != nil {
		fmt.Printf("RESPONDER_ERR udp4 %v\n", err)
		return
	}
	forgeAddr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53})
	if err != nil {
		fmt.Printf("RESPONDER_ERR forge-addr %v\n", err)
		return
	}
	forgePort, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.53"), Port: 5353})
	if err != nil {
		fmt.Printf("RESPONDER_ERR forge-port %v\n", err)
		return
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.53"), Port: 53})
	if err != nil {
		fmt.Printf("RESPONDER_ERR tcp %v\n", err)
		return
	}
	udp6, err6 := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: 53})
	if err6 != nil {
		fmt.Printf("RESPONDER_INFO udp6 unavailable: %v\n", err6)
	}
	serveUDP := func(c *net.UDPConn) {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			id, name, typ, ok := parseQ(buf[:n])
			if !ok {
				continue
			}
			switch name {
			case "spoof.test.":
				_, _ = c.WriteToUDP(msg(id+1, true, name, typ, spoofWrongID), from) // wrong txid
				_, _ = c.WriteToUDP(msg(id, true, name, typ, answers[name]), from)
				time.Sleep(20 * time.Millisecond)
				_, _ = c.WriteToUDP(msg(id, true, name, typ, spoofReplay), from) // replay after the answer
			case "port.test.":
				_, _ = forgeAddr.WriteToUDP(msg(id, true, name, typ, spoofAddr), from) // wrong source address
				_, _ = forgePort.WriteToUDP(msg(id, true, name, typ, spoofPort), from) // wrong source port
				time.Sleep(20 * time.Millisecond)
				_, _ = c.WriteToUDP(msg(id, true, name, typ, answers[name]), from)
			default:
				_, _ = c.WriteToUDP(msg(id, true, name, typ, answers[name]), from)
			}
		}
	}
	go serveUDP(udp4)
	if udp6 != nil {
		go serveUDP(udp6)
	}
	go func() {
		for {
			c, err := tcp.AcceptTCP()
			if err != nil {
				return
			}
			go func(c *net.TCPConn) {
				defer c.Close()
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					id, name, typ, ok := parseQ(q)
					if !ok {
						return
					}
					a := msg(id, true, name, typ, answers[name])
					_, _ = c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
				}
			}(c)
		}
	}()
	fmt.Println("RESPONDER_READY")
	time.Sleep(20 * time.Second)
}

// ---------------------------------------------------------------- client

type clientResult struct {
	lines []string
	ok    bool
}

func (r *clientResult) fail(format string, a ...any) {
	r.ok = false
	r.lines = append(r.lines, "CLIENT_FAIL "+fmt.Sprintf(format, a...))
}

// expectAnswers reads n datagrams and checks each is byte-identical to what
// the responder sent (in order).
func readUDP(c *net.UDPConn, want [][]byte, r *clientResult, label string) {
	buf := make([]byte, 1500)
	for i, w := range want {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			r.fail("%s datagram %d: %v", label, i, err)
			return
		}
		if string(buf[:n]) != string(w) {
			r.fail("%s datagram %d altered (%d bytes, want %d)", label, i, n, len(w))
			return
		}
	}
	r.lines = append(r.lines, fmt.Sprintf("CLIENT_RECV %s datagrams=%d intact", label, len(want)))
}

func connectTo(ip string, port int) {
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	if c, err := d.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port))); err == nil {
		c.Close()
	}
}

func clientRole() {
	r := &clientResult{ok: true}
	stub := &net.UDPAddr{IP: net.ParseIP("127.0.0.53"), Port: 53}

	// (1) connected UDP: alpha.test, then spoof.test (wrong id + replay).
	if c, err := net.DialUDP("udp4", nil, stub); err != nil {
		r.fail("dial udp: %v", err)
	} else {
		_, _ = c.Write(msg(0x1111, false, "alpha.test.", dnsmessage.TypeA, ""))
		readUDP(c, [][]byte{msg(0x1111, true, "alpha.test.", dnsmessage.TypeA, answers["alpha.test."])}, r, "alpha")
		_, _ = c.Write(msg(0x2222, false, "spoof.test.", dnsmessage.TypeA, ""))
		readUDP(c, [][]byte{
			msg(0x2223, true, "spoof.test.", dnsmessage.TypeA, spoofWrongID),
			msg(0x2222, true, "spoof.test.", dnsmessage.TypeA, answers["spoof.test."]),
			msg(0x2222, true, "spoof.test.", dnsmessage.TypeA, spoofReplay),
		}, r, "spoof")
		c.Close()
	}
	// (2) unconnected UDP (sendto/recvfrom): beta.test, port.test (forgeries).
	if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}); err != nil {
		r.fail("listen udp: %v", err)
	} else {
		_, _ = c.WriteToUDP(msg(0x3333, false, "beta.test.", dnsmessage.TypeA, ""), stub)
		readUDP(c, [][]byte{msg(0x3333, true, "beta.test.", dnsmessage.TypeA, answers["beta.test."])}, r, "beta")
		_, _ = c.WriteToUDP(msg(0x4444, false, "port.test.", dnsmessage.TypeA, ""), stub)
		readUDP(c, [][]byte{
			msg(0x4444, true, "port.test.", dnsmessage.TypeA, spoofAddr),
			msg(0x4444, true, "port.test.", dnsmessage.TypeA, spoofPort),
			msg(0x4444, true, "port.test.", dnsmessage.TypeA, answers["port.test."]),
		}, r, "port")
		c.Close()
	}
	// (3) TCP glibc style: writev(len, query), read(2) then read(body).
	tcpQuery := func(id uint16, name string, writev bool) {
		c, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.ParseIP("127.0.0.53"), Port: 53})
		if err != nil {
			r.fail("dial tcp: %v", err)
			return
		}
		defer c.Close()
		q := msg(id, false, name, dnsmessage.TypeA, "")
		l := []byte{byte(len(q) >> 8), byte(len(q))}
		if writev {
			bufs := net.Buffers{l, q}
			_, err = bufs.WriteTo(c)
		} else {
			_, err = c.Write(append(l, q...))
		}
		if err != nil {
			r.fail("tcp write: %v", err)
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		want := msg(id, true, name, dnsmessage.TypeA, answers[name])
		var got []byte
		if writev {
			var hl [2]byte
			if _, err := io.ReadFull(c, hl[:]); err != nil {
				r.fail("tcp read len: %v", err)
				return
			}
			got = make([]byte, binary.BigEndian.Uint16(hl[:]))
			if _, err := io.ReadFull(c, got); err != nil {
				r.fail("tcp read body: %v", err)
				return
			}
		} else {
			buf := make([]byte, 1024)
			n, err := io.ReadAtLeast(c, buf, 2+len(want))
			if err != nil {
				r.fail("tcp read: %v", err)
				return
			}
			got = buf[2:n]
		}
		if string(got) != string(want) {
			r.fail("tcp %s answer altered", name)
			return
		}
		r.lines = append(r.lines, fmt.Sprintf("CLIENT_RECV tcp %s intact", name))
	}
	tcpQuery(0x5555, "tcp1.test.", true)
	tcpQuery(0x6666, "tcp2.test.", false)
	// (4) IPv6 UDP (udpv6 probes), best effort.
	if c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("::1"), Port: 53}); err == nil {
		_, _ = c.Write(msg(0x7777, false, "six.test.", dnsmessage.TypeAAAA, ""))
		readUDP(c, [][]byte{msg(0x7777, true, "six.test.", dnsmessage.TypeAAAA, answers["six.test."])}, r, "six")
		c.Close()
	} else {
		r.lines = append(r.lines, "CLIENT_INFO udp6 unavailable: "+err.Error())
	}
	// Give the kernel→pipeline path a moment, then connect to every address
	// (resolved, spoofed and never-resolved). No route: the connect fails,
	// but sys_enter_connect still records it.
	time.Sleep(300 * time.Millisecond)
	for _, ip := range []string{answers["alpha.test."], answers["beta.test."], answers["tcp1.test."], answers["tcp2.test."],
		answers["spoof.test."], answers["port.test."], spoofWrongID, spoofReplay, spoofAddr, spoofPort, directIP} {
		connectTo(ip, 443)
	}
	connectTo(answers["six.test."], 443)
	for _, l := range r.lines {
		fmt.Println(l)
	}
	if r.ok {
		fmt.Println("CLIENT_OK")
	}
}

// otherRole never resolves anything; it connects to an address the client
// resolved (different port so its connstate row is distinct).
func otherRole() {
	time.Sleep(100 * time.Millisecond)
	connectTo(answers["alpha.test."], 444)
	fmt.Println("OTHER_DONE")
}

// ---------------------------------------------------------------- controller

type collector struct {
	mu     sync.Mutex
	events []model.Event
}

func (c *collector) add(ev model.Event) { c.mu.Lock(); c.events = append(c.events, ev); c.mu.Unlock() }

func (c *collector) find(match func(model.Event) bool) (model.Event, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ev := range c.events {
		if match(ev) {
			return ev, true
		}
	}
	return model.Event{}, false
}

func check(name string, ok bool, detail string, failed *bool) {
	v := "PASS"
	if !ok {
		v, *failed = "FAIL", true
	}
	fmt.Printf("DNSCAPTURE_CHECK %s=%s %s\n", name, v, detail)
}

func runRole(role string) (*exec.Cmd, *bufio.Scanner, error) {
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), "XHELIX_DNSCAPTURE_ROLE="+role)
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	c.Stderr = os.Stdout
	if err := c.Start(); err != nil {
		return nil, nil, err
	}
	return c, bufio.NewScanner(out), nil
}

func main() {
	switch os.Getenv("XHELIX_DNSCAPTURE_ROLE") {
	case "responder":
		responderRole()
		return
	case "client":
		clientRole()
		return
	case "other":
		otherRole()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_DNSCAPTURE") != "1" {
		fmt.Println("REFUSED: dnscapture fixture requires disposable guest init parent")
		os.Exit(125)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", DNSCapture: true})
	out := make(chan model.Event, 1<<16)
	if err := sensor.Start(ctx, out); err != nil {
		fmt.Printf("SENSOR_START_FAILED %v\n", err)
		fmt.Println("XHELIX_VM_DNSCAPTURE_RESULT=FAIL")
		return
	}
	for _, prog := range sensor.Health().Programs {
		if strings.Contains(prog.Name, "udp") || strings.Contains(prog.Name, "tcp_recvmsg") || strings.Contains(prog.Name, "tcp_sendmsg") {
			fmt.Printf("DNSCAPTURE_PROGRAM %s hook=%s state=%s %s\n", prog.Name, prog.Hook, prog.State, prog.Reason)
		}
	}
	tr := dnscapture.New(dnscapture.Config{})
	conns := connstate.New(0)
	p := &pipeline.Pipeline{ConnTable: conns, DNSCapture: tr, Emit: func(model.Alert) {}}
	hook := func(ev model.Event) bool {
		if ev.KernelIdentity == nil {
			return false
		}
		return tr.Observed(dnscapture.Process{PID: ev.PID, StartBootNS: ev.KernelIdentity.StartBootNS}, ev.Time)
	}
	p.UnitDNSAttribution = hook
	var col collector
	var dnsEvents, dnsAnswers int
	var evMu sync.Mutex
	go func() {
		for {
			select {
			case ev := <-out:
				if ev.Sensor == "ebpf.dns" {
					evMu.Lock()
					dnsEvents++
					if ev.Tags["kind"] == "dns_answer" {
						dnsAnswers++
					}
					evMu.Unlock()
				}
				p.Handle(ctx, ev)
				if ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
					// Decide attribution at the event's own time, in order.
					if hook(ev) {
						ev.Tags["xh_test_dns_attribution"] = "true"
					}
					col.add(ev)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	failed := false
	resp, rlines, err := runRole("responder")
	if err != nil {
		check("responder_start", false, err.Error(), &failed)
		fmt.Println("XHELIX_VM_DNSCAPTURE_RESULT=FAIL")
		return
	}
	ready := false
	for rlines.Scan() {
		line := rlines.Text()
		fmt.Printf("RESPONDER_OUT %s\n", line)
		if line == "RESPONDER_READY" {
			ready = true
			break
		}
		if strings.HasPrefix(line, "RESPONDER_ERR") {
			break
		}
	}
	go func() {
		for rlines.Scan() {
			fmt.Printf("RESPONDER_OUT %s\n", rlines.Text())
		}
	}()
	check("responder_ready", ready, "", &failed)

	client, clines, err := runRole("client")
	if err != nil {
		check("client_start", false, err.Error(), &failed)
		fmt.Println("XHELIX_VM_DNSCAPTURE_RESULT=FAIL")
		return
	}
	cpid := client.Process.Pid
	clientOK := false
	var clientOut []string
	for clines.Scan() {
		line := clines.Text()
		clientOut = append(clientOut, line)
		fmt.Printf("CLIENT_OUT %s\n", line)
		if line == "CLIENT_OK" {
			clientOK = true
		}
	}
	_ = client.Wait()
	other, olines, err := runRole("other")
	opid := 0
	if err == nil {
		opid = other.Process.Pid
		for olines.Scan() {
			fmt.Printf("OTHER_OUT %s\n", olines.Text())
		}
		_ = other.Wait()
	}
	time.Sleep(1500 * time.Millisecond) // drain the ring buffer through the pipeline

	// (d) packets never dropped or altered.
	check("d_client_received_every_answer_intact", clientOK, fmt.Sprintf("client_pid=%d", cpid), &failed)

	connectEv := func(pid int, ip string, port int) (model.Event, bool) {
		return col.find(func(ev model.Event) bool {
			return int(ev.PID) == pid && ev.Tags["dst_ip"] == ip && ev.Tags["dst_port"] == strconv.Itoa(port)
		})
	}
	name := func(ip string, port int) (string, bool) {
		c, ok := conns.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, DstAddr: netip.MustParseAddr(ip), DstPort: uint16(port)})
		return c.DNSName, ok
	}
	// (a) names → IPs for the client's own pid generation.
	for qname, ip := range answers {
		if qname == "six.test." && !strings.Contains(strings.Join(clientOut, "\n"), "CLIENT_RECV six") {
			fmt.Println("DNSCAPTURE_INFO six.test skipped (no IPv6 loopback in guest)")
			continue
		}
		ev, seen := connectEv(cpid, ip, 443)
		got, row := name(ip, 443)
		want := strings.TrimSuffix(qname, ".")
		check("a_resolved_"+strings.TrimSuffix(qname, ".test."), seen && row && got == want && int(ev.PID) == cpid,
			fmt.Sprintf("ip=%s connect_seen=%v row=%v dns_name=%q want=%q", ip, seen, row, got, want), &failed)
	}
	cev, cseen := connectEv(cpid, answers["alpha.test."], 443)
	check("a_client_dns_attribution_observed", cseen && cev.Tags["xh_test_dns_attribution"] == "true",
		fmt.Sprintf("seen=%v", cseen), &failed)
	dev, dseen := connectEv(cpid, directIP, 443)
	dname, _ := name(directIP, 443)
	check("a_direct_to_ip_unnamed_but_attributed", dseen && dname == "" && dev.Tags["xh_test_dns_attribution"] == "true",
		fmt.Sprintf("seen=%v name=%q", dseen, dname), &failed)

	// (b) a different process gets neither the name nor attribution.
	oev, oseen := connectEv(opid, answers["alpha.test."], 444)
	oname, orow := name(answers["alpha.test."], 444)
	check("b_other_process_not_attributed", opid != 0 && oseen && orow && oname == "" && oev.Tags["xh_test_dns_attribution"] != "true",
		fmt.Sprintf("other_pid=%d seen=%v row=%v name=%q attributed=%q", opid, oseen, orow, oname, oev.Tags["xh_test_dns_attribution"]), &failed)

	// (c) spoofed responses rejected.
	st := tr.Stats()
	for label, ip := range map[string]string{"wrong_txid": spoofWrongID, "replay": spoofReplay, "wrong_source_addr": spoofAddr, "wrong_source_port": spoofPort} {
		_, seen := connectEv(cpid, ip, 443)
		got, row := name(ip, 443)
		check("c_spoof_"+label+"_rejected", seen && row && got == "", fmt.Sprintf("ip=%s seen=%v row=%v dns_name=%q", ip, seen, row, got), &failed)
	}
	check("c_tracker_rejections_counted", st.Mismatch >= 1 && st.Unsolicited >= 1 && st.PeerMismatch >= 1,
		fmt.Sprintf("accepted=%d mismatch=%d unsolicited=%d peer=%d malformed=%d queries=%d answers=%d", st.Accepted, st.Mismatch, st.Unsolicited, st.PeerMismatch, st.Malformed, st.Queries, st.Answers), &failed)

	h := sensor.Health()
	evMu.Lock()
	fmt.Printf("DNSCAPTURE_HEALTH capture=%v events=%d dns_events=%d dns_answers=%d drop_kernel=%d dns_rate_limited=%d dns_admission=%d reason=%q\n",
		h.DNSCapture, h.EventsReceived, dnsEvents, dnsAnswers, h.DropKernel, h.DropDNSRateLimited, h.DropDNSAdmission, h.Reason)
	evMu.Unlock()
	check("e_health_capture_enabled_no_dns_drops", h.DNSCapture && h.DropDNSRateLimited == 0 && h.DropDNSAdmission == 0 && h.DropKernel == 0, "", &failed)
	_ = resp.Process.Kill()
	_ = resp.Wait()
	_ = sensor.Stop(context.Background())
	if failed {
		fmt.Println("XHELIX_VM_DNSCAPTURE_RESULT=FAIL")
		return
	}
	fmt.Println("XHELIX_VM_DNSCAPTURE_RESULT=PASS")
}
