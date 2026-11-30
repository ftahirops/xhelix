//go:build linux && xhelix_vm

// Guest-only regression for caged-server reply traffic under the PRODUCTION
// egressguard default-deny cage (docs/NETWORK_ISOLATION_AUDIT_2026-11-29.md §6
// 1A, §9). Must run only as PID 1's child inside run_preflight.py's VM.
//
// PASS requires, with the production xhelix-egressguard.o (6 hooks incl.
// sockops inbound marker) armed on an empty cage:
//   - an inbound client gets the caged TCP server's reply,
//   - the caged process's own outbound TCP connect is denied,
//   - the caged process's own outbound UDP datagram is not delivered.
//
// History: before the sockops merge this reported M3=CONFIRMED (replies
// dropped); the standalone prototype that proved the fix is retired.
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func joinCgroup(path string) {
	must(os.WriteFile(filepath.Join(path, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0200))
}

// serverChild runs inside a cage: it reports its listener port, tries one
// outbound TCP connect and one outbound UDP send to the parent, then serves a
// single ping/pong exchange for the parent's inbound client.
func serverChild() {
	joinCgroup(os.Getenv("XHELIX_REPLYPROTO_CGROUP"))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	port := ln.Addr().(*net.TCPAddr).Port
	fmt.Printf("PORT=%d\n", port)

	outTCP := os.Getenv("XHELIX_REPLYPROTO_OUT_TCP")
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+outTCP, 1500*time.Millisecond)
	if err == nil {
		c.Close()
		fmt.Println("OUTBOUND_TCP=CONNECTED")
	} else {
		fmt.Printf("OUTBOUND_TCP=BLOCKED err=%q\n", err.Error())
	}
	outUDP := os.Getenv("XHELIX_REPLYPROTO_OUT_UDP")
	if u, err := net.Dial("udp4", "127.0.0.1:"+outUDP); err == nil {
		_, werr := u.Write([]byte("cage-udp"))
		u.Close()
		fmt.Printf("OUTBOUND_UDP_SENT err=%v\n", werr)
	} else {
		fmt.Printf("OUTBOUND_UDP_SENT err=%q\n", err.Error())
	}
	fmt.Println("READY")

	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(6 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		fmt.Printf("ACCEPT=FAILED err=%q\n", err.Error())
		return
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		fmt.Printf("SERVER_READ=FAILED err=%q\n", err.Error())
		conn.Close()
		return
	}
	_, err = conn.Write([]byte("pong"))
	fmt.Printf("SERVER_WROTE err=%v\n", err)
	time.Sleep(300 * time.Millisecond)
	conn.Close()
}

type trial struct {
	outboundTCPConnected bool // a caged-initiated TCP handshake completed
	outboundUDPDelivered bool // a caged-initiated UDP datagram arrived
	replyReceived        bool // the inbound client got "pong"
	detail               string
}

// runTrial starts a server child inside cage and probes all three directions.
func runTrial(cage string) trial {
	outTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer outTCP.Close()
	outUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer outUDP.Close()

	accepted := make(chan bool, 1)
	go func() {
		_ = outTCP.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
		c, err := outTCP.Accept()
		if err == nil {
			c.Close()
		}
		accepted <- err == nil
	}()

	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(),
		"XHELIX_REPLYPROTO_ROLE=server",
		"XHELIX_REPLYPROTO_CGROUP="+cage,
		"XHELIX_REPLYPROTO_OUT_TCP="+strconv.Itoa(outTCP.Addr().(*net.TCPAddr).Port),
		"XHELIX_REPLYPROTO_OUT_UDP="+strconv.Itoa(outUDP.LocalAddr().(*net.UDPAddr).Port),
	)
	cmd.Stderr = os.Stdout
	stdout, err := cmd.StdoutPipe()
	must(err)
	must(cmd.Start())
	lines := bufio.NewScanner(stdout)
	var t trial
	var serverPort string
	var log []string
	for lines.Scan() {
		line := lines.Text()
		log = append(log, line)
		if strings.HasPrefix(line, "PORT=") {
			serverPort = strings.TrimPrefix(line, "PORT=")
		}
		if line == "READY" {
			break
		}
	}
	t.outboundTCPConnected = <-accepted

	_ = outUDP.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	ubuf := make([]byte, 64)
	if n, _, err := outUDP.ReadFromUDP(ubuf); err == nil && n > 0 {
		t.outboundUDPDelivered = true
	}

	client, err := net.DialTimeout("tcp4", "127.0.0.1:"+serverPort, 2*time.Second)
	if err != nil {
		log = append(log, "CLIENT_DIAL=FAILED "+err.Error())
	} else {
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write([]byte("ping")); err != nil {
			log = append(log, "CLIENT_WRITE=FAILED "+err.Error())
		}
		rbuf := make([]byte, 4)
		if _, err := io.ReadFull(client, rbuf); err == nil && string(rbuf) == "pong" {
			t.replyReceived = true
		} else if err != nil {
			log = append(log, "CLIENT_READ=FAILED "+err.Error())
		}
		client.Close()
	}
	for lines.Scan() {
		log = append(log, lines.Text())
	}
	_ = cmd.Wait()
	t.detail = strings.Join(log, " | ")
	return t
}

func production() trial {
	root := "/sys/fs/cgroup/xhelix-egressguard"
	cage := filepath.Join(root, "cage")
	must(os.Mkdir(root, 0755))
	must(os.Mkdir(cage, 0755))
	var st unix.Stat_t
	must(unix.Stat(cage, &st))
	backend, name := egressguard.SelectBackendWithDedicatedRoot(egressguard.ModeEnforce, root)
	if name != "ebpf-cgroup-connect" {
		panic("production backend selection did not choose eBPF: " + name)
	}
	// One unrelated allow so the receipt is non-trivial; nothing the trial uses.
	allow := []egressguard.Endpoint{{IP: netip.MustParseAddr("127.0.0.9"), Protocol: 6, Port: 9}}
	receipt, err := egressguard.InstallDefaultDenyPolicy(backend, uint64(st.Ino), allow)
	must(err)
	fmt.Printf("REPLYPROTO_PRODUCTION_ARMED generation=%d hooks=%v\n", receipt.Generation, receipt.ObservedProgramIDs)
	return runTrial(cage)
}

func main() {
	if os.Getenv("XHELIX_REPLYPROTO_ROLE") == "server" {
		serverChild()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_REPLYPROTO") != "1" {
		fmt.Println("REFUSED: replyproto fixture requires disposable guest init parent")
		os.Exit(125)
	}

	b := production()
	fmt.Printf("REPLYPROTO_PRODUCTION outbound_tcp_connected=%v outbound_udp_delivered=%v reply_received=%v\n",
		b.outboundTCPConnected, b.outboundUDPDelivered, b.replyReceived)
	fmt.Printf("REPLYPROTO_PRODUCTION_DETAIL %s\n", b.detail)
	if b.replyReceived && !b.outboundTCPConnected && !b.outboundUDPDelivered {
		fmt.Println("EGRESSGUARD_CAGED_SERVER_REPLY=PASS")
		fmt.Println("XHELIX_VM_REPLYPROTO_RESULT=PASS")
		return
	}
	fmt.Println("EGRESSGUARD_CAGED_SERVER_REPLY=FAIL")
	fmt.Println("XHELIX_VM_REPLYPROTO_RESULT=FAIL")
}
