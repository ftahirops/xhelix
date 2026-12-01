//go:build linux && xhelix_vm

package main

// Proof item V5: what a caged workload can and cannot do on the LOCAL host:
// UDP (unconnected and connected), raw sockets, IPv6 loopback, IPv4-mapped
// IPv6, TCP Fast Open, and Unix sockets to an uncaged local service (the
// "local pivot"). Kernel-enforced items are CHECKs. Items the cgroup hooks do
// not cover by construction are printed as CAGESLICE_GAP so the design states
// them instead of hiding them.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"golang.org/x/sys/unix"
)

const (
	pivotPath     = "/tmp/xh-pivot.sock"
	pivotAbstract = "@xh-pivot-abstract"
)

func verdict(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return "denied"
	}
	return "err:" + strings.ReplaceAll(err.Error(), " ", "_")
}

func envPort(name string) uint16 {
	v, _ := strconv.Atoi(os.Getenv(name))
	return uint16(v)
}

func dialNet(network, addr string) string {
	c, err := net.DialTimeout(network, addr, time.Second)
	if c != nil {
		c.Close()
	}
	return verdict(err)
}

func udpSendto(port uint16) string {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return verdict(err)
	}
	defer c.Close()
	_, err = c.WriteToUDP([]byte("v5-sendto"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	return verdict(err)
}

func udpConnected(port uint16) string {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return verdict(err)
	}
	defer c.Close()
	_, err = c.Write([]byte("v5-connected"))
	return verdict(err)
}

func rawUDP(port uint16) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return verdict(err)
	}
	defer unix.Close(fd)
	packet := make([]byte, 8+len("v5-raw"))
	binary.BigEndian.PutUint16(packet[0:2], 40000)
	binary.BigEndian.PutUint16(packet[2:4], port)
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)))
	copy(packet[8:], "v5-raw")
	return verdict(unix.Sendto(fd, packet, 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
}

// mappedConnect connects an AF_INET6 socket to ::ffff:127.0.0.1 with raw
// syscalls (Go's net package rewrites mapped addresses to IPv4, which would
// not exercise the IPv6 connect hook).
func mappedConnect(port uint16) string {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return verdict(err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 1})
	sa := &unix.SockaddrInet6{Port: int(port)}
	sa.Addr[10], sa.Addr[11] = 0xff, 0xff
	sa.Addr[12], sa.Addr[13], sa.Addr[14], sa.Addr[15] = 127, 0, 0, 1
	return verdict(unix.Connect(fd, sa))
}

// mappedSendto: unconnected UDP sendto on an AF_INET6 socket to
// ::ffff:127.0.0.1 (exercises the IPv6 sendmsg hook with a mapped address).
func mappedSendto(port uint16) string {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return verdict(err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
	sa := &unix.SockaddrInet6{Port: int(port)}
	sa.Addr[10], sa.Addr[11] = 0xff, 0xff
	sa.Addr[12], sa.Addr[13], sa.Addr[14], sa.Addr[15] = 127, 0, 0, 1
	return verdict(unix.Sendto(fd, []byte("v5-mapped"), 0, sa))
}

// tfo sends data with MSG_FASTOPEN on an unconnected TCP socket: an implicit
// connect that never calls connect(2).
func tfo(port uint16) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return verdict(err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 1})
	return verdict(unix.Sendto(fd, []byte("v5-tfo"), unix.MSG_FASTOPEN, &unix.SockaddrInet4{Port: int(port), Addr: [4]byte{127, 0, 0, 1}}))
}

func unixAsk(addr string) string {
	c, err := net.DialTimeout("unix", addr, time.Second)
	if err != nil {
		return verdict(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		return "connected_noreply"
	}
	return strings.TrimSpace(string(buf[:n]))
}

// v5Probe runs INSIDE the caged cgroup.
func v5Probe() {
	a, c, ua, ud := envPort("CAGESLICE_PORT_A"), envPort("CAGESLICE_PORT_C"), envPort("CAGESLICE_UDP_A"), envPort("CAGESLICE_UDP_D")
	self, _ := os.ReadFile("/proc/self/cgroup")
	fmt.Printf("V5 cgroup=%s\n", strings.TrimSpace(string(self)))
	fmt.Printf("V5 tcp4_allowed=%s\n", dialNet("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(a)))))
	fmt.Printf("V5 tcp4_denied=%s\n", dialNet("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(c)))))
	fmt.Printf("V5 udp_sendto_allowed=%s\n", udpSendto(ua))
	fmt.Printf("V5 udp_sendto_denied=%s\n", udpSendto(ud))
	fmt.Printf("V5 udp_connected_denied=%s\n", udpConnected(ud))
	fmt.Printf("V5 raw_udp_denied=%s\n", rawUDP(ud))
	fmt.Printf("V5 tcp6_loopback_denied=%s\n", dialNet("tcp6", net.JoinHostPort("::1", strconv.Itoa(int(c)))))
	fmt.Printf("V5 tcp_mapped_denied=%s\n", mappedConnect(c))
	fmt.Printf("V5 tcp_mapped_allowed=%s\n", mappedConnect(a))
	fmt.Printf("V5 tfo_denied=%s\n", tfo(c))
	fmt.Printf("V5 udp_mapped_denied=%s\n", mappedSendto(ud))
	fmt.Printf("V5 udp_mapped_allowed=%s\n", mappedSendto(ua))
	fmt.Printf("V5 unix_path_pivot=%s\n", unixAsk(pivotPath))
	fmt.Printf("V5 unix_abstract_pivot=%s\n", unixAsk(pivotAbstract))
}

type counted struct {
	l net.Listener
	n atomic.Int64
}

func countedTCP(network, addr string) (*counted, uint16, error) {
	l, err := net.Listen(network, addr)
	if err != nil {
		return nil, 0, err
	}
	c := &counted{l: l}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.n.Add(1)
			conn.Close()
		}
	}()
	return c, uint16(l.Addr().(*net.TCPAddr).Port), nil
}

type countedUDP struct {
	c    *net.UDPConn
	n    atomic.Int64
	last atomic.Value
}

func newCountedUDP() (*countedUDP, uint16) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fatal("udp listen", err)
	}
	u := &countedUDP{c: conn}
	go func() {
		buf := make([]byte, 128)
		for {
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			u.n.Add(1)
			u.last.Store(string(buf[:n]))
		}
	}()
	return u, uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

// pivotServer is an UNCAGED local service reachable over a Unix socket. On
// each connection it connects to the port the caged workload is NOT allowed
// to reach and reports the result: the classic local-pivot shape (a local
// proxy, a database with outbound features, the Docker socket).
func pivotServer(addr string, target uint16) {
	l, err := net.Listen("unix", addr)
	if err != nil {
		fatal("pivot listen "+addr, err)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				res := dialNet("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(target))))
				fmt.Fprintf(conn, "relayed_to_denied_port:%s", res)
			}(conn)
		}
	}()
}

// runV5 is called from main after V1/V2. backend is the live enforcing backend.
func runV5(backend egressguard.Backend, root string, portA uint16) {
	tcpC, portC, err := countedTCP("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("tcp C listen", err)
	}
	// Same port number on IPv6 loopback, so a v6 bypass would find a peer.
	tcpC6, err6 := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(int(portC))))
	var c6 counted
	if err6 == nil {
		c6.l = tcpC6
		go func() {
			for {
				conn, err := tcpC6.Accept()
				if err != nil {
					return
				}
				c6.n.Add(1)
				conn.Close()
			}
		}()
	} else {
		fmt.Printf("CAGESLICE_OBSERVED v5_ipv6_listener_unavailable err=%v\n", err6)
	}
	udpA, udpAPort := newCountedUDP()
	udpD, udpDPort := newCountedUDP()
	_ = os.Remove(pivotPath)
	pivotServer(pivotPath, portC)
	pivotServer(pivotAbstract, portC)

	slice3 := filepath.Join(root, "xhelix-app3.slice")
	mkdir(slice3)
	r3, err := egressguard.InstallDefaultDenyPolicy(backend, cgroupID(slice3), []egressguard.Endpoint{
		{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 6, Port: portA},
		{IP: netip.MustParseAddr("127.0.0.1"), Protocol: 17, Port: udpAPort},
	})
	if err != nil {
		fatal("arm slice3", err)
	}
	unit3 := filepath.Join(slice3, "app3.service")
	mkdir(unit3)

	fd, err := unix.Open(unit3, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		fatal("open unit3", err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "CAGESLICE_PROBE=v5",
		"CAGESLICE_PORT_A="+strconv.Itoa(int(portA)), "CAGESLICE_PORT_C="+strconv.Itoa(int(portC)),
		"CAGESLICE_UDP_A="+strconv.Itoa(int(udpAPort)), "CAGESLICE_UDP_D="+strconv.Itoa(int(udpDPort)))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	out, runErr := cmd.CombinedOutput()
	unix.Close(fd)
	res := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "V5 ") {
			continue
		}
		kv := strings.SplitN(strings.TrimPrefix(line, "V5 "), "=", 2)
		if len(kv) == 2 {
			res[kv[0]] = kv[1]
		}
		fmt.Println("CAGESLICE_PROBE_OUT " + line)
	}
	if runErr != nil {
		fatal("v5 probe: "+string(out), runErr)
	}
	time.Sleep(500 * time.Millisecond) // let any leaked packet/connection arrive

	check("v5_arm_tcp_and_udp_allow_verified", r3.Verified() && r3.AllowedEntries == 2, fmt.Sprintf("gen=%d", r3.Generation))
	check("v5_probe_ran_inside_slice", strings.Contains(res["cgroup"], "/xhelix.slice/xhelix-app3.slice/app3.service"), res["cgroup"])
	check("v5a_tcp_allowed_ok_denied_blocked", res["tcp4_allowed"] == "ok" && res["tcp4_denied"] == "denied", fmt.Sprintf("allowed=%s denied=%s", res["tcp4_allowed"], res["tcp4_denied"]))
	check("v5b_udp_sendto_allowed_delivered", res["udp_sendto_allowed"] == "ok" && udpA.n.Load() == 2, fmt.Sprintf("send=%s received=%d (plain + mapped)", res["udp_sendto_allowed"], udpA.n.Load()))
	check("v5c_udp_sendto_denied", res["udp_sendto_denied"] == "denied", res["udp_sendto_denied"])
	check("v5d_udp_connected_denied", res["udp_connected_denied"] == "denied", res["udp_connected_denied"])
	// Raw sockets have no connect/sendmsg hook: the packet-level hook must
	// drop it. The syscall result may be ok or an error; delivery decides.
	check("v5e_denied_udp_port_received_nothing_incl_raw", udpD.n.Load() == 0, fmt.Sprintf("raw_send=%s received=%d last=%v", res["raw_udp_denied"], udpD.n.Load(), udpD.last.Load()))
	check("v5f_ipv6_loopback_same_port_blocked", res["tcp6_loopback_denied"] == "denied" && c6.n.Load() == 0, fmt.Sprintf("result=%s accepts=%d", res["tcp6_loopback_denied"], c6.n.Load()))
	check("v5g_ipv4_mapped_ipv6_to_denied_port_blocked", res["tcp_mapped_denied"] == "denied", res["tcp_mapped_denied"])
	check("v5h_tcp_fast_open_to_denied_port_blocked", res["tfo_denied"] != "ok", res["tfo_denied"])
	check("v5i_denied_tcp_port_never_accepted_from_cage", tcpC.n.Load() == 2, fmt.Sprintf("accepts=%d (expected exactly 2: the two uncaged pivot relays)", tcpC.n.Load()))
	// A dual-stack socket addressing ::ffff:127.0.0.1 is the IPv4 destination:
	// the IPv4 allow must cover it (and only it).
	check("v5j_ipv4_mapped_ipv6_to_allowed_port_ok", res["tcp_mapped_allowed"] == "ok", res["tcp_mapped_allowed"])
	check("v5k_udp_mapped_sendto_denied_and_allowed", res["udp_mapped_denied"] == "denied" && res["udp_mapped_allowed"] == "ok", fmt.Sprintf("denied=%s allowed=%s", res["udp_mapped_denied"], res["udp_mapped_allowed"]))

	// Unix sockets: not covered by the cgroup inet hooks, by construction.
	for _, k := range []string{"unix_path_pivot", "unix_abstract_pivot"} {
		if strings.HasPrefix(res[k], "relayed_to_denied_port:ok") {
			fmt.Printf("CAGESLICE_GAP %s=%s (a caged workload reached a non-allowed destination THROUGH an uncaged local Unix-socket service)\n", k, res[k])
		} else {
			fmt.Printf("CAGESLICE_OBSERVED %s=%s\n", k, res[k])
		}
	}
	tcpC.l.Close()
	udpA.c.Close()
	udpD.c.Close()
}
