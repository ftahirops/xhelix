//go:build linux && xhelix_vm

package dpi

// Real-kernel proof of the AF_PACKET filter (review finding 12). Not part of
// `go test ./...`: it needs root, `ip`, python3 and creates a netns + veth pair.
//
//	CGO_ENABLED=0 go test -c -tags xhelix_vm -o /tmp/dpi_vm.test ./sensors/dpi
//	sudo XHELIX_DISPOSABLE_DPIB=1 /tmp/dpi_vm.test -test.run TestKernelFilterProof -test.v
//
// It opens the sensor through the REAL openPacket path and compares what the
// sensor's filtered socket delivered with an unfiltered control socket.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/connstate"
)

func sh(t *testing.T, cmd string) {
	t.Helper()
	if out, err := exec.Command("sh", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
}

const pyServer = `
import socket, threading, sys
def serve(fam, addr):
    s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr); s.listen(64)
    def one(c):
        try:
            while c.recv(4096): pass
        except Exception: pass
        c.close()
    while True:
        c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
for fam, addr in ((socket.AF_INET, ("10.77.0.2", 443)), (socket.AF_INET, ("10.77.0.2", 8443)), (socket.AF_INET6, ("fd77::2", 443, 0, 0))):
    threading.Thread(target=serve, args=(fam, addr), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
`

// control is an unfiltered AF_PACKET socket: what was on the wire.
type control struct {
	fd    int
	total atomic.Int64
	cand  atomic.Int64 // TCP/UDP packets with a port 443 or 8443 on either side
}

func newControl(t *testing.T) *control {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	c := &control{fd: fd}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				return
			}
			c.total.Add(1)
			p := buf[:n]
			var l4 []byte
			switch {
			case n >= 20 && p[0]>>4 == 4 && (p[9] == 6 || p[9] == 17) && binary.BigEndian.Uint16(p[6:8])&0x1fff == 0:
				l4 = p[int(p[0]&0xf)*4:]
			case n >= 40 && p[0]>>4 == 6 && (p[6] == 6 || p[6] == 17):
				l4 = p[40:]
			}
			if len(l4) >= 4 {
				for _, pt := range []uint16{binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])} {
					if pt == 443 || pt == 8443 {
						c.cand.Add(1)
						break
					}
				}
			}
		}
	}()
	return c
}

type rig struct {
	s         *Sensor
	tab       *connstate.Table
	fd        int
	delivered atomic.Int64
}

func startSensor(t *testing.T, includeLo bool) *rig {
	r := &rig{tab: connstate.New(0)}
	cfg := Config{IncludeLoopback: includeLo}
	r.s = New(cfg, r.tab)
	r.s.impl.open = func() (int, error) {
		fd, err := openPacket(cfg) // the production path, filter included
		r.fd = fd
		return fd, err
	}
	r.s.impl.process = func(p []byte, m int, tab *connstate.Table) {
		r.delivered.Add(1)
		processL3(p, m, tab)
	}
	if err := r.s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) kstats() (pk, drops uint32) {
	st, err := unix.GetsockoptTpacketStats(r.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return 0, 0
	}
	return st.Packets, st.Drops
}

// hello dials addr, seeds the conn table with the flow, sends a real
// ClientHello for sni and returns the flow tuple.
func (r *rig) hello(t *testing.T, addr, sni string) connstate.Tuple {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	la := c.LocalAddr().(*net.TCPAddr)
	ra := c.RemoteAddr().(*net.TCPAddr)
	tup := connstate.Tuple{Proto: connstate.ProtoTCP, SrcAddr: la.AddrPort().Addr().Unmap(), SrcPort: uint16(la.Port),
		DstAddr: ra.AddrPort().Addr().Unmap(), DstPort: uint16(ra.Port)}
	r.tab.OnConnect(connstate.ConnectEvent{PID: 4242, Tuple: tup, Time: time.Now()})
	_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
	_ = tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true}).Handshake() // times out: server is silent
	return tup
}

func (r *rig) sni(tup connstate.Tuple) string {
	c, _ := r.tab.Lookup(tup)
	return c.SNI
}

func rawIP(t *testing.T, dst string, ipFlagsFrag uint16, tcpPayload []byte, sport, dport uint16) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
	tcp := make([]byte, 20+len(tcpPayload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4
	tcp[13] = 0x18
	copy(tcp[20:], tcpPayload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(tcp)))
	binary.BigEndian.PutUint16(ip[6:8], ipFlagsFrag)
	ip[8], ip[9] = 64, 6
	copy(ip[12:16], net.ParseIP("10.77.0.1").To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	// header checksum is filled by the kernel when it is zero with HDRINCL
	pkt := append(ip, tcp...)
	a := netip.MustParseAddr(dst).As4()
	if err := unix.Sendto(fd, pkt, 0, &unix.SockaddrInet4{Addr: a}); err != nil {
		t.Fatalf("raw send: %v", err)
	}
}

func TestKernelFilterProof(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("XHELIX_DISPOSABLE_DPIB") != "1" {
		t.Skip("needs root and XHELIX_DISPOSABLE_DPIB=1 on a disposable VM")
	}
	sh(t, "ip netns del dpib 2>/dev/null; ip link del vA 2>/dev/null; true")
	sh(t, "ip netns add dpib && ip link add vA type veth peer name vB && ip link set vB netns dpib"+
		" && ip addr add 10.77.0.1/24 dev vA && ip -6 addr add fd77::1/64 dev vA nodad && ip link set vA up"+
		" && ip netns exec dpib ip addr add 10.77.0.2/24 dev vB && ip netns exec dpib ip -6 addr add fd77::2/64 dev vB nodad"+
		" && ip netns exec dpib ip link set vB up && ip netns exec dpib ip link set lo up")
	defer exec.Command("sh", "-c", "ip netns del dpib; ip link del vA").Run()
	script := filepath.Join(t.TempDir(), "srv.py")
	if err := os.WriteFile(script, []byte(pyServer), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := exec.Command("ip", "netns", "exec", "dpib", "python3", script)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	time.Sleep(1500 * time.Millisecond)
	lo4, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer lo4.Close()
	lo6, err := net.Listen("tcp", "[::1]:443")
	if err != nil {
		t.Fatal(err)
	}
	defer lo6.Close()
	for _, l := range []net.Listener{lo4, lo6} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					b := make([]byte, 4096)
					for {
						if _, err := c.Read(b); err != nil {
							c.Close()
							return
						}
					}
				}()
			}
		}(l)
	}

	ctl := newControl(t)
	defer unix.Close(ctl.fd)

	check := func(name string, r *rig, want bool, fn func()) {
		d0, c0, t0 := r.delivered.Load(), ctl.cand.Load(), ctl.total.Load()
		fn()
		time.Sleep(500 * time.Millisecond)
		d, c, tot := r.delivered.Load()-d0, ctl.cand.Load()-c0, ctl.total.Load()-t0
		pk, dr := r.kstats()
		t.Logf("%-46s wire(443/8443 pkts)=%-3d wire(all)=%-4d delivered=%-3d | kernel tp_packets(cum)=%d tp_drops(cum)=%d", name, c, tot, d, pk, dr)
		if want && d == 0 {
			t.Errorf("%s: expected delivery, got none", name)
		}
		if !want && d != 0 {
			t.Errorf("%s: expected NO delivery, got %d", name, d)
		}
	}

	// ---- default config: loopback excluded
	r := startSensor(t, false)
	check("v4 non-lo veth :443 ClientHello", r, true, func() {
		tup := r.hello(t, "10.77.0.2:443", "v4.veth.example")
		if got := r.sni(tup); got != "v4.veth.example" {
			t.Errorf("v4 veth SNI attached = %q", got)
		}
	})
	check("v6 non-lo veth :443 ClientHello", r, true, func() {
		tup := r.hello(t, "[fd77::2]:443", "v6.veth.example")
		if got := r.sni(tup); got != "v6.veth.example" {
			t.Errorf("v6 veth SNI attached = %q", got)
		}
	})
	check("real NIC example.com:443 ClientHello", r, true, func() {
		tup := r.hello(t, "example.com:443", "example.com")
		t.Logf("   real NIC flow %v SNI=%q", tup, r.sni(tup))
		if r.sni(tup) != "example.com" {
			t.Errorf("real NIC SNI = %q", r.sni(tup))
		}
	})
	check("v4 loopback :443 ClientHello (default)", r, false, func() {
		tup := r.hello(t, "127.0.0.1:443", "lo4.example")
		if r.sni(tup) != "" {
			t.Errorf("loopback SNI leaked: %q", r.sni(tup))
		}
	})
	check("v6 loopback :443 ClientHello (default)", r, false, func() { r.hello(t, "[::1]:443", "lo6.example") })
	check("veth :8443 ClientHello (non-443)", r, false, func() { r.hello(t, "10.77.0.2:8443", "p8443.example") })
	check("veth :443 plain HTTP (first byte != 0x16)", r, false, func() {
		c, err := net.Dial("tcp", "10.77.0.2:443")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		time.Sleep(200 * time.Millisecond)
		c.Close()
	})
	check("veth UDP :443 with 0x16 payload", r, false, func() {
		c, err := net.Dial("udp", "10.77.0.2:443")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0})
		c.Close()
	})
	hello := []byte{0x16, 3, 1, 0, 8, 1, 0, 0, 4, 3, 3, 0, 0}
	check("raw IPv4 first fragment (MF, off 0) :443 0x16", r, true, func() { rawIP(t, "10.77.0.2", 0x2000, hello, 40000, 443) })
	check("raw IPv4 LATER fragment (off 100) :443 0x16", r, false, func() { rawIP(t, "10.77.0.2", 100, hello, 40001, 443) })
	check("raw IPv4 unfragmented :443 0x16 (positive ctrl)", r, true, func() { rawIP(t, "10.77.0.2", 0, hello, 40002, 443) })
	pk, dr := r.kstats()
	t.Logf("default-config sensor final: kernel tp_packets=%d tp_drops=%d userspace delivered=%d", pk, dr, r.delivered.Load())
	if err := r.s.Stop(); err != nil {
		t.Fatal(err)
	}

	// ---- IncludeLoopback
	r2 := startSensor(t, true)
	check("v4 loopback :443 ClientHello (IncludeLoopback)", r2, true, func() {
		tup := r2.hello(t, "127.0.0.1:443", "lo4.example")
		if got := r2.sni(tup); got != "lo4.example" {
			t.Errorf("IncludeLoopback v4 SNI = %q", got)
		}
	})
	check("v6 loopback :443 ClientHello (IncludeLoopback)", r2, true, func() {
		tup := r2.hello(t, "[::1]:443", "lo6.example")
		if got := r2.sni(tup); got != "lo6.example" {
			t.Errorf("IncludeLoopback v6 SNI = %q", got)
		}
	})
	check("v4 veth :443 ClientHello (IncludeLoopback)", r2, true, func() { r2.hello(t, "10.77.0.2:443", "v4b.example") })
	_ = r2.s.Stop()
}
