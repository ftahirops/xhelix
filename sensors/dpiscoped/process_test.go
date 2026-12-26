package dpiscoped

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// clientHello returns the real first flight crypto/tls writes for sni.
func clientHello(t testing.TB, sni string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	out := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := s.Read(buf)
		out <- buf[:n]
		s.Close()
	}()
	cl := tls.Client(c, &tls.Config{ServerName: sni, NextProtos: []string{"h2", "http/1.1"}})
	go func() { _ = cl.Handshake() }()
	b := <-out
	c.Close()
	return b
}

// encode builds a ring record exactly as dpiscoped.bpf.c lays it out.
func encode(slice uint64, pid uint32, sport, dport uint16, dst netip.Addr, data []byte) []byte {
	if len(data) > MaxData { // the kernel keeps at most MaxData bytes
		data = data[:MaxData]
	}
	b := make([]byte, evHeader+MaxData)
	binary.NativeEndian.PutUint64(b[0:], slice)
	binary.NativeEndian.PutUint32(b[8:], pid)
	binary.NativeEndian.PutUint32(b[12:], uint32(len(data)))
	binary.NativeEndian.PutUint16(b[16:], sport)
	binary.NativeEndian.PutUint16(b[18:], dport)
	if dst.Is4() {
		binary.NativeEndian.PutUint16(b[20:], 2)
		a := dst.As4()
		copy(b[24:], a[:])
	} else {
		binary.NativeEndian.PutUint16(b[20:], 10)
		a := dst.As16()
		copy(b[24:], a[:])
	}
	copy(b[evHeader:], data)
	return b
}

func connect(tab *connstate.Table, pid uint32, sport uint16, dst netip.Addr) {
	tab.OnConnect(connstate.ConnectEvent{Time: time.Now(), PID: pid,
		Tuple: connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: sport, DstAddr: dst, DstPort: 443}})
}

func sniOf(tab *connstate.Table, pid uint32, dst netip.Addr) string {
	return tab.SNIForDst(pid, dst.String(), 443)
}

func TestDecodeRoundTripV4V6(t *testing.T) {
	hello := clientHello(t, "example.org")
	for _, dst := range []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("2606:4700::1111")} {
		ev, err := DecodeEvent(encode(7, 42, 40000, 443, dst, hello))
		if err != nil {
			t.Fatal(err)
		}
		if ev.Slice != 7 || ev.PID != 42 || ev.Sport != 40000 || ev.Dport != 443 || ev.Dst != dst || len(ev.Data) != min(len(hello), MaxData) {
			t.Fatalf("decoded %+v", ev)
		}
	}
	// IPv4-mapped IPv6 (an AF_INET6 socket connected to an IPv4 peer) is unmapped.
	ev, err := DecodeEvent(encode(1, 1, 1, 443, netip.MustParseAddr("::ffff:1.2.3.4"), hello))
	if err != nil || ev.Dst != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("mapped: %v %v", ev.Dst, err)
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	good := encode(1, 1, 1, 443, netip.MustParseAddr("1.2.3.4"), []byte("x"))
	if _, err := DecodeEvent(good[:evHeader-1]); err == nil {
		t.Error("short header accepted")
	}
	bad := append([]byte(nil), good...)
	binary.NativeEndian.PutUint32(bad[12:], MaxData+1)
	if _, err := DecodeEvent(bad); err == nil {
		t.Error("len > MaxData accepted")
	}
	bad = append([]byte(nil), good[:evHeader+4]...)
	binary.NativeEndian.PutUint32(bad[12:], 100)
	if _, err := DecodeEvent(bad); err == nil {
		t.Error("len beyond record accepted")
	}
	bad = append([]byte(nil), good...)
	binary.NativeEndian.PutUint16(bad[20:], 99)
	if _, err := DecodeEvent(bad); err == nil {
		t.Error("unknown family accepted")
	}
}

func TestHandleAttachesSNIAndALPN(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	connect(tab, 42, 40000, dst)
	p := newProcessor(tab, 0)
	ev, _ := DecodeEvent(encode(7, 42, 40000, 443, dst, clientHello(t, "example.org")))
	p.handle(ev)
	if got := sniOf(tab, 42, dst); got != "example.org" {
		t.Fatalf("SNI = %q", got)
	}
	if got := tab.ALPNForDst(42, dst.String(), 443); got != "h2" {
		t.Fatalf("ALPN = %q", got)
	}
	if c := p.snapshot()[7]; c.Read != 1 || c.Attached != 1 || c.NoHello != 0 {
		t.Fatalf("counts %+v", c)
	}
}

func TestHandleTruncatedHelloIsCounted(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	connect(tab, 42, 40000, dst)
	p := newProcessor(tab, 0)
	ev, _ := DecodeEvent(encode(7, 42, 40000, 443, dst, clientHello(t, "example.org")[:20]))
	p.handle(ev)
	if c := p.snapshot()[7]; c.NoHello != 1 || c.Attached != 0 {
		t.Fatalf("counts %+v", c)
	}
	if got := sniOf(tab, 42, dst); got != "" {
		t.Fatalf("SNI from a truncated hello: %q", got)
	}
}

func TestHelloBeforeConnectWaitsThenAttaches(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	p := newProcessor(tab, 0)
	ev, _ := DecodeEvent(encode(7, 42, 40000, 443, dst, clientHello(t, "late.example")))
	p.handle(ev) // the connect row does not exist yet
	if c := p.snapshot()[7]; c.Pending != 1 || c.Attached != 0 {
		t.Fatalf("counts %+v", c)
	}
	p.retry()
	if c := p.snapshot()[7]; c.Pending != 1 {
		t.Fatalf("still no row, must keep waiting: %+v", c)
	}
	connect(tab, 42, 40000, dst)
	p.retry()
	if got := sniOf(tab, 42, dst); got != "late.example" {
		t.Fatalf("SNI = %q", got)
	}
	if c := p.snapshot()[7]; c.Late != 1 || c.Pending != 0 {
		t.Fatalf("counts %+v", c)
	}
}

func TestPendingIsBoundedAndExpires(t *testing.T) {
	tab := connstate.New(64)
	dst := netip.MustParseAddr("93.184.216.34")
	p := newProcessor(tab, 0)
	p.maxPending = 3
	now := time.Unix(1000, 0)
	p.now = func() time.Time { return now }
	hello := clientHello(t, "x.example")
	for i := 0; i < 5; i++ {
		ev, _ := DecodeEvent(encode(7, 42, uint16(40000+i), 443, dst, hello))
		p.handle(ev)
	}
	c := p.snapshot()[7]
	if c.Pending != 3 || c.PendingDropped != 2 || len(p.pending) != 3 {
		t.Fatalf("not bounded: %+v len=%d", c, len(p.pending))
	}
	now = now.Add(p.maxAge)
	p.retry()
	c = p.snapshot()[7]
	if c.GaveUp != 3 || c.Pending != 0 || len(p.pending) != 0 {
		t.Fatalf("not expired: %+v", c)
	}
}

func TestWorkloadCounterMapIsBounded(t *testing.T) {
	p := newProcessor(connstate.New(8), 0)
	hello := clientHello(t, "x.example")
	for i := 0; i < maxWorkloads+50; i++ {
		ev, _ := DecodeEvent(encode(uint64(i+1), 1, 1, 443, netip.MustParseAddr("1.2.3.4"), hello))
		p.handle(ev)
	}
	if n := len(p.snapshot()); n > maxWorkloads {
		t.Fatalf("%d counters", n)
	}
}
