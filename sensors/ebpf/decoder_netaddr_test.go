package ebpf

import (
	"encoding/binary"
	"net"
	"os"
	"regexp"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// P2b-B: every network record decodes peer/local addresses exactly, for v4 and
// v6, TCP and UDP. The byte layouts below mirror the C structs (the
// _Static_asserts in all.bpf.c pin the same offsets).

func a16v4(s string) []byte {
	b := make([]byte, 16)
	copy(b[12:], net.ParseIP(s).To4())
	return b
}

func a16v6(s string) []byte { return net.ParseIP(s).To16() }

func newEv() *model.Event { return &model.Event{Tags: map[string]string{}} }

// family(4)|protocol(4)|daddr(16)|dport(2)|sport(2)|saddr(16)
func closeRec(family, proto uint32, peer []byte, dport, sport uint16, local []byte) []byte {
	b := make([]byte, 28, 44)
	binary.LittleEndian.PutUint32(b[0:4], family)
	binary.LittleEndian.PutUint32(b[4:8], proto)
	copy(b[8:24], peer)
	binary.LittleEndian.PutUint16(b[24:26], dport)
	binary.LittleEndian.PutUint16(b[26:28], sport)
	if local != nil {
		b = append(b, local...)
	}
	return b
}

// family(4)|daddr(16)|dport(2)|sport(2)|bytes(4)|dir|quic|proto|flags|saddr(16)
func bytesRec(family uint32, peer []byte, dport, sport uint16, n uint32, dir, proto, flags byte, local []byte) []byte {
	b := make([]byte, 32, 48)
	binary.LittleEndian.PutUint32(b[0:4], family)
	copy(b[4:20], peer)
	binary.LittleEndian.PutUint16(b[20:22], dport)
	binary.LittleEndian.PutUint16(b[22:24], sport)
	binary.LittleEndian.PutUint32(b[24:28], n)
	b[28], b[30], b[31] = dir, proto, flags
	if local != nil {
		b = append(b, local...)
	}
	return b
}

func TestDecodeNetCloseIPv4FullAddressesAndLocal(t *testing.T) {
	// The pre-fix emitter copied ONE byte of the v4 address: a peer of
	// 203.0.113.9 arrived as 0.0.0.9-ish. The decoder must show all four octets
	// and the local address.
	for _, proto := range []uint32{6, 17} {
		ev := newEv()
		decodeNetCloseEvent(closeRec(2, proto, a16v4("203.0.113.9"), 443, 41000, a16v4("10.1.2.3")), ev)
		if ev.Tags["dst_ip"] != "203.0.113.9" || ev.Tags["local_ip"] != "10.1.2.3" || ev.Tags["dst_port"] != "443" || ev.Tags["src_port"] != "41000" || ev.Tags["family"] != "inet" {
			t.Fatalf("proto %d: %+v", proto, ev.Tags)
		}
	}
}

func TestDecodeNetCloseIPv6AndMapped(t *testing.T) {
	ev := newEv()
	decodeNetCloseEvent(closeRec(10, 6, a16v6("2001:db8::7"), 8443, 50000, a16v6("2001:db8::1")), ev)
	if ev.Tags["dst_ip"] != "2001:db8::7" || ev.Tags["local_ip"] != "2001:db8::1" || ev.Tags["family"] != "inet6" || ev.Tags["dst_v4mapped"] != "" {
		t.Fatalf("%+v", ev.Tags)
	}
	// AF_INET6 socket talking to an IPv4 peer: v4-mapped renders as the same
	// dotted address an AF_INET socket would report, and is flagged.
	ev = newEv()
	decodeNetCloseEvent(closeRec(10, 6, a16v6("::ffff:198.51.100.4"), 80, 33000, a16v6("::ffff:10.0.0.2")), ev)
	if ev.Tags["dst_ip"] != "198.51.100.4" || ev.Tags["local_ip"] != "10.0.0.2" || ev.Tags["dst_v4mapped"] != "true" {
		t.Fatalf("%+v", ev.Tags)
	}
}

func TestDecodeNetCloseNoPeerIsNotADestination(t *testing.T) {
	// A listening socket / never-connected UDP socket has an all-zero peer: it
	// must not be reported as destination 0.0.0.0 / ::.
	for _, fam := range []uint32{2, 10} {
		ev := newEv()
		decodeNetCloseEvent(closeRec(fam, 6, make([]byte, 16), 0, 8080, nil), ev)
		if _, ok := ev.Tags["dst_ip"]; ok || ev.Tags["peer_unknown"] != "true" || ev.Tags["src_port"] != "8080" {
			t.Fatalf("family %d: %+v", fam, ev.Tags)
		}
	}
}

func TestDecodeNetBytesV4V6TCPUDP(t *testing.T) {
	cases := []struct {
		name           string
		family         uint32
		peer, local    []byte
		proto, dir     byte
		wantPeer, want string
		wantProto      string
		wantDir        string
	}{
		{"v4 tcp out", 2, a16v4("93.184.216.34"), a16v4("10.0.0.5"), 6, 0, "93.184.216.34", "10.0.0.5", "tcp", "out"},
		{"v4 udp in", 2, a16v4("8.8.4.4"), a16v4("10.0.0.5"), 17, 1, "8.8.4.4", "10.0.0.5", "udp", "in"},
		{"v6 tcp in", 10, a16v6("2001:db8::9"), a16v6("2001:db8::2"), 6, 1, "2001:db8::9", "2001:db8::2", "tcp", "in"},
		{"v6 udp out", 10, a16v6("2606:4700::1111"), a16v6("fd00::2"), 17, 0, "2606:4700::1111", "fd00::2", "udp", "out"},
	}
	for _, c := range cases {
		ev := newEv()
		decodeNetBytesEvent(bytesRec(c.family, c.peer, 5353, 44444, 123, c.dir, c.proto, 0, c.local), ev)
		if ev.Tags["dst_ip"] != c.wantPeer || ev.Tags["local_ip"] != c.want || ev.Tags["protocol"] != c.wantProto ||
			ev.Tags["dir"] != c.wantDir || ev.Tags["dst_port"] != "5353" || ev.Tags["src_port"] != "44444" || ev.Tags["bytes"] != "123" {
			t.Fatalf("%s: %+v", c.name, ev.Tags)
		}
		if _, ok := ev.Tags["udp_unconnected"]; ok {
			t.Fatalf("%s: connected socket flagged unconnected", c.name)
		}
	}
}

func TestDecodeNetBytesUnconnectedUDP(t *testing.T) {
	ev := newEv()
	decodeNetBytesEvent(bytesRec(2, a16v4("10.9.8.7"), 5555, 9999, 30, 1, 17, 1, a16v4("10.0.0.5")), ev)
	if ev.Tags["udp_unconnected"] != "true" || ev.Tags["dst_ip"] != "10.9.8.7" || ev.Tags["dst_port"] != "5555" {
		t.Fatalf("%+v", ev.Tags)
	}
	// peer unrecoverable (recvfrom without a name buffer): no destination
	ev = newEv()
	decodeNetBytesEvent(bytesRec(2, make([]byte, 16), 0, 9999, 30, 1, 17, 1, nil), ev)
	if _, ok := ev.Tags["dst_ip"]; ok || ev.Tags["peer_unknown"] != "true" || ev.Tags["udp_unconnected"] != "true" {
		t.Fatalf("%+v", ev.Tags)
	}
}

// flags bit1 = the process explicitly bound the local UDP port (server-style).
func TestDecodeNetBytesUDPBoundFlag(t *testing.T) {
	ev := newEv()
	decodeNetBytesEvent(bytesRec(2, a16v4("10.9.8.7"), 5555, 5353, 30, 1, 17, 3, a16v4("10.0.0.5")), ev)
	if ev.Tags["udp_unconnected"] != "true" || ev.Tags["udp_bound"] != "true" {
		t.Fatalf("%+v", ev.Tags)
	}
	ev = newEv()
	decodeNetBytesEvent(bytesRec(2, a16v4("10.9.8.7"), 5555, 50500, 30, 1, 17, 1, a16v4("10.0.0.5")), ev)
	if ev.Tags["udp_unconnected"] != "true" || ev.Tags["udp_bound"] != "" {
		t.Fatalf("ephemeral port flagged bound: %+v", ev.Tags)
	}
}

func TestDecodeNetBytesLegacyLengthsStillDecode(t *testing.T) {
	ev := newEv()
	decodeNetBytesEvent(bytesRec(2, a16v4("1.2.3.4"), 80, 1234, 5, 0, 6, 0, nil)[:33], ev)
	if ev.Tags["dst_ip"] != "1.2.3.4" || ev.Tags["bytes"] != "5" || ev.Tags["local_ip"] != "" {
		t.Fatalf("%+v", ev.Tags)
	}
}

func TestDecodeNetConnectCarriesLocalAndKeepsZeroPeer(t *testing.T) {
	rec := func(family uint32, peer []byte, dport, sport uint16, local []byte) []byte {
		b := make([]byte, 24, 40)
		binary.LittleEndian.PutUint32(b[0:4], family)
		copy(b[4:20], peer)
		binary.LittleEndian.PutUint16(b[20:22], dport)
		binary.LittleEndian.PutUint16(b[22:24], sport)
		return append(b, local...)
	}
	ev := newEv()
	decodeNetEvent(rec(2, a16v4("198.51.100.7"), 443, 40001, a16v4("10.0.0.5")), ev)
	if ev.Tags["dst_ip"] != "198.51.100.7" || ev.Tags["local_ip"] != "10.0.0.5" || ev.Tags["src_port"] != "40001" || ev.Tags["outbound"] != "true" {
		t.Fatalf("%+v", ev.Tags)
	}
	ev = newEv()
	decodeNetEvent(rec(10, a16v6("2001:db8::53"), 53, 0, make([]byte, 16)), ev)
	if ev.Tags["dst_ip"] != "2001:db8::53" || ev.Tags["local_ip"] != "" || ev.Tags["src_port"] != "" {
		t.Fatalf("%+v", ev.Tags)
	}
	// connect(0.0.0.0:p) reaches localhost; the destination is still reported.
	ev = newEv()
	decodeNetEvent(rec(2, make([]byte, 16), 8080, 0, make([]byte, 16)), ev)
	if ev.Tags["dst_ip"] != "0.0.0.0" {
		t.Fatalf("connect to INADDR_ANY lost its destination: %+v", ev.Tags)
	}
}

func TestDecodeNetAcceptV4V6(t *testing.T) {
	rec := func(family uint32, peer, local []byte, pport, lport uint16) []byte {
		b := make([]byte, 24, 40)
		binary.LittleEndian.PutUint32(b[0:4], family)
		copy(b[4:20], peer)
		binary.LittleEndian.PutUint16(b[20:22], pport)
		binary.LittleEndian.PutUint16(b[22:24], lport)
		return append(b, local...)
	}
	ev := newEv()
	decodeNetAcceptEvent(rec(2, a16v4("192.0.2.77"), a16v4("10.0.0.5"), 55555, 8080), ev)
	if ev.Tags["dst_ip"] != "192.0.2.77" || ev.Tags["local_ip"] != "10.0.0.5" || ev.Tags["dst_port"] != "55555" || ev.Tags["src_port"] != "8080" || ev.Tags["direction"] != "inbound" {
		t.Fatalf("%+v", ev.Tags)
	}
	ev = newEv()
	decodeNetAcceptEvent(rec(10, a16v6("2001:db8::77"), a16v6("2001:db8::5"), 55555, 8080), ev)
	if ev.Tags["dst_ip"] != "2001:db8::77" || ev.Tags["local_ip"] != "2001:db8::5" || ev.Tags["family"] != "inet6" {
		t.Fatalf("%+v", ev.Tags)
	}
}

// Source-level regression for the 1-byte-read bug class: BPF_CORE_READ_INTO
// copies sizeof(*dst) bytes, so a destination that is an ARRAY ELEMENT
// (&buf[12], a __u8 *) copies exactly one byte. xh_emit_net_close shipped with
// `BPF_CORE_READ_INTO(&e->daddr[12], ...)`. Reads into an indexed element must
// go through a properly sized temporary.
func TestBPFSourceHasNoIndexedCoreReadInto(t *testing.T) {
	src, err := os.ReadFile("progs/all.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`BPF_CORE_READ_INTO\(\s*&[A-Za-z0-9_>.\-]+\[[^\]]+\]`)
	if m := re.FindAll(src, -1); len(m) > 0 {
		t.Fatalf("BPF_CORE_READ_INTO into an array element copies 1 byte: %q", m)
	}
}
