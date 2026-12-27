package ebpf

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/shadowgate"
)

// UDPTAG: the connect and bind records name their transport.
//
// The byte layout mirrors struct xh_net_evt in all.bpf.c:
// family(4)|daddr(16)|dport(2)|sport(2)|saddr(16)|proto(1)|pad(7).
// proto is the socket's IP protocol (sk_protocol): 6 tcp, 17 udp, 0 unknown.
func netRecProto(family uint32, peer []byte, dport, sport uint16, local []byte, proto byte) []byte {
	b := make([]byte, 40, 48)
	binary.LittleEndian.PutUint32(b[0:4], family)
	copy(b[4:20], peer)
	binary.LittleEndian.PutUint16(b[20:22], dport)
	binary.LittleEndian.PutUint16(b[22:24], sport)
	copy(b[24:40], local)
	b = append(b, proto, 0, 0, 0, 0, 0, 0, 0)
	return b
}

func TestNetConnectBindDecodeProtocol(t *testing.T) {
	for _, c := range []struct {
		proto byte
		want  string
	}{{6, "tcp"}, {17, "udp"}, {0, ""}, {132, ""}} {
		ev := newEv()
		decodeNetEvent(netRecProto(2, a16v4("203.0.113.9"), 53, 0, make([]byte, 16), c.proto), ev)
		if got := ev.Tags["protocol"]; got != c.want {
			t.Errorf("proto byte %d: protocol tag %q, want %q", c.proto, got, c.want)
		}
		if ev.Tags["dst_port"] != "53" {
			t.Errorf("proto byte %d: dst_port clobbered: %+v", c.proto, ev.Tags)
		}
	}
}

// An old object (40-byte payload, no proto byte) must decode exactly as
// before: no protocol tag is invented (legacy stays legacy).
func TestNetEventLegacyPayloadHasNoProtocol(t *testing.T) {
	ev := newEv()
	decodeNetEvent(netRecProto(2, a16v4("203.0.113.9"), 53, 0, make([]byte, 16), 17)[:40], ev)
	if _, ok := ev.Tags["protocol"]; ok {
		t.Fatalf("legacy payload got a protocol: %+v", ev.Tags)
	}
}

// End to end decoder -> shadow Convert: a connected UDP connect is judged as
// UDP (not "tcp or udp"), a UDP bind as a UDP listener, and what learning
// records follows from the same tags.
func TestDecodedUDPConnectAndBindAreJudgedAsUDP(t *testing.T) {
	c := newEv()
	c.Sensor = "ebpf.net"
	decodeNetEvent(netRecProto(2, a16v4("127.0.0.1"), 41001, 0, make([]byte, 16), 17), c)
	c.Tags["kind"] = "net_connect"
	o, ok := shadowgate.Convert(c, &baseline.UnitObservation{})
	if !ok || o.Proto != 17 /* IPPROTO_UDP */ {
		t.Fatalf("udp connect converted to %+v ok=%v", o, ok)
	}
	b := newEv()
	b.Sensor = "ebpf.net"
	decodeNetEvent(netRecProto(0, make([]byte, 16), 41103, 0, make([]byte, 16), 17), b)
	b.Tags["kind"] = "net_bind"
	o, ok = shadowgate.Convert(b, &baseline.UnitObservation{})
	if !ok || o.Kind != shadowgate.KindListen || o.Proto != 17 /* IPPROTO_UDP */ {
		t.Fatalf("udp bind converted to %+v ok=%v", o, ok)
	}
}

// Go 1.24+ listens with IPPROTO_MPTCP (262): a TCP socket whose sk_protocol is
// not 6. The fd helper must map it to tcp (found on the VM: those binds were
// untagged).
func TestFdProtoHelperMapsMPTCPToTCP(t *testing.T) {
	raw, err := os.ReadFile("progs/all.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "if (p == 262) return 6;") {
		t.Error("xh_fd_sock_proto does not map IPPROTO_MPTCP to tcp")
	}
}

// The three programs that emit xh_net_evt must set proto; the BPF C is not
// runnable in unit tests, so this guards the source (the real-kernel proof is
// tests/vm/udptag).
func TestNetEvtEmittersSetProto(t *testing.T) {
	raw, err := os.ReadFile("progs/all.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, sec := range []string{`SEC("tp/syscalls/sys_enter_connect")`, `SEC("kprobe/tcp_connect")`, `SEC("tp/syscalls/sys_enter_bind")`} {
		i := strings.Index(src, sec)
		if i < 0 {
			t.Fatalf("%s not found", sec)
		}
		body := src[i+10:]
		if j := strings.Index(body, "\nSEC("); j > 0 {
			body = body[:j]
		}
		if !strings.Contains(body, "e->proto =") {
			t.Errorf("%s does not set e->proto: its records name no transport", sec)
		}
	}
}
