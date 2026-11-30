package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// buildNetBytesPayload builds an XH_EV_NET_BYTES payload (post-header):
// family(4)|daddr(16)|dport(2)|sport(2)|bytes(4)|dir(1)|quic(1)|proto(1)|pad(2).
func buildNetBytesPayload(quicFlag byte) []byte {
	b := make([]byte, 4+16+2+2+4+1+3)
	binary.LittleEndian.PutUint32(b[0:4], 2) // AF_INET
	b[19] = 8                                // daddr last octet (8.8.8.8-ish)
	binary.LittleEndian.PutUint16(b[20:22], 443)
	binary.LittleEndian.PutUint32(b[24:28], 1200)
	b[28] = 0        // dir out
	b[29] = quicFlag // quic
	b[30] = 17       // UDP protocol number
	return b
}

func TestDecodeNetBytes_QUICFlag(t *testing.T) {
	ev := &model.Event{Tags: map[string]string{}}
	decodeNetBytesEvent(buildNetBytesPayload(1), ev)
	if ev.Tags["quic_confirmed"] != "1" {
		t.Fatalf("quic flag 1 -> tag %q, want \"1\"", ev.Tags["quic_confirmed"])
	}
	if ev.Tags["protocol"] != "udp" {
		t.Fatalf("protocol = %q, want udp", ev.Tags["protocol"])
	}
	if ev.Tags["byte_count_basis"] != "kernel_successful_return" {
		t.Fatalf("byte basis = %q", ev.Tags["byte_count_basis"])
	}
	ev2 := &model.Event{Tags: map[string]string{}}
	decodeNetBytesEvent(buildNetBytesPayload(0), ev2)
	if _, ok := ev2.Tags["quic_confirmed"]; ok {
		t.Fatalf("quic flag 0 should not set tag, got %q", ev2.Tags["quic_confirmed"])
	}
}

func TestDecodeNetBytesPreservesSub64SuccessfulReturns(t *testing.T) {
	b := buildNetBytesPayload(0)
	binary.LittleEndian.PutUint32(b[24:28], 7)
	ev := &model.Event{Tags: map[string]string{}}
	decodeNetBytesEvent(b, ev)
	if ev.Tags["bytes"] != "7" || ev.Tags["byte_count_basis"] != "kernel_successful_return" {
		t.Fatalf("small successful return omitted or mislabeled: %+v", ev.Tags)
	}
}

func TestDecodeNetCloseIPv6(t *testing.T) {
	b := make([]byte, 4+4+16+2+2)
	binary.LittleEndian.PutUint32(b[0:4], 10)
	binary.LittleEndian.PutUint32(b[4:8], 6)
	b[8] = 0x20
	b[9] = 0x01
	b[10] = 0x0d
	b[11] = 0xb8
	b[23] = 1
	binary.LittleEndian.PutUint16(b[24:26], 443)
	binary.LittleEndian.PutUint16(b[26:28], 51000)
	ev := &model.Event{Tags: map[string]string{}}
	decodeNetCloseEvent(b, ev)
	if ev.Tags["dst_ip"] != "2001:db8::1" || ev.Tags["protocol"] != "tcp" || ev.Tags["dst_port"] != "443" || ev.Tags["src_port"] != "51000" {
		t.Fatalf("close tuple decode incomplete: %+v", ev.Tags)
	}
}

func TestDecodeNetUDPCloseKindAndTuple(t *testing.T) {
	b := make([]byte, 4+4+16+2+2)
	binary.LittleEndian.PutUint32(b[:4], 2)
	binary.LittleEndian.PutUint32(b[4:8], 17)
	b[20], b[21] = 127, 1
	binary.LittleEndian.PutUint16(b[24:26], 53)
	binary.LittleEndian.PutUint16(b[26:28], 53000)
	ev := &model.Event{Tags: map[string]string{"kind": KindNetUDPClose.String()}}
	decodeNetCloseEvent(b, ev)
	if ev.Tags["kind"] != "net_udp_close" || ev.Tags["protocol"] != "udp" || ev.Tags["dst_port"] != "53" {
		t.Fatalf("UDP close tuple decode incomplete: %+v", ev.Tags)
	}
}
