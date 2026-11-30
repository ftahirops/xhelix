package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/xhelix/xhelix/pkg/dnscapture"
)

func dnsPayload(sock uint64, total uint32, local, peerPort uint16, peer []byte, family, proto byte, seg0, seg1 []byte) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, sock)
	binary.Write(&buf, binary.LittleEndian, total)
	binary.Write(&buf, binary.LittleEndian, local)
	binary.Write(&buf, binary.LittleEndian, peerPort)
	var a [16]byte
	copy(a[:], peer)
	buf.Write(a[:])
	buf.WriteByte(family)
	buf.WriteByte(proto)
	binary.Write(&buf, binary.LittleEndian, uint16(len(seg0)))
	binary.Write(&buf, binary.LittleEndian, uint16(len(seg1)))
	binary.Write(&buf, binary.LittleEndian, uint16(0))
	data := make([]byte, 512)
	copy(data, seg0)
	copy(data[256:], seg1)
	buf.Write(data)
	return buf.Bytes()
}

func TestDecodeDNSQueryAndAnswer(t *testing.T) {
	h := v3Hdr{kind: KindDNSQuery, pid: 321, ppid: 1, cgroup: 9, start: 7_000, event: 8_000, pidns: 4026531836, comm: "curl"}
	v4 := make([]byte, 16)
	copy(v4[12:], []byte{127, 0, 0, 53})
	ev, err := Decode(h.bytes(dnsPayload(0xffff8881, 42, 50001, 53, v4, 2, 6, []byte{0, 40}, bytes.Repeat([]byte{1}, 40))))
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := ev.Raw.(*dnscapture.Record)
	if ev.Sensor != "ebpf.dns" || ev.Tags["kind"] != "dns_query" || !ok {
		t.Fatalf("sensor=%s kind=%s raw=%T", ev.Sensor, ev.Tags["kind"], ev.Raw)
	}
	if rec.Dir != dnscapture.DirQuery || rec.Proto != 6 || rec.SockID != 0xffff8881 || rec.Total != 42 || rec.LocalPort != 50001 ||
		rec.PeerPort != 53 || !rec.PeerKnown || rec.Peer.String() != "127.0.0.53" || len(rec.Data) != 42 || rec.Data[1] != 40 || rec.Data[2] != 1 {
		t.Fatalf("query record: %+v", rec)
	}
	if rec.Proc != (dnscapture.Process{PID: 321, StartBootNS: 7_000, PIDNS: 4026531836, CGroupID: 9}) || ev.Tags["dst_ip"] != "127.0.0.53" || ev.Tags["protocol"] != "tcp" {
		t.Fatalf("identity/tags: %+v %v", rec.Proc, ev.Tags)
	}

	h.kind = KindDNSAnswer
	v6 := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 11} // v4-mapped Docker DNS
	ev, err = Decode(h.bytes(dnsPayload(1, 700, 40000, 53, v6, 10, 17, bytes.Repeat([]byte{0x80}, 512), nil)))
	if err != nil {
		t.Fatal(err)
	}
	rec = ev.Raw.(*dnscapture.Record)
	if rec.Dir != dnscapture.DirAnswer || rec.Peer.String() != "127.0.0.11" || len(rec.Data) != 512 || rec.Total != 700 || ev.Tags["protocol"] != "udp" {
		t.Fatalf("answer record: %+v", rec)
	}
}

func TestDecodeDNSRejectsBadLengths(t *testing.T) {
	h := v3Hdr{kind: KindDNSQuery, pid: 1, start: 1, event: 2}
	if _, err := Decode(h.bytes(dnsPayload(1, 1, 1, 53, nil, 2, 17, nil, nil)[:100])); err == nil {
		t.Fatal("truncated payload accepted")
	}
	p := dnsPayload(1, 1, 1, 53, nil, 2, 17, nil, nil)
	binary.LittleEndian.PutUint16(p[34:36], 300) // > 256-byte query segment
	if _, err := Decode(h.bytes(p)); err == nil {
		t.Fatal("oversized query segment accepted")
	}
	h.kind = KindDNSAnswer
	binary.LittleEndian.PutUint16(p[34:36], 513)
	if _, err := Decode(h.bytes(p)); err == nil {
		t.Fatal("oversized answer accepted")
	}
}
