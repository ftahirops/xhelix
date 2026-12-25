//go:build linux

package nfqueue

import "testing"

func v6(next byte, rest []byte) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	h[6] = next
	h[23], h[39] = 1, 2
	return append(h, rest...)
}

// A non-first IPv4 fragment has payload where the L4 header would be:
// reading ports from it invents a flow.
func TestIPv4NonFirstFragmentIsUnparsed(t *testing.T) {
	pkt := v4(6, 20, tcpHdr(40000, 443, 0x02))
	pkt[6], pkt[7] = 0x00, 0x08 // fragment offset 8
	if p := parseL3(pkt); p.Proto != ProtoUnknown {
		t.Errorf("non-first fragment parsed as %+v", p)
	}
	pkt[6], pkt[7] = 0x20, 0x00 // MF set, offset 0: first fragment keeps L4
	if p := parseL3(pkt); p.Proto != ProtoTCP || p.DstPort != 443 {
		t.Errorf("first fragment lost L4: %+v", p)
	}
}

func TestIPv6ExtensionHeadersAreWalked(t *testing.T) {
	// hop-by-hop (len 0 => 8 bytes) then TCP
	hbh := []byte{6, 0, 0, 0, 0, 0, 0, 0}
	p := parseL3(v6(0, append(hbh, tcpHdr(1234, 22, 0x02)...)))
	if p.Proto != ProtoTCP || p.DstPort != 22 {
		t.Errorf("ext header hid the L4 header: %+v", p)
	}
	// first fragment (offset 0) then UDP
	fr := []byte{17, 0, 0, 0, 0, 0, 0, 1}
	p = parseL3(v6(44, append(fr, udpHdr(5, 53)...)))
	if p.Proto != ProtoUDP || p.DstPort != 53 {
		t.Errorf("first v6 fragment: %+v", p)
	}
	// non-first fragment: no L4
	fr = []byte{17, 0, 0, 0x08, 0, 0, 0, 1}
	if p := parseL3(v6(44, append(fr, udpHdr(5, 53)...))); p.Proto != ProtoUnknown {
		t.Errorf("non-first v6 fragment parsed: %+v", p)
	}
	// truncated ext header and a long chain of ext headers are safe
	if p := parseL3(v6(0, []byte{6, 9, 0, 0})); p.Proto != ProtoUnknown {
		t.Errorf("truncated: %+v", p)
	}
	var body []byte
	for i := 0; i < 20; i++ {
		body = append(body, 0, 0, 0, 0, 0, 0, 0, 0)
	}
	if p := parseL3(v6(0, body)); p.Proto != ProtoUnknown {
		t.Errorf("ext header chain not bounded: %+v", p)
	}
}
