//go:build linux

package nfqueue

import (
	"net/netip"
	"testing"
	"time"
)

func v4(proto byte, ihl int, l4 []byte) []byte {
	h := make([]byte, ihl)
	h[0] = 0x40 | byte(ihl/4)
	h[9] = proto
	copy(h[12:16], []byte{10, 0, 0, 1})
	copy(h[16:20], []byte{203, 0, 113, 7})
	return append(h, l4...)
}

func tcpHdr(sp, dp uint16, flags byte) []byte {
	b := make([]byte, 20)
	b[0], b[1], b[2], b[3] = byte(sp>>8), byte(sp), byte(dp>>8), byte(dp)
	b[13] = flags
	return b
}

func udpHdr(sp, dp uint16) []byte {
	b := make([]byte, 8)
	b[0], b[1], b[2], b[3] = byte(sp>>8), byte(sp), byte(dp>>8), byte(dp)
	return b
}

func TestParseIPv4TCP(t *testing.T) {
	p := parseL3(v4(6, 20, tcpHdr(40000, 443, 0x02)))
	if p.Proto != ProtoTCP || p.SrcPort != 40000 || p.DstPort != 443 || p.TCPFlags != 0x02 ||
		p.SrcIP != netip.MustParseAddr("10.0.0.1") || p.DstIP != netip.MustParseAddr("203.0.113.7") {
		t.Errorf("%+v", p)
	}
}

func TestParseIPv4WithOptionsUsesIHL(t *testing.T) {
	p := parseL3(v4(17, 24, udpHdr(5353, 53)))
	if p.Proto != ProtoUDP || p.SrcPort != 5353 || p.DstPort != 53 {
		t.Errorf("options header not skipped: %+v", p)
	}
}

func TestParseIPv6(t *testing.T) {
	h := make([]byte, 40)
	h[0] = 0x60
	h[6] = 6
	src := netip.MustParseAddr("2001:db8::1").As16()
	dst := netip.MustParseAddr("2001:db8::2").As16()
	copy(h[8:24], src[:])
	copy(h[24:40], dst[:])
	p := parseL3(append(h, tcpHdr(1234, 22, 0x18)...))
	if p.Proto != ProtoTCP || p.DstPort != 22 || p.TCPFlags != 0x18 || p.DstIP != netip.MustParseAddr("2001:db8::2") {
		t.Errorf("%+v", p)
	}
}

// Anything unparseable must come back as ProtoUnknown: onPacket treats that
// as fail-open ACCEPT, so the parser must never panic or invent a flow.
func TestMalformedPacketsAreUnknownNotPanic(t *testing.T) {
	bad := map[string][]byte{
		"empty":           nil,
		"version 5":       {0x50, 0, 0, 0},
		"short v4":        make([]byte, 19),
		"ihl below 20":    append([]byte{0x41}, make([]byte, 40)...),
		"ihl beyond pkt":  append([]byte{0x4f}, make([]byte, 30)...),
		"short v6":        append([]byte{0x60}, make([]byte, 38)...),
		"short tcp":       v4(6, 20, make([]byte, 13)),
		"short udp":       v4(17, 20, make([]byte, 7)),
		"icmp":            v4(1, 20, make([]byte, 20)),
		"tcp no l4 bytes": v4(6, 20, nil),
	}
	for name, pkt := range bad {
		if p := parseL3(pkt); p.Proto != ProtoUnknown || p.DstPort != 0 {
			t.Errorf("%s: parsed as %+v", name, p)
		}
	}
	// every truncation of a valid packet is safe
	full := v4(6, 20, tcpHdr(1, 2, 3))
	for n := 0; n <= len(full); n++ {
		_ = parseL3(full[:n])
	}
}

func TestProtoString(t *testing.T) {
	if ProtoTCP.String() != "tcp" || ProtoUDP.String() != "udp" || ProtoUnknown.String() != "unknown" || Proto(99).String() != "unknown" {
		t.Error("Proto.String mapping")
	}
}

func TestNewAppliesDefaultsAndStatsSnapshot(t *testing.T) {
	m := New(Config{}, nil)
	if m.cfg.MaxPacketLen != 256 || m.cfg.Deadline != 50*time.Millisecond || m.cfg.Logger == nil {
		t.Errorf("defaults: %+v", m.cfg)
	}
	m2 := New(Config{Deadline: -1, MaxPacketLen: 64}, nil)
	if m2.cfg.Deadline != 50*time.Millisecond || m2.cfg.MaxPacketLen != 64 {
		t.Errorf("negative deadline / explicit len: %+v", m2.cfg)
	}
	m.stats.Dropped.Add(3)
	m.stats.TimedOut.Add(1)
	s := m.StatsSnapshot()
	if s["dropped"] != 3 || s["timed_out"] != 1 || s["accepted"] != 0 {
		t.Errorf("snapshot = %v", s)
	}
}

func TestOnErrNeverRequestsStop(t *testing.T) {
	m := New(Config{}, nil)
	if m.onErr(nil) != 0 || m.onErr(errTest) != 0 {
		t.Error("onErr must return 0 (keep running)")
	}
}

type testErr struct{}

func (testErr) Error() string { return "x" }

var errTest error = testErr{}
