package egressguard

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func statKey(owner uint64, family, proto, port, kind uint32, ip []byte) []byte {
	k := make([]byte, statKeySize)
	binary.LittleEndian.PutUint64(k[0:8], owner)
	binary.LittleEndian.PutUint32(k[8:12], family)
	binary.LittleEndian.PutUint32(k[12:16], proto)
	binary.LittleEndian.PutUint32(k[16:20], port)
	binary.LittleEndian.PutUint32(k[20:24], kind)
	copy(k[24:], ip)
	return k
}

// The layout is shared with egressguard.bpf.c (struct egress_stat_key, 40
// bytes, asserted there with _Static_assert).
func TestDecodeStatKey(t *testing.T) {
	v4, err := decodeStatKey(statKey(7, 2, 6, 443, StatKindEgress, []byte{1, 0, 0, 1}))
	if err != nil || v4.Owner != 7 || v4.Port != 443 || v4.Protocol != 6 || v4.IP != netip.MustParseAddr("1.0.0.1") {
		t.Fatalf("v4: %+v %v", v4, err)
	}
	m := netip.MustParseAddr("::ffff:9.9.9.9").As16()
	mapped, err := decodeStatKey(statKey(7, 10, 17, 53, StatKindEgress, m[:]))
	if err != nil || mapped.IP != netip.MustParseAddr("9.9.9.9") {
		t.Fatalf("a v4-mapped destination must decode as the IPv4 address: %+v %v", mapped, err)
	}
	b := netip.MustParseAddr("2001:db8::1").As16()
	v6, err := decodeStatKey(statKey(7, 10, 6, 9104, StatKindEgress, b[:]))
	if err != nil || v6.IP != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("v6: %+v %v", v6, err)
	}
	bind, err := decodeStatKey(statKey(7, 2, 6, 8081, StatKindBind, nil))
	if err != nil || bind.Kind != StatKindBind || bind.IP.IsValid() || bind.Port != 8081 {
		t.Fatalf("bind: %+v %v", bind, err)
	}
	for name, k := range map[string][]byte{
		"short":        make([]byte, 39),
		"zero owner":   statKey(0, 2, 6, 80, StatKindEgress, nil),
		"huge port":    statKey(7, 2, 6, 70000, StatKindEgress, nil),
		"unknown kind": statKey(7, 2, 6, 80, 9, nil),
		"bad family":   statKey(7, 3, 6, 80, StatKindEgress, nil),
	} {
		if _, err := decodeStatKey(k); err == nil {
			t.Errorf("%s: malformed key accepted", name)
		}
	}
}
