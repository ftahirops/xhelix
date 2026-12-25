//go:build linux

package egressguard

import (
	"net/netip"
	"testing"
)

func TestAllowKeyGenerationScoping(t *testing.T) {
	base, err := encodeEndpointKey(7, Endpoint{IP: netip.MustParseAddr("192.0.2.7"), Protocol: 6, Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	g1, g2 := allowKeyFor(base, 0x1_0000_0001), allowKeyFor(base, 0x2_0000_0002)
	if g1 == g2 || g1 == base {
		t.Fatal("two generations of one endpoint must be two distinct map keys (that is what lets them coexist)")
	}
	if baseAllowKey(g1) != base || baseAllowKey(g2) != base {
		t.Fatal("stripping the generation must give back the base key")
	}
	if !allowKeyGenerationMatches(g1, 0x1_0000_0001) || allowKeyGenerationMatches(g1, 0x2_0000_0002) {
		t.Fatal("generation match must compare the low 32 bits carried in the key")
	}
	if !validEncodedEndpointKey(baseAllowKey(g1)) || validEncodedEndpointKey(g1) {
		t.Fatal("only the base key is a valid endpoint key; the tail is the generation")
	}
	// The BPF programs read the tail as the low 32 bits of the generation.
	if uint32(g1[44])|uint32(g1[45])<<8|uint32(g1[46])<<16|uint32(g1[47])<<24 != 1 {
		t.Fatalf("tail %x", g1[44:48])
	}
}

func TestAllowSetDigestIsOrderIndependentAndSetSensitive(t *testing.T) {
	mk := func(ip string, port uint16) [48]byte {
		k, err := encodeEndpointKey(7, Endpoint{IP: netip.MustParseAddr(ip), Protocol: 6, Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b, c := mk("192.0.2.1", 80), mk("192.0.2.2", 80), mk("192.0.2.3", 80)
	if allowSetDigest([][48]byte{a, b}) != allowSetDigest([][48]byte{b, a}) {
		t.Fatal("digest depends on order")
	}
	if allowSetDigest([][48]byte{a, b}) == allowSetDigest([][48]byte{a, c}) {
		t.Fatal("a swapped endpoint (same count) must change the digest")
	}
	if allowSetDigest([][48]byte{a}) == allowSetDigest([][48]byte{a, b}) {
		t.Fatal("digest ignores size")
	}
}

func TestInboundHooksAreNotPartOfTheEgressHookSet(t *testing.T) {
	// Egress-only cages (and receipts written before inbound existed) own
	// exactly HookCount programs; the bind hooks and the peer ingress filter are additional.
	if len(egressHooks) != HookCount || len(inboundHooks) != 3 {
		t.Fatal("hook sets changed shape")
	}
	for _, h := range inboundHooks {
		if !isBindPinName(h.name) {
			t.Fatalf("%s must be recognised as a bind pin", h.name)
		}
	}
	for _, h := range egressHooks {
		if isBindPinName(h.name) {
			t.Fatalf("%s is not a bind pin", h.name)
		}
	}
}
