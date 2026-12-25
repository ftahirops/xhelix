//go:build linux

package egressguard

import (
	"net/netip"
	"testing"
)

func TestDecodeEndpointKeyRoundTrips(t *testing.T) {
	for _, ep := range []Endpoint{
		{IP: netip.MustParseAddr("192.0.2.7"), Protocol: 6, Port: 443},
		{IP: netip.MustParseAddr("2001:db8::7"), Protocol: 17, Port: 53},
	} {
		key, err := encodeEndpointKey(9, ep)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeEndpointKey(baseAllowKey(allowKeyFor(key, 0x1_0000_0003)))
		if err != nil || got != ep {
			t.Fatalf("round trip %v -> %v (%v)", ep, got, err)
		}
	}
}
