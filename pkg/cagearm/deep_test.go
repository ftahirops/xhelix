package cagearm

import (
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

func dep(ip string, port uint16, proto uint8) egressguard.Endpoint {
	return egressguard.Endpoint{IP: netip.MustParseAddr(ip), Port: port, Protocol: proto}
}

func TestDeepCompareMatchMissingExtra(t *testing.T) {
	static := []egressguard.Endpoint{dep("192.0.2.10", 443, 6), dep("192.0.2.11", 25, 6)}
	named := dep("198.51.100.7", 443, 6) // a current DNS answer: permitted, not required
	permitted := append(append([]egressguard.Endpoint{}, static...), named)
	k := func(ip string, port uint16, proto string) EffectiveEntry {
		return EffectiveEntry{IP: ip, Port: port, Proto: proto}
	}

	// exact match, with the DNS-derived entry present
	r := DeepCompare(static, permitted, []EffectiveEntry{k("192.0.2.10", 443, "tcp"), k("192.0.2.11", 25, "tcp"), k("198.51.100.7", 443, "tcp")})
	if !r.Match || len(r.Missing)+len(r.Extra) != 0 {
		t.Fatalf("clean set must match: %+v", r)
	}
	// a tampered kernel map: one signed entry gone, one foreign entry added
	r = DeepCompare(static, permitted, []EffectiveEntry{k("192.0.2.10", 443, "tcp"), k("203.0.113.66", 4444, "tcp")})
	if r.Match || len(r.Missing) != 1 || r.Missing[0].IP != "192.0.2.11" || len(r.Extra) != 1 || r.Extra[0].IP != "203.0.113.66" {
		t.Fatalf("tamper not named: %+v", r)
	}
	// same address, different proto is a different entry
	r = DeepCompare(static, permitted, []EffectiveEntry{k("192.0.2.10", 443, "udp"), k("192.0.2.11", 25, "tcp")})
	if r.Match || len(r.Missing) != 1 || len(r.Extra) != 1 {
		t.Fatalf("proto must matter: %+v", r)
	}
	// IPv4-mapped spelling is the same address
	r = DeepCompare(static, permitted, []EffectiveEntry{k("::ffff:192.0.2.10", 443, "tcp"), k("192.0.2.11", 25, "tcp"), k("198.51.100.7", 443, "tcp")})
	if !r.Match {
		t.Fatalf("mapped address: %+v", r)
	}
}
