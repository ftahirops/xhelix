package cagepolicy

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Review finding 3: TCP and UDP to the same ip:port are separate accepted
// items and compile to separate exact kernel tuples.
func TestCompileKeepsTCPAndUDPToSameIPPortDistinct(t *testing.T) {
	c := mkCand(1, "",
		acc(tier.KindEgress, "egress:192.0.2.10|443|tcp", tier.Neutral, map[string]string{"proto": "tcp", "transport": "tcp"}, "bulk_neutral", ""),
		acc(tier.KindEgress, "egress:192.0.2.10|443|udp", tier.Neutral, map[string]string{"proto": "udp", "transport": "udp"}, "bulk_neutral", ""),
	)
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Egress) != 2 || len(p.Unmapped) != 0 {
		t.Fatalf("egress %+v unmapped %+v", p.Egress, p.Unmapped)
	}
	got := map[string]bool{}
	for _, e := range p.Egress {
		got[e.Proto] = true
	}
	if !got["tcp"] || !got["udp"] {
		t.Fatalf("both transports must be allowed as separate tuples: %+v", p.Egress)
	}
}

// The transport in the key is authoritative: evidence cannot override it.
func TestCompileTransportKeyBeatsConflictingEvidence(t *testing.T) {
	c := mkCand(1, "", acc(tier.KindEgress, "egress:192.0.2.10|443|udp", tier.Neutral, map[string]string{"proto": "tcp"}, "bulk_neutral", ""))
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Egress) != 0 || len(p.Unmapped) != 1 || !strings.Contains(p.Unmapped[0].Why, "evidence says") {
		t.Fatalf("egress %+v unmapped %+v", p.Egress, p.Unmapped)
	}
}

// A record with no known transport can never become an allow entry: the
// compiler does not pick TCP for it; it needs recollection.
func TestCompileUnknownTransportIsRefusedNotGuessed(t *testing.T) {
	c := mkCand(1, "", acc(tier.KindEgress, "egress:192.0.2.10|443|unknown", tier.Neutral, map[string]string{"proto": "tcp"}, "bulk_neutral", ""))
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Egress) != 0 || len(p.Unmapped) != 1 || !strings.Contains(p.Unmapped[0].Why, "recollect") {
		t.Fatalf("egress %+v unmapped %+v", p.Egress, p.Unmapped)
	}
}

// A legacy item whose merged windows disagreed has no protocol: refused.
func TestCompileLegacyItemWithoutProtocolIsRefused(t *testing.T) {
	c := mkCand(1, "", acc(tier.KindEgress, "egress:192.0.2.10|443", tier.Neutral, map[string]string{"transport": "legacy"}, "bulk_neutral", ""))
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Egress) != 0 || len(p.Unmapped) != 1 {
		t.Fatalf("egress %+v unmapped %+v", p.Egress, p.Unmapped)
	}
}

// Deny wins per transport: rejecting UDP does not block accepting TCP, but a
// rejected UDP item must refuse an accepted legacy (transport-less) item of
// the same ip:port, and the reverse.
func TestDenyWinsIsPerTransport(t *testing.T) {
	c := mkCand(1, "",
		acc(tier.KindEgress, "egress:192.0.2.10|443|tcp", tier.Neutral, map[string]string{"proto": "tcp"}, "bulk_neutral", ""),
		rej(tier.KindEgress, "egress:192.0.2.10|443|udp", tier.Warn, map[string]string{"proto": "udp"}),
	)
	p, err := Compile(c, 1, "")
	if err != nil {
		t.Fatalf("a rejected UDP item must not block the accepted TCP item: %v", err)
	}
	if len(p.Egress) != 1 || p.Egress[0].Proto != "tcp" || len(p.NotAllowed) != 1 {
		t.Fatalf("egress %+v notallowed %+v", p.Egress, p.NotAllowed)
	}
	c = mkCand(1, "",
		acc(tier.KindEgress, "egress:192.0.2.10|443", tier.Neutral, map[string]string{"proto": "tcp"}, "bulk_neutral", ""),
		rej(tier.KindEgress, "egress:192.0.2.10|443|udp", tier.Warn, map[string]string{"proto": "udp"}),
	)
	if _, err := Compile(c, 1, ""); err == nil || !strings.Contains(err.Error(), "deny wins") {
		t.Fatalf("a transport-less allow overlaps a rejected UDP item: %v", err)
	}
	c = mkCand(1, "",
		acc(tier.KindEgress, "egress:192.0.2.10|443|tcp", tier.Neutral, map[string]string{"proto": "tcp"}, "bulk_neutral", ""),
		rej(tier.KindEgress, "egress:192.0.2.10|443", tier.Warn, map[string]string{"proto": "tcp"}),
	)
	if _, err := Compile(c, 1, ""); err == nil || !strings.Contains(err.Error(), "deny wins") {
		t.Fatalf("a rejected transport-less item covers every transport: %v", err)
	}
}
