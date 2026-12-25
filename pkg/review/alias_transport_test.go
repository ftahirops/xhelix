package review

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Review finding 3: a transport-keyed learned item (egress:<ip>|<port>|<tcp|udp>)
// is parsed with its transport, so an owner item over the OTHER transport
// does not alias it, while a legacy (transport-less) item still aliases both.
func TestOwnerAliasIsPerTransport(t *testing.T) {
	udpItem := CandItem{Kind: tier.KindEgress, Key: "egress:192.0.2.10|443|udp", Tier: tier.Warn, Evidence: map[string]string{"proto": "udp"}}
	legacy := CandItem{Kind: tier.KindEgress, Key: "egress:192.0.2.10|443", Tier: tier.Warn, Evidence: map[string]string{"proto": "udp"}}
	tcpOwner := OwnerSpec{Kind: "egress", Host: "192.0.2.10", Port: 443, Proto: "tcp"}
	udpOwner := OwnerSpec{Kind: "egress", Host: "192.0.2.10", Port: 443, Proto: "udp"}
	if a := aliasOfKey(udpItem.Kind, udpItem.Key, udpItem.Evidence); a.ip != "192.0.2.10" || a.port != 443 || a.proto != "udp" {
		t.Fatalf("transport key must parse to ip, port and transport: %+v", a)
	}
	if OwnerAliasesItem(tcpOwner, udpItem) {
		t.Fatal("an owner TCP item must not alias a learned UDP item")
	}
	if !OwnerAliasesItem(udpOwner, udpItem) {
		t.Fatal("an owner UDP item aliases the learned UDP item")
	}
	if !OwnerAliasesItem(tcpOwner, legacy) || !OwnerAliasesItem(udpOwner, legacy) {
		t.Fatal("a legacy item has no transport and stays conservatively aliased")
	}
}
