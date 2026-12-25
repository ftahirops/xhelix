package cagepolicy

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/tier"
)

// An owner rejection of the unknown-transport item must cover the tcp and udp
// allows of the same ip:port (deny wins; over-deny is the safe direction),
// while a concrete udp denial still never blocks tcp.
func TestRejectedUnknownCoversConcreteTransports(t *testing.T) {
	for _, allow := range []string{"tcp", "udp"} {
		c := mkCand(1, "",
			acc(tier.KindEgress, "egress:192.0.2.10|443|"+allow, tier.Neutral, map[string]string{"proto": allow}, "bulk_neutral", ""),
			rej(tier.KindEgress, "egress:192.0.2.10|443|unknown", tier.Warn, map[string]string{}),
		)
		if p, err := Compile(c, 1, ""); err == nil || !strings.Contains(err.Error(), "deny wins") {
			t.Fatalf("rejected unknown must refuse the %s allow, got err=%v egress=%+v", allow, err, p)
		}
	}
}

func TestRejectedUdpStillAllowsTcp(t *testing.T) {
	c := mkCand(1, "",
		acc(tier.KindEgress, "egress:192.0.2.10|443|tcp", tier.Neutral, map[string]string{"proto": "tcp"}, "bulk_neutral", ""),
		rej(tier.KindEgress, "egress:192.0.2.10|443|udp", tier.Warn, map[string]string{"proto": "udp"}),
	)
	p, err := Compile(c, 1, "")
	if err != nil || len(p.Egress) != 1 || p.Egress[0].Proto != "tcp" {
		t.Fatalf("err=%v egress=%+v", err, p)
	}
}
