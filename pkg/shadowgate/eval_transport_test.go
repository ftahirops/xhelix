package shadowgate

import (
	"net/netip"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

func evalWithDenial(t *testing.T, key string) *Evaluator {
	t.Helper()
	p := testPolicy(time.Now(), func(p *cagepolicy.Policy) {
		p.NotAllowed = append(p.NotAllowed,
			cagepolicy.Denied{ItemID: "x1", Kind: tier.KindEgress, Key: key, Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny})
	})
	ev, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// A rejected concrete-UDP item must not make the shadow gate treat TCP to the
// same ip:port as denied; a rejected unknown/legacy item covers every
// transport (deny wins, over-deny is the safe side).
func TestShadowDenialIsTransportAware(t *testing.T) {
	addr := netip.MustParseAddr("10.0.0.5") // allowed over tcp by testPolicy
	tcp := Observation{Kind: KindEgress, Addr: addr, Port: 5432, Proto: protoTCP}
	udp := Observation{Kind: KindEgress, Addr: addr, Port: 5432, Proto: protoUDP}

	ev := evalWithDenial(t, "egress:10.0.0.5|5432|udp")
	if v := ev.Eval(tcp); v.Result != Allowed {
		t.Fatalf("udp denial must not drop the tcp allow: %+v", v)
	}
	if v := ev.Eval(udp); v.Result != ExpectedBlock {
		t.Fatalf("udp to a udp-rejected item is an expected block: %+v", v)
	}

	ev = evalWithDenial(t, "egress:10.0.0.5|5432|tcp")
	if v := ev.Eval(tcp); v.Result != ExpectedBlock {
		t.Fatalf("tcp denial drops the tcp allow: %+v", v)
	}
	if v := ev.Eval(udp); v.Result != WouldBlock {
		t.Fatalf("tcp denial must not explain udp: %+v", v)
	}

	for _, key := range []string{"egress:10.0.0.5|5432|unknown", "egress:10.0.0.5|5432"} {
		ev = evalWithDenial(t, key)
		for _, o := range []Observation{tcp, udp} {
			if v := ev.Eval(o); v.Result != ExpectedBlock {
				t.Fatalf("%s must cover every transport: %+v -> %+v", key, o, v)
			}
		}
	}
}
