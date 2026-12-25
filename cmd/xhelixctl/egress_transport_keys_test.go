package main

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

// dossierItems must use the same egress key the tier items use: a
// transport-keyed record gets egress:<ip>|<port>|<transport>, a legacy record
// keeps egress:<ip>|<port>.
func TestDossierItemsEgressKeysCarryTransport(t *testing.T) {
	p := &baseline.ProfileDossier{Outbound: []*baseline.DestSummary{
		{IP: "192.0.2.10", Port: 443, Transport: baseline.TransportTCP, Tier: tier.Neutral},
		{IP: "192.0.2.10", Port: 443, Transport: baseline.TransportUDP, Tier: tier.Warn},
		{IP: "2001:db8::1", Port: 443, Transport: baseline.TransportUnknown, Tier: tier.Neutral},
		{IP: "192.0.2.11", Port: 80, Transport: baseline.TransportLegacy, Tier: tier.Neutral},
	}}
	got := map[string]bool{}
	for _, it := range dossierItems(p) {
		got[it.Key] = true
	}
	for _, want := range []string{"egress:192.0.2.10|443|tcp", "egress:192.0.2.10|443|udp", "egress:2001:db8::1|443|unknown", "egress:192.0.2.11|80"} {
		if !got[want] {
			t.Errorf("missing %q in %v", want, got)
		}
	}
}

// A shadow block key may carry a transport suffix; the add-own hint must still
// be built from the validated ip and port only.
func TestShadowHintAcceptsTransportSuffix(t *testing.T) {
	for _, key := range []string{"egress:1.2.3.4|80|tcp", "egress:1.2.3.4|80"} {
		h := shadowHint("worker.service", cagepolicy.ShadowBlock{Kind: "egress", Key: key, Proto: "tcp"})
		if !strings.Contains(h, "add-own egress worker.service 1.2.3.4 80 tcp") {
			t.Errorf("%q: hint %q", key, h)
		}
	}
	h := shadowHint("worker.service", cagepolicy.ShadowBlock{Kind: "egress", Key: "egress:2001:db8::1|443|udp", Proto: "udp"})
	if !strings.Contains(h, "add-own egress worker.service 2001:db8::1 443 udp") {
		t.Errorf("ipv6: hint %q", h)
	}
	for _, key := range []string{"egress:1.2.3.4|80|tcp|x", "egress:1.2.3.4|80|;rm", "egress:1.2.3.4|80|udp"} {
		if h := shadowHint("worker.service", cagepolicy.ShadowBlock{Kind: "egress", Key: key, Proto: "tcp"}); h != "" {
			t.Errorf("%q must give no hint, got %q", key, h)
		}
	}
}
