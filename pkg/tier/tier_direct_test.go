package tier

import "testing"

// Phase L2.5: direct_to_ip is WARN for a public destination the process did
// not resolve while its DNS was observed (attribution bit on every window),
// never CRITICAL on its own; "unavailable" when attribution is missing.
func TestDirectToIPRubric(t *testing.T) {
	attributed := func(s *Signals) { s.FlagSources[SourceDNSAttribution] = true }
	cases := []struct {
		name      string
		mut       func(*Item, *Signals)
		want      Tier
		reason    string
		effect    string
		wantValue string
	}{
		{"not resolved, observed, public, sni only", func(i *Item, s *Signals) { i.Names = nil; attributed(s) }, Warn, "direct_to_ip", EffectWarn, ""},
		{"not resolved, observed, no sni", func(i *Item, s *Signals) { i.Names, i.SNIs = nil, nil; attributed(s) }, Warn, "direct_to_ip", EffectWarn, ""},
		{"not resolved, attribution unavailable", func(i *Item, s *Signals) { i.Names, i.SNIs = nil, nil }, Safe, "direct_to_ip", EffectInfo,
			"signal unavailable: dns attribution not observed for every window"},
		{"legacy windows (flags not recorded)", func(i *Item, s *Signals) { i.Names, i.SNIs = nil, nil; attributed(s); s.FlagsRecorded = false }, Neutral, "direct_to_ip", EffectInfo, ""},
		{"resolved by process", func(i *Item, s *Signals) { attributed(s) }, Safe, "direct_to_ip", EffectInfo, DirectResolved},
		{"knowngood destination", func(i *Item, s *Signals) {
			i.Names, i.SNIs = nil, nil
			attributed(s)
			s.DestClass, s.KnownGood = "cloud_provider", "verified"
		}, Neutral, "direct_to_ip", EffectInfo, ""},
		{"private destination", func(i *Item, s *Signals) {
			i.IP, i.Names, i.SNIs = "10.0.0.7", nil, nil
			attributed(s)
			s.DestClass = "private"
		}, Safe, "direct_to_ip", EffectInfo, "not evaluated: private or DNS-port destination"},
		{"dns port", func(i *Item, s *Signals) { i.Port, i.Names, i.SNIs = 53, nil, nil; attributed(s) }, Neutral, "direct_to_ip", EffectInfo,
			"not evaluated: private or DNS-port destination"},
		// Combos (§6.2): direct_to_ip + beacon reaches the existing CRITICAL path.
		{"direct + beacon", func(i *Item, s *Signals) {
			i.Names, i.SNIs = nil, nil
			i.Flags = map[string]uint64{FlagBeacon: 9}
			attributed(s)
			s.DestClass = "cloud_provider"
		}, Critical, "beacon_unknown_or_bare_ip", EffectCritical, ""},
		{"beacon + private, attributed: never bare-ip CRITICAL", func(i *Item, s *Signals) {
			i.IP, i.Names, i.SNIs = "10.0.0.7", nil, nil
			i.Flags = map[string]uint64{FlagBeacon: 9}
			attributed(s)
			s.DestClass = "private"
		}, Warn, "bare_ip", EffectInfo, ""},
		{"beacon + sni, not resolved: WARN (bare IP needs no SNI)", func(i *Item, s *Signals) {
			i.Names = nil
			i.Flags = map[string]uint64{FlagBeacon: 9}
			attributed(s)
			s.DestClass = "cloud_provider"
		}, Warn, "direct_to_ip", EffectWarn, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			it, s := safeEgress()
			s.FlagSources = allSources()
			c.mut(&it, &s)
			r := Evaluate(it, s)
			if r.Tier != c.want {
				t.Fatalf("tier %s, want %s; %+v", r.Tier, c.want, r.Reasons)
			}
			found := false
			for _, x := range r.Reasons {
				if x.Signal == c.reason && x.Effect == c.effect && (c.wantValue == "" || x.Value == c.wantValue) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %s/%s %q in %+v", c.reason, c.effect, c.wantValue, r.Reasons)
			}
		})
	}
}

func TestDirectToIPStates(t *testing.T) {
	cases := []struct {
		ip         string
		port       uint16
		names      []string
		attributed bool
		want       string
	}{
		{"203.0.113.5", 443, []string{"a.example.com"}, false, DirectResolved},
		{"203.0.113.5", 443, nil, true, DirectNotResolved},
		{"203.0.113.5", 443, nil, false, DirectUnavailable},
		{"192.168.1.1", 443, nil, true, DirectUnavailable},
		{"127.0.0.53", 53, nil, true, DirectUnavailable},
		{"8.8.8.8", 53, nil, true, DirectUnavailable},
		{"2001:db8::1", 443, nil, true, DirectNotResolved},
		{"fd00::1", 443, nil, true, DirectUnavailable},
		{"0.0.0.0", 443, nil, true, DirectUnavailable},
		{"not-an-ip", 443, nil, true, DirectUnavailable},
	}
	for _, c := range cases {
		if got := DirectToIP(c.ip, c.port, c.names, c.attributed); got != c.want {
			t.Fatalf("DirectToIP(%s,%d,%v,%v)=%s want %s", c.ip, c.port, c.names, c.attributed, got, c.want)
		}
	}
}
