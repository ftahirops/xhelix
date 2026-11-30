package tier

import "testing"

// l3.v3 review fixes: weak/missing data never raises a tier; only observed
// facts do.

func beaconNamed(name string) (Item, Signals) {
	it, s := safeEgress()
	it.IP, it.Names, it.SNIs = "198.51.100.7", []string{name}, []string{name}
	it.Flags = map[string]uint64{FlagBeacon: 12}
	s.DestClass, s.KnownGood = "unknown", ""
	s.KnownGoodAvailable = true
	return it, s
}

// api.wordpress.org-shaped: periodic callback, name resolved, destclass
// unknown, reputation fine -> WARN not CRITICAL.
func TestBeaconNamedUnknownDestIsWarn(t *testing.T) {
	for _, rep := range []*Reputation{
		{RankLoaded: true, Ranked: true, Strength: "none"},
		{RankLoaded: false}, // rank list not loaded: unknown rank
	} {
		it, s := beaconNamed("api.wordpress.org")
		s.Reputation = rep
		if r := Evaluate(it, s); r.Tier != Warn {
			t.Fatalf("rep %+v: %s %+v", rep, r.Tier, r.Reasons)
		}
	}
}

func TestBeaconNRDNamedUnknownDestIsCritical(t *testing.T) {
	it, s := beaconNamed("x7f3.example.top")
	s.Reputation = &Reputation{RankLoaded: true, Ranked: true, NRD: true}
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("%s %+v", r.Tier, r.Reasons)
	}
}

func TestBeaconKnownGoodUnavailableNeverUnknownDest(t *testing.T) {
	it, s := beaconNamed("x7f3.example.top")
	s.Reputation = &Reputation{RankLoaded: true, Ranked: true, NRD: true}
	s.KnownGoodAvailable = false
	if UnknownDest(s) {
		t.Fatal("UnknownDest true without a known-good oracle")
	}
	if r := Evaluate(it, s); r.Tier == Critical {
		t.Fatalf("CRITICAL without known-good oracle: %+v", r.Reasons)
	}
}

func bareBeacon() (Item, Signals) {
	it, s := safeEgress()
	it.IP, it.Names, it.SNIs = "198.51.100.7", nil, nil
	it.Flags = map[string]uint64{FlagBeacon: 5}
	s.DestClass = "unknown"
	s.FlagSources[SourceDNSAttribution] = true
	return it, s
}

func TestBeaconBareIPEstablishedCritical(t *testing.T) {
	it, s := bareBeacon()
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("%s %+v", r.Tier, r.Reasons)
	}
	// no attribution: bare IP not established -> not CRITICAL
	delete(s.FlagSources, SourceDNSAttribution)
	if r := Evaluate(it, s); r.Tier == Critical {
		t.Fatalf("CRITICAL without dns attribution")
	}
}

func TestBeaconBareIPKnownGoodOrOSUpdateNotCritical(t *testing.T) {
	it, s := bareBeacon()
	s.KnownGood, s.KnownGoodCategory = "verified", "platform"
	if r := Evaluate(it, s); r.Tier == Critical {
		t.Fatalf("knowngood bare-IP CRITICAL: %+v", r.Reasons)
	}
	for _, c := range []string{"os_update", "dev_registry"} {
		it, s := bareBeacon()
		s.DestClass = c
		if r := Evaluate(it, s); r.Tier == Critical {
			t.Fatalf("%s bare-IP CRITICAL: %+v", c, r.Reasons)
		}
	}
}

func TestMessagingBeaconNeedsObservedEvidence(t *testing.T) {
	it, s := beaconNamed("hooks.slack.com")
	s.HostClass, s.DestClass = "messaging_platform", "cloud_provider"
	if r := Evaluate(it, s); r.Tier != Warn {
		t.Fatalf("plain messaging+beacon: %s %+v", r.Tier, r.Reasons)
	}
	s.Reputation = &Reputation{RankLoaded: true, Ranked: true, NRD: true}
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("messaging+beacon+NRD: %s", r.Tier)
	}
	// observed bare IP
	it, s = bareBeacon()
	s.HostClass, s.DestClass = "messaging_platform", "cloud_provider"
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("messaging+beacon+bare IP: %s", r.Tier)
	}
}

func TestNoSNIWebServerNeedsEvidence(t *testing.T) {
	it, s := safeEgress()
	it.IP = "203.0.113.9"
	it.Flags = map[string]uint64{FlagTLSNoSNI: 2}
	s.WebServerOrigin = true
	if r := Evaluate(it, s); r.Tier != Warn {
		t.Fatalf("webserver no-sni to os_update dest: %s", r.Tier)
	}
	s.DestClass, s.KnownGood = "unknown", ""
	if r := Evaluate(it, s); r.Tier != Warn { // unknown dest but named, no weak name
		t.Fatalf("unknown named dest, no weak evidence: %s", r.Tier)
	}
	// observed bare IP + unknown dest
	it.Names, it.SNIs = nil, nil
	s.FlagSources[SourceDNSAttribution] = true
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("bare IP unknown dest: %s", r.Tier)
	}
	// tmp/webroot exec keeps its own CRITICAL
	it, s = safeEgress()
	it.Flags = map[string]uint64{FlagTLSNoSNI: 2}
	s.TmpOrWebrootExec = true
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("tmp exec no-sni: %s", r.Tier)
	}
}

func TestCDNMismatchTierTimeWarnObservedFlagCritical(t *testing.T) {
	it, s := safeEgress()
	it.Names, it.SNIs = []string{"benign.example.org"}, []string{"evil.attacker.net"}
	s.CDNProvider, s.DestClass = "cloudflare", "cdn"
	if r := Evaluate(it, s); r.Tier != Warn {
		t.Fatalf("heuristic mismatch: %s", r.Tier)
	}
	it.Flags = map[string]uint64{FlagCDNFronting: 1}
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("observed fronting flag: %s", r.Tier)
	}
}

func TestComboWeakIsWarn(t *testing.T) {
	it := Item{Kind: KindFile, Class: "secret_file", Reads: 1}
	if r := Evaluate(it, Signals{ComboSensitiveUnknownDestWeak: true, ComboDetail: "x"}); r.Tier != Warn {
		t.Fatalf("weak combo: %s", r.Tier)
	}
}
