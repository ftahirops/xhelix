package tier

import "testing"

// Review fix 1: an egress item without resolved names is only "bare IP"
// when a PID-attributed DNS source was active for every window. Today no
// such source exists, so a periodic OS-update / known-good beacon (apt to
// a mirror classified by CIDR, no names recorded) must not be CRITICAL.
func TestBeaconWithoutDNSAttributionIsNotBareIP(t *testing.T) {
	for name, mut := range map[string]func(*Item, *Signals){
		"os_update by cidr": func(i *Item, s *Signals) { s.DestClass, s.DestClassSource = "os_update", "cidr:ubuntu" },
		"knowngood cloud": func(i *Item, s *Signals) {
			s.DestClass, s.KnownGood, s.KnownGoodCategory = "cloud_provider", "verified", "platform"
		},
	} {
		it, s := safeEgress()
		it.Names, it.SNIs = nil, nil
		it.Flags = map[string]uint64{FlagBeacon: 24}
		mut(&it, &s)
		r := Evaluate(it, s)
		if r.Tier != Warn {
			t.Fatalf("%s: tier %s, want WARN (bare IP unproven); reasons %+v", name, r.Tier, r.Reasons)
		}
		if !hasReason(r, "bare_ip", EffectUnavailable) {
			t.Fatalf("%s: missing 'signal unavailable: dns attribution' reason: %+v", name, r.Reasons)
		}
		// With the attribution source on for every window it is a real bare-IP beacon.
		s.FlagSources[SourceDNSAttribution] = true
		r = Evaluate(it, s)
		if name == "os_update by cidr" || name == "knowngood cloud" {
			// observed bare IP to an os_update-class / known-good destination is not CRITICAL (review fix 1)
			if r.Tier == Critical {
				t.Fatalf("%s with attribution must not be CRITICAL: %+v", name, r.Reasons)
			}
			continue
		}
		if r.Tier != Critical || !hasReason(r, "beacon_unknown_or_bare_ip", EffectCritical) {
			t.Fatalf("%s with attribution: %s %+v", name, r.Tier, r.Reasons)
		}
	}
}

// Review fix 2: no-SNI + webserver/tmp origin is capped at WARN for
// internal destinations.
func TestNoSNIComboInternalDestCappedWarn(t *testing.T) {
	for _, ip := range []string{"10.1.2.3", "192.168.1.10", "127.0.0.1", "169.254.10.1", "100.64.3.4", "fd00::1"} {
		it, s := safeEgress()
		it.IP, it.Names, it.SNIs = ip, nil, nil
		it.Flags = map[string]uint64{FlagTLSNoSNI: 3}
		s.WebServerOrigin, s.DestClass = true, "private"
		r := Evaluate(it, s)
		if r.Tier != Warn {
			t.Fatalf("%s: tier %s, want WARN; %+v", ip, r.Tier, r.Reasons)
		}
	}
	it, s := safeEgress()
	it.IP = "203.0.113.9"
	it.Flags = map[string]uint64{FlagTLSNoSNI: 3}
	s.WebServerOrigin = true
	if r := Evaluate(it, s); r.Tier != Warn {
		t.Fatalf("public dest without unknown-dest evidence: %s", r.Tier)
	}
	s.DestClass, s.Reputation.NRD = "unknown", true
	if r := Evaluate(it, s); r.Tier != Critical {
		t.Fatalf("public unknown dest + NRD name: %s", r.Tier)
	}
}

// Review fix 2: a TLS flow whose SNI could not be observed is "signal
// unavailable" for no-SNI, never clean (so never SAFE).
func TestUnobservedSNINeverSafe(t *testing.T) {
	it, s := safeEgress()
	it.Flags = map[string]uint64{FlagTLSSNIUnobserved: 1}
	r := Evaluate(it, s)
	if r.Tier == Safe || !hasReason(r, "tls_no_sni", EffectUnavailable) {
		t.Fatalf("unobserved SNI: %s %+v", r.Tier, r.Reasons)
	}
}

// Review fix 7: intel_bad_ip / imds_unexpected sources off => never SAFE.
func TestIntelAndIMDSSourceOffNeverSafe(t *testing.T) {
	for _, f := range []string{FlagIntelBadIP, FlagIMDSUnexpected} {
		it, s := safeEgress()
		delete(s.FlagSources, f) // e.g. IntelMgr nil
		r := Evaluate(it, s)
		if r.Tier == Safe {
			t.Fatalf("%s source off produced SAFE: %+v", f, r.Reasons)
		}
		found := false
		for _, x := range r.Reasons {
			found = found || x.Effect == EffectUnavailable
		}
		if !found {
			t.Fatalf("%s: no signal-unavailable reason: %+v", f, r.Reasons)
		}
	}
}

// Review fix 8: registrable domain is eTLD+1 (public suffix list).
func TestRelatedNamesPublicSuffix(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"x.co.uk", "y.co.uk", false},
		{"a.github.io", "b.github.io", false},
		{"www.example.com", "api.example.com", true},
		{"cdn.example.co.uk", "www.example.co.uk", true},
		{"example.com", "www.example.com", true},
	}
	for _, c := range cases {
		if got := relatedNames(c.a, c.b); got != c.want {
			t.Fatalf("relatedNames(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

// Review fix 11: package-manager carve-out needs the canonical path AND
// package ownership; a basename match is not enough.
func TestIsPackageManagerCanonicalOwned(t *testing.T) {
	for _, p := range []string{"/tmp/apt", "/home/u/apt-get", "/usr/local/bin/apt", "/usr/lib/apt/methods/../../../tmp/x", "/dev/shm/dpkg"} {
		if IsPackageManager(p, Yes) {
			t.Fatalf("%s accepted as package manager", p)
		}
	}
	if IsPackageManager("/usr/bin/apt", No) || IsPackageManager("/usr/bin/apt", Unknown) {
		t.Fatal("unowned apt accepted")
	}
	if !IsPackageManager("/usr/bin/apt", Yes) || !IsPackageManager("/usr/lib/apt/methods/http", Yes) {
		t.Fatal("canonical owned apt rejected")
	}
}
