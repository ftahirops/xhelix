package tier

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func allSources() map[string]bool {
	return map[string]bool{
		FlagTLSNoSNI: true, FlagCDNFronting: true, FlagBeacon: true, FlagIMDSUnexpected: true, FlagIntelBadIP: true,
		FlagRevshell: true, FlagWebshell: true, FlagYara: true, FlagLolbinMedium: true, FlagLolbinHigh: true, FlagShmExec: true,
	}
}

// safeEgress is an item that satisfies every SAFE precondition: an
// os_update destination whose SNI the process itself resolved, clean
// reputation, every flag source on, package-owned binary.
func safeEgress() (Item, Signals) {
	it := Item{Kind: KindEgress, Key: "egress:91.189.91.81|443", IP: "91.189.91.81", Port: 443, Proto: "tcp",
		Names: []string{"archive.ubuntu.com"}, SNIs: []string{"archive.ubuntu.com"}}
	s := Signals{
		PackageOwned: Yes, PackageOwnedDetail: "dpkg:apt",
		FlagsRecorded: true, FlagSources: allSources(),
		Reputation: &Reputation{RankLoaded: true, Ranked: true, Strength: "none"},
		DestClass:  "os_update", DestClassSource: "suffix-list:os_update",
		KnownGoodAvailable: true, BrandAvailable: true,
	}
	return it, s
}

func privateEgress() (Item, Signals) {
	it, s := safeEgress()
	it.IP, it.Port, it.Names, it.SNIs, it.Key = "10.0.0.5", 5432, nil, nil, "egress:10.0.0.5|5432"
	s.DestClass, s.DestClassSource = "private", "rfc1918"
	return it, s
}

func hasReason(r Result, signal, effect string) bool {
	for _, x := range r.Reasons {
		if x.Signal == signal && (effect == "" || x.Effect == effect) {
			return true
		}
	}
	return false
}

func TestSafeBaselines(t *testing.T) {
	for name, f := range map[string]func() (Item, Signals){"os_update": safeEgress, "private": privateEgress} {
		it, s := f()
		r := Evaluate(it, s)
		if r.Tier != Safe {
			t.Fatalf("%s: tier %s, want SAFE; reasons %+v", name, r.Tier, r.Reasons)
		}
		if r.Rubric != RubricVersion {
			t.Fatalf("rubric %q", r.Rubric)
		}
	}
	it, s := safeEgress()
	s.DestClass, s.KnownGood, s.KnownGoodCategory = "unknown", "verified", "platform"
	if r := Evaluate(it, s); r.Tier != Safe {
		t.Fatalf("knowngood-verified: %s %+v", r.Tier, r.Reasons)
	}
}

type egressCase struct {
	name   string
	mut    func(*Item, *Signals)
	want   Tier
	signal string // a reason that must be present
}

func TestEgressTriggers(t *testing.T) {
	cases := []egressCase{
		// ---- CRITICAL ----
		{"threat list", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"firehol_level1"}, []string{"threat"}
		}, Critical, "intel_threat_list"},
		{"phishing list", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"phishing_database"}, []string{"phishing"}
		}, Critical, "intel_threat_list"},
		{"spamhaus drop", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"spamhaus_drop_v4"}, []string{"threat"}
		}, Critical, "intel_threat_list"},
		{"feodo", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"abusech_feodo"}, []string{"threat"}
		}, Critical, "intel_threat_list"},
		{"tor exit", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"tor_exits"}, []string{"tor"}
		}, Critical, "tor_exit"},
		{"asn drop", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"spamhaus_asndrop"}, []string{"asn"}
		}, Critical, "asn_drop"},
		{"oracle strong", func(i *Item, s *Signals) {
			s.Reputation.OracleBlocked, s.Reputation.OracleBy = 2, []string{"quad9", "cloudflare"}
		}, Critical, "oracle_strong"},
		{"oracle moderate + nrd", func(i *Item, s *Signals) {
			s.Reputation.OracleBlocked, s.Reputation.NRD, s.Reputation.Categories = 1, true, []string{"nrd"}
		}, Critical, "oracle_moderate+weak_reputation"},
		{"oracle moderate + dga", func(i *Item, s *Signals) { s.Reputation.OracleBlocked, s.Reputation.DGAScore = 1, 0.8 }, Critical, "oracle_moderate+weak_reputation"},
		{"oracle moderate + unranked", func(i *Item, s *Signals) { s.Reputation.OracleBlocked, s.Reputation.Ranked = 1, false }, Critical, "oracle_moderate+weak_reputation"},
		{"intel bad ip flag", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagIntelBadIP: 1} }, Critical, "intel_bad_ip"},
		{"destclass intel_bad", func(i *Item, s *Signals) { s.DestClass = "intel_bad" }, Critical, "dest_class"},
		{"beacon to unknown", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagBeacon: 3}; s.DestClass = "unknown"; s.Reputation.NRD = true }, Critical, "beacon_unknown_or_bare_ip"},
		{"beacon to bare ip", func(i *Item, s *Signals) {
			i.Flags = map[string]uint64{FlagBeacon: 3}
			i.Names, i.SNIs = nil, nil
			s.FlagSources[SourceDNSAttribution] = true // bare IP established by PID-attributed DNS
			s.DestClass = "cloud_provider"
		}, Critical, "beacon_unknown_or_bare_ip"},
		{"cdn fronting flag", func(i *Item, s *Signals) {
			i.Flags = map[string]uint64{FlagCDNFronting: 1}
			s.CDNProvider = "cloudflare"
		}, Critical, "cdn_sni_dns_mismatch"},

		{"imds unexpected caller", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagIMDSUnexpected: 1}; s.IMDS = true }, Critical, "imds_unexpected_caller"},
		{"combo messaging+beacon", func(i *Item, s *Signals) {
			i.Flags = map[string]uint64{FlagBeacon: 4}
			s.HostClass, s.DestClass = "messaging_platform", "cloud_provider"
			s.Reputation.NRD = true
		}, Critical, "combo:messaging_platform+beacon"},
		{"combo no-sni + tmp exec", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagTLSNoSNI: 1}; s.TmpOrWebrootExec = true }, Critical, "combo:no_sni_tls+tmp_or_webserver_origin"},
		{"combo no-sni + webserver", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagTLSNoSNI: 1}; s.WebServerOrigin = true; s.DestClass = "unknown"; s.Reputation.NRD = true }, Critical, "combo:no_sni_tls+tmp_or_webserver_origin"},
		{"combo sensitive read + unknown dest", func(i *Item, s *Signals) {
			s.ComboSensitiveUnknownDest, s.ComboDetail, s.DestClass = true, "2026-11-29T10: read /etc/shadow", "unknown"
		}, Critical, "combo:sensitive_read+unknown_dest"},

		// ---- WARN ----
		{"cdn sni/dns mismatch (heuristic)", func(i *Item, s *Signals) {
			i.Names, i.SNIs = []string{"benign.example.org"}, []string{"evil.attacker.net"}
			s.CDNProvider, s.DestClass = "cloudflare", "cdn"
		}, Warn, "cdn_sni_dns_mismatch"},
		{"messaging platform", func(i *Item, s *Signals) { s.HostClass = "messaging_platform" }, Warn, "asset_class"},
		{"webhook", func(i *Item, s *Signals) { s.HostClass = "webhook" }, Warn, "asset_class"},
		{"no sni tls", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagTLSNoSNI: 2} }, Warn, "tls_no_sni"},
		{"bare ip tls to cdn", func(i *Item, s *Signals) {
			i.Flags = map[string]uint64{FlagTLSNoSNI: 1}
			s.CDNProvider, s.DestClass = "fastly", "cdn"
		}, Warn, "bare_ip_tls_to_cdn"},
		{"brand lookalike", func(i *Item, s *Signals) { s.BrandHigh, s.BrandDetail = true, "typosquat of paypal" }, Warn, "brand_lookalike"},
		{"beacon known dest", func(i *Item, s *Signals) { i.Flags = map[string]uint64{FlagBeacon: 1} }, Warn, "beacon"},
		{"dga high alone", func(i *Item, s *Signals) { s.Reputation.DGAScore = 0.81 }, Warn, "dga_high"},
		{"dga list", func(i *Item, s *Signals) {
			s.Reputation.Lists, s.Reputation.Categories = []string{"hagezi_dga7"}, []string{"dga"}
		}, Warn, "dga_list"},
		{"nrd alone", func(i *Item, s *Signals) { s.Reputation.NRD, s.Reputation.Lists = true, []string{"hagezi_nrd7"} }, Warn, "nrd"},
		{"oracle moderate alone", func(i *Item, s *Signals) { s.Reputation.OracleBlocked, s.Reputation.OracleBy = 1, []string{"quad9"} }, Warn, "oracle_moderate"},
		{"unknown dest non-package binary", func(i *Item, s *Signals) { s.DestClass, s.PackageOwned = "unknown", No }, Warn, "unknown_dest+non_package_binary"},
		{"unknown dest ownership unknown", func(i *Item, s *Signals) { s.DestClass, s.PackageOwned = "unknown", Unknown }, Warn, "unknown_dest+non_package_binary"},
		{"sni/dns mismatch non-cdn", func(i *Item, s *Signals) { i.Names, i.SNIs = []string{"a.example.org"}, []string{"b.other.net"} }, Warn, "sni_dns_mismatch"},

		// ---- NEUTRAL ----
		{"cdn", func(i *Item, s *Signals) { s.DestClass, s.CDNProvider = "cdn", "cloudflare" }, Neutral, "dest_class"},
		{"cloud", func(i *Item, s *Signals) { s.DestClass = "cloud_provider" }, Neutral, "dest_class"},
		{"cdn provider range only", func(i *Item, s *Signals) { s.CDNProvider = "akamai" }, Neutral, "cdn_provider"},
		{"git hosting", func(i *Item, s *Signals) { s.HostClass = "git_hosting" }, Neutral, "asset_class"},
		{"blob storage", func(i *Item, s *Signals) { s.HostClass = "blob_storage" }, Neutral, "asset_class"},
		{"telemetry", func(i *Item, s *Signals) { s.HostClass = "telemetry" }, Neutral, "asset_class"},
		{"identity provider", func(i *Item, s *Signals) { s.HostClass = "identity_provider" }, Neutral, "asset_class"},
		{"unknown dest package binary", func(i *Item, s *Signals) { s.DestClass = "unknown" }, Neutral, "dest_class"},
		{"metadata endpoint without flag", func(i *Item, s *Signals) { s.IMDS = true }, Neutral, "metadata_endpoint"},

		// ---- SAFE preconditions (each failing one => NEUTRAL) ----
		{"not package owned", func(i *Item, s *Signals) { s.PackageOwned = No }, Neutral, "package_owned"},
		{"ownership unknown", func(i *Item, s *Signals) { s.PackageOwned = Unknown }, Neutral, "package_owned"},
		{"sni without resolved name", func(i *Item, s *Signals) { i.Names = nil }, Neutral, "dns_matches_sni"},
		{"sni only related, not exact", func(i *Item, s *Signals) { i.Names = []string{"mirror.archive.ubuntu.com"} }, Neutral, "dns_matches_sni"},
		{"on any list", func(i *Item, s *Signals) { s.Reputation.Lists = []string{"some_list"} }, Neutral, "listed"},
		{"beacon source off", func(i *Item, s *Signals) { delete(s.FlagSources, FlagBeacon) }, Neutral, "beacon"},
		{"no-sni source off", func(i *Item, s *Signals) { delete(s.FlagSources, FlagTLSNoSNI) }, Neutral, "tls_no_sni"},
		{"legacy window flags", func(i *Item, s *Signals) { s.FlagsRecorded = false }, Neutral, "flags"},
		{"dns port exfil unavailable", func(i *Item, s *Signals) { i.Port, i.SNIs, i.Names = 53, nil, nil; s.DestClass = "private" }, Neutral, "dns_exfil"},
		{"not a safe destination class", func(i *Item, s *Signals) { s.DestClass = "fleet_baseline" }, Neutral, "safe_destination"},

		// ---- carve-outs ----
		{"github carve-out", func(i *Item, s *Signals) {
			i.Names, i.SNIs = []string{"raw.githubusercontent.com"}, []string{"raw.githubusercontent.com"}
			s.DestClass = "dev_registry"
		}, Neutral, "carve_out"},
		{"gist carve-out", func(i *Item, s *Signals) {
			i.Names, i.SNIs = []string{"gist.github.com"}, []string{"gist.github.com"}
			s.DestClass = "dev_registry"
		}, Neutral, "carve_out"},
		{"saas carve-out", func(i *Item, s *Signals) {
			i.Names, i.SNIs = []string{"pastebin.com"}, []string{"pastebin.com"}
			s.DestClass = "os_update"
		}, Neutral, "carve_out"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			it, s := safeEgress()
			c.mut(&it, &s)
			r := Evaluate(it, s)
			if r.Tier != c.want {
				t.Fatalf("tier %s, want %s; reasons %+v", r.Tier, c.want, r.Reasons)
			}
			if c.signal != "" && !hasReason(r, c.signal, "") {
				t.Fatalf("missing reason %q in %+v", c.signal, r.Reasons)
			}
		})
	}
}

func TestCarveOutPackageManagerException(t *testing.T) {
	it, s := safeEgress()
	it.Names, it.SNIs = []string{"objects.githubusercontent.com"}, []string{"objects.githubusercontent.com"}
	s.DestClass = "dev_registry"
	if r := Evaluate(it, s); r.Tier == Safe {
		t.Fatalf("github must not be SAFE for a non package manager: %+v", r.Reasons)
	}
	s.PackageManager = true
	if r := Evaluate(it, s); r.Tier != Safe {
		t.Fatalf("package manager to github: %s %+v", r.Tier, r.Reasons)
	}
	// Messaging stays WARN even for a package manager.
	s.HostClass = "messaging_platform"
	if r := Evaluate(it, s); r.Tier != Warn {
		t.Fatalf("messaging for package manager: %s", r.Tier)
	}
}

func TestSharedCDNNeverSafe(t *testing.T) {
	it, s := safeEgress()
	s.CDNProvider = "cloudflare"
	if r := Evaluate(it, s); r.Tier == Safe {
		t.Fatal("CDN edge must never be SAFE")
	}
	it, s = safeEgress()
	s.DestClass = "cloud_provider"
	s.KnownGood = "verified"
	if r := Evaluate(it, s); r.Tier == Safe {
		t.Fatal("cloud edge must never be SAFE even if knowngood")
	}
}

// TestUnknownDataNeverSafe: every signal missing at once and one at a time
// can never yield SAFE, and each missing one is named.
func TestUnknownDataNeverSafe(t *testing.T) {
	it, _ := safeEgress()
	r := Evaluate(it, Signals{})
	if r.Tier == Safe {
		t.Fatalf("zero signals produced SAFE: %+v", r.Reasons)
	}
	for _, sig := range []string{"reputation", "flags", "dest_class", "package_owned"} {
		if !hasReason(r, sig, EffectUnavailable) {
			t.Fatalf("missing 'signal unavailable' reason for %s: %+v", sig, r.Reasons)
		}
	}
	strip := map[string]func(*Item, *Signals){
		"reputation": func(_ *Item, s *Signals) { s.Reputation = nil },
		"destclass":  func(_ *Item, s *Signals) { s.DestClass = "" },
		"ownership":  func(_ *Item, s *Signals) { s.PackageOwned = Unknown },
		"flags":      func(_ *Item, s *Signals) { s.FlagsRecorded = false },
		"sources":    func(_ *Item, s *Signals) { s.FlagSources = map[string]bool{} },
		"names":      func(i *Item, _ *Signals) { i.Names = nil },
	}
	for name, f := range strip {
		it, s := safeEgress()
		f(&it, &s)
		r := Evaluate(it, s)
		if r.Tier == Safe {
			t.Fatalf("%s missing still SAFE: %+v", name, r.Reasons)
		}
		found := false
		for _, x := range r.Reasons {
			if x.Effect == EffectUnavailable || x.Effect == EffectNeutral {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: no unavailable reason listed", name)
		}
	}
}

func TestMaxOverTriggers(t *testing.T) {
	it, s := safeEgress()
	s.HostClass = "messaging_platform"                                                   // WARN
	s.Reputation.Lists, s.Reputation.Categories = []string{"tor_exits"}, []string{"tor"} // CRITICAL
	s.DestClass = "cdn"                                                                  // NEUTRAL
	r := Evaluate(it, s)
	if r.Tier != Critical || !hasReason(r, "asset_class", EffectWarn) || !hasReason(r, "tor_exit", EffectCritical) {
		t.Fatalf("max-over-triggers: %s %+v", r.Tier, r.Reasons)
	}
}

func TestDeterministic(t *testing.T) {
	it, s := safeEgress()
	s.Reputation.Lists = []string{"z", "a", "m"}
	s.Reputation.Categories = []string{"nrd"}
	s.Reputation.NRD = true
	a, b := Evaluate(it, s), Evaluate(it, s)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("not deterministic")
	}
	if !hasReason(a, "nrd", EffectWarn) || !strings.Contains(a.Reasons[len(a.Reasons)-1].Value, "not recorded") {
		t.Fatalf("%+v", a.Reasons)
	}
}

func TestExecTiers(t *testing.T) {
	base := Signals{FlagsRecorded: true, FlagSources: allSources()}
	cases := []struct {
		name  string
		item  Item
		sig   Signals
		want  Tier
		cause string
	}{
		{"ordinary child", Item{Kind: KindExec, Path: "/usr/bin/convert"}, base, Neutral, "kind"},
		{"revshell", Item{Kind: KindExec, Path: "/bin/sh", Flags: map[string]uint64{FlagRevshell: 1}}, base, Critical, "revshell"},
		{"webshell argv", Item{Kind: KindExec, Path: "/usr/bin/php", Flags: map[string]uint64{FlagWebshell: 1}}, base, Critical, "webshell_argv"},
		{"yara", Item{Kind: KindExec, Path: "/usr/bin/x", Flags: map[string]uint64{FlagYara: 1}}, base, Critical, "yara"},
		{"lolbin medium", Item{Kind: KindExec, Path: "/usr/bin/curl", Flags: map[string]uint64{FlagLolbinMedium: 1}}, base, Warn, "lolbin"},
		{"lolbin high", Item{Kind: KindExec, Path: "/usr/bin/curl", Flags: map[string]uint64{FlagLolbinHigh: 1}}, base, Warn, "lolbin"},
		{"shm exec", Item{Kind: KindExec, Path: "/dev/shm/x", Flags: map[string]uint64{FlagShmExec: 1}}, base, Warn, "shm_exec"},
		{"exec from tmp", Item{Kind: KindExec, Path: "/tmp/.x/kworker"}, base, Warn, "exec_from_tmp_or_webroot"},
		{"exec from webroot", Item{Kind: KindExec, Path: "/var/www/html/up/x"}, base, Warn, "exec_from_tmp_or_webroot"},
		{"legacy exec", Item{Kind: KindExec, Path: "/usr/bin/convert"}, Signals{}, Neutral, "flags"},
		{"yara off", Item{Kind: KindExec, Path: "/usr/bin/convert"}, Signals{FlagsRecorded: true, FlagSources: map[string]bool{FlagRevshell: true, FlagWebshell: true}}, Neutral, "yara"},
	}
	for _, c := range cases {
		r := Evaluate(c.item, c.sig)
		if r.Tier != c.want || !hasReason(r, c.cause, "") {
			t.Fatalf("%s: %s %+v", c.name, r.Tier, r.Reasons)
		}
	}
}

func TestFileSecretDBInboundTiers(t *testing.T) {
	cases := []struct {
		name string
		item Item
		sig  Signals
		want Tier
	}{
		{"config read", Item{Kind: KindFile, Class: "config", Reads: 3}, Signals{}, Neutral},
		{"log write", Item{Kind: KindFile, Class: "log_sink", Writes: 3}, Signals{}, Neutral},
		{"persistence write", Item{Kind: KindFile, Class: "persistence_surface", Writes: 1}, Signals{}, Warn},
		{"secret write", Item{Kind: KindFile, Class: "secret_file", Writes: 1}, Signals{}, Warn},
		{"secret read", Item{Kind: KindFile, Class: "secret_file", Reads: 1}, Signals{}, Warn},
		{"secret read + unknown dest", Item{Kind: KindFile, Class: "secret_file", Reads: 1}, Signals{ComboSensitiveUnknownDest: true, ComboDetail: "x"}, Critical},
		{"secret access", Item{Kind: KindSecret, Class: "secret_file"}, Signals{}, Warn},
		{"secret access + unknown dest", Item{Kind: KindSecret, Class: "secret_file"}, Signals{ComboSensitiveUnknownDest: true}, Critical},
		{"db op", Item{Kind: KindDB}, Signals{}, Neutral},
		{"inbound", Item{Kind: KindInbound, LocalPort: 443, PeerClass: "public"}, Signals{}, Neutral},
	}
	for _, c := range cases {
		if r := Evaluate(c.item, c.sig); r.Tier != c.want {
			t.Fatalf("%s: %s want %s %+v", c.name, r.Tier, c.want, r.Reasons)
		}
	}
	// Non-egress items are never SAFE, even with perfect signals.
	_, s := safeEgress()
	for _, k := range []Kind{KindInbound, KindExec, KindFile, KindDB} {
		if r := Evaluate(Item{Kind: k, Path: "/usr/bin/true", Class: "config"}, s); r.Tier == Safe {
			t.Fatalf("%s item SAFE", k)
		}
	}
}

func TestTierText(t *testing.T) {
	for _, x := range []Tier{Safe, Neutral, Warn, Critical} {
		raw, _ := json.Marshal(x)
		var back Tier
		if err := json.Unmarshal(raw, &back); err != nil || back != x {
			t.Fatalf("%s round trip: %v %s", x, err, raw)
		}
	}
	if _, err := ParseTier("EARN"); err == nil {
		t.Fatal("unknown tier accepted")
	}
	if Safe >= Neutral || Neutral >= Warn || Warn >= Critical {
		t.Fatal("tier order")
	}
}

func TestPathHelpers(t *testing.T) {
	if !IsWebServerPath("/usr/sbin/php-fpm8.1") || !IsWebServerPath("/usr/sbin/nginx") || IsWebServerPath("/usr/bin/python3") {
		t.Fatal("webserver detection")
	}
	if !IsPackageManager("/usr/bin/apt-get", Yes) || !IsPackageManager("/usr/lib/apt/methods/https", Yes) || IsPackageManager("/usr/sbin/nginx", Yes) || IsPackageManager("/usr/bin/apt-get", Unknown) {
		t.Fatal("package manager detection")
	}
}
