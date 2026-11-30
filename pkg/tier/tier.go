// Package tier is the Phase L3 tier rubric: a pure, deterministic function
// from one learned item (an outbound destination, inbound bucket, exec,
// file access, DB operation or secret access of a (systemd unit, exe
// sha256) profile) plus the signals known about it to one of four tiers,
// SAFE / NEUTRAL / WARN / CRITICAL, with every reason that contributed.
//
// It implements docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW_2026-11-29.md §6.2
// (max over triggers) under the owner decisions of §8a:
//
//   - Tiering is EVIDENCE ONLY. Nothing in this package (or its callers)
//     changes a policy, an allowlist or enforcement.
//   - CRITICAL can never be allowed into policy; the caller opens a learning
//     incident and raises an alert for it.
//   - Missing signal data never raises an item to SAFE: an unavailable SAFE
//     precondition caps the item at NEUTRAL and is listed as a reason
//     ("signal unavailable: X").
//
// The package has no I/O and no global state except the item log
// (itemlog.go) and the dpkg ownership oracle (dpkg.go), which are separate.
package tier

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// RubricVersion is recorded with every tier so a later rubric change is
// visible in the item log (a re-tier under a new rubric is a tier change).
//
// l3.v2 (Phase L2.5): the direct_to_ip signal (WARN for a public
// destination the process did not resolve while its DNS was observed), and
// "bare IP" requires a public, non-DNS destination.
//
// l3.v3 (review fixes, owner policy "weak/missing data never raises a
// tier"): beacon CRITICAL needs an OBSERVED bare-IP, or a known-good-checked
// unknown destination plus a weak name; combo:messaging_platform+beacon,
// no_sni_tls+webserver_origin and the sensitive_read+unknown_dest combo
// need the same observed evidence (else WARN); tier-time
// cdn_sni_dns_mismatch (relatedNames heuristic) is WARN, only the
// connect-time observed fronting flag stays CRITICAL.
const RubricVersion = "l3.v3"

// Tier is ordered: SAFE < NEUTRAL < WARN < CRITICAL. Zero is "untiered".
type Tier uint8

const (
	Untiered Tier = iota
	Safe
	Neutral
	Warn
	Critical
)

var tierNames = [...]string{"", "SAFE", "NEUTRAL", "WARN", "CRITICAL"}

func (t Tier) String() string {
	if int(t) < len(tierNames) {
		return tierNames[t]
	}
	return "INVALID"
}

// ParseTier accepts SAFE/NEUTRAL/WARN/CRITICAL (any case).
func ParseTier(s string) (Tier, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "SAFE":
		return Safe, nil
	case "NEUTRAL":
		return Neutral, nil
	case "WARN":
		return Warn, nil
	case "CRITICAL":
		return Critical, nil
	}
	return Untiered, fmt.Errorf("unknown tier %q (want SAFE, NEUTRAL, WARN or CRITICAL)", s)
}

func (t Tier) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

func (t *Tier) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*t = Untiered
		return nil
	}
	v, err := ParseTier(string(b))
	if err != nil {
		return err
	}
	*t = v
	return nil
}

// Kind of learned item.
type Kind string

const (
	KindEgress  Kind = "egress"
	KindInbound Kind = "inbound"
	KindExec    Kind = "exec"
	KindFile    Kind = "file"
	KindDB      Kind = "db"
	KindSecret  Kind = "secret"
)

// Reason effects.
const (
	EffectCritical    = "CRITICAL"    // raises to CRITICAL
	EffectWarn        = "WARN"        // raises to WARN
	EffectNeutral     = "NEUTRAL"     // caps at NEUTRAL (never SAFE)
	EffectSafe        = "SAFE"        // satisfies one SAFE precondition
	EffectUnavailable = "unavailable" // data missing; never SAFE if it is a SAFE precondition
	EffectInfo        = "info"        // context only
)

// Reason is one signal that contributed to (or was missing from) a tier.
type Reason struct {
	Signal string `json:"signal"`
	Value  string `json:"value,omitempty"`
	Effect string `json:"effect"`
}

// Tri is a three-valued fact: unknown is distinct from false.
type Tri uint8

const (
	Unknown Tri = iota
	No
	Yes
)

func (t Tri) String() string {
	switch t {
	case No:
		return "no"
	case Yes:
		return "yes"
	}
	return "unknown"
}

// L1 signal flag names (pkg/baseline records them per destination / exec).
const (
	FlagTLSNoSNI       = "tls_no_sni"
	FlagCDNFronting    = "cdn_fronting"
	FlagBeacon         = "beacon"
	FlagIMDSUnexpected = "imds_unexpected"
	FlagIntelBadIP     = "intel_bad_ip"
	FlagRevshell       = "revshell"
	FlagWebshell       = "webshell_argv"
	FlagYara           = "yara"
	FlagLolbinMedium   = "lolbin_medium"
	FlagLolbinHigh     = "lolbin_high"
	FlagShmExec        = "shm_exec"
	// FlagTLSSNIUnobserved counts TLS-port flows of the item whose SNI could
	// not be observed (flow not tracked from connect while the dpi sniffer
	// ran, or a port the sniffer does not capture). The no-SNI verdict of
	// such an item is "signal unavailable", never "clean".
	FlagTLSSNIUnobserved = "tls_sni_unobserved"
	SourceFlagsRecorded  = "flags_v1" // marker: the window was recorded with L3 flag extraction
	// SourceDNSAttribution is a source-only bit (never a flag): every
	// outbound event to a public destination in the window came from a
	// process generation whose DNS resolution was OBSERVED through the
	// kernel capture path (Phase L2.5: ≥1 attributed DNS response within the
	// tracker horizon, no capture loss), so an egress item without resolved
	// names really was not resolved by the process. Without it an empty
	// Names list only means "no attribution", never "bare IP".
	SourceDNSAttribution = "dns_attribution"
)

// Item is one learned behaviour with its accumulated evidence.
type Item struct {
	Kind Kind   `json:"kind"`
	Key  string `json:"key"`

	// Egress.
	IP    string   `json:"ip,omitempty"`
	Port  uint16   `json:"port,omitempty"`
	Proto string   `json:"proto,omitempty"`
	Names []string `json:"names,omitempty"` // DNS names THIS process resolved to IP
	SNIs  []string `json:"snis,omitempty"`

	// Inbound.
	LocalPort uint16 `json:"local_port,omitempty"`
	PeerClass string `json:"peer_class,omitempty"`

	// Exec.
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`

	// File / secret.
	Class  string `json:"class,omitempty"` // assetclass path class or secrettaint class
	Reads  uint64 `json:"reads,omitempty"`
	Writes uint64 `json:"writes,omitempty"`

	// Flags are L1 signal flags observed on this item (name -> count).
	Flags map[string]uint64 `json:"flags,omitempty"`
}

// Reputation is the merged offline reputation of an egress item (its IP
// and every resolved name / SNI). Only cached/offline data: tiering never
// triggers an oracle query.
type Reputation struct {
	Lists         []string `json:"lists,omitempty"`
	Categories    []string `json:"categories,omitempty"` // threat, phishing, tor, nrd, dga, asn, ...
	OracleBlocked int      `json:"oracle_blocked,omitempty"`
	OracleBy      []string `json:"oracle_by,omitempty"`
	DGAScore      float64  `json:"dga_score,omitempty"`
	NRD           bool     `json:"nrd,omitempty"`
	RankLoaded    bool     `json:"rank_loaded,omitempty"`
	Ranked        bool     `json:"ranked,omitempty"` // all queried names ranked
	Strength      string   `json:"strength,omitempty"`
}

// DGAHigh mirrors domainrep.DGAHigh.
const DGAHigh = 0.7

func (r *Reputation) hasCat(c string) bool {
	for _, x := range r.Categories {
		if x == c {
			return true
		}
	}
	return false
}

// Signals is everything known about an item beyond its own evidence.
// Zero values mean "unavailable" where documented; the rubric never treats
// an unavailable SAFE precondition as satisfied.
type Signals struct {
	// Profile context.
	PackageOwned       Tri    // binary is owned by an installed package and its digest matches
	PackageOwnedDetail string // e.g. "dpkg:nginx-core" or why unknown
	PackageManager     bool   // the caller is a package manager (carve-out exception)
	WebServerOrigin    bool   // the profile is a web server / app server binary
	TmpOrWebrootExec   bool   // the profile executes (or was executed) from /tmp-like or a webroot

	// FlagSources lists L1 detector sources that were active for EVERY
	// window containing this item. FlagsRecorded=false means at least one
	// window predates L3 flag extraction: every flag is then unavailable.
	FlagsRecorded bool
	FlagSources   map[string]bool

	// Egress destination context.
	Reputation         *Reputation // nil: reputation service unavailable
	DestClass          string      // destclass class; "" unavailable
	DestClassSource    string
	KnownGood          string // "verified" | "likely" | ""
	KnownGoodCategory  string
	KnownGoodAvailable bool
	HostClass          string // assetclass host class ("" = none)
	CDNProvider        string // cdndetect provider ("" = not a CDN range)
	BrandHigh          bool
	BrandDetail        string
	BrandAvailable     bool
	IMDS               bool // destination is a cloud metadata endpoint

	// Same-window combo: a sensitive path / secret read and an unknown
	// destination in the same (profile, hour) window.
	ComboSensitiveUnknownDest bool
	// ComboSensitiveUnknownDestWeak: same-window sensitive read + a
	// destination that is unknown-but-named with no observed weak-name /
	// bare-IP / threat evidence. WARN only (owner policy).
	ComboSensitiveUnknownDestWeak bool
	ComboDetail                   string
}

// Result is the tier of one item.
type Result struct {
	Tier    Tier     `json:"tier"`
	Reasons []Reason `json:"reasons"`
	Rubric  string   `json:"rubric"`
}

// TLSPorts are the destination ports treated as TLS (snicheck defaults).
var TLSPorts = map[uint16]bool{443: true, 8443: true, 853: true, 993: true, 995: true}

// DNSPorts are destination ports on which DNS exfiltration applies.
var DNSPorts = map[uint16]bool{53: true}

type eval struct {
	tier       Tier
	reasons    []Reason
	safeBlocks int // SAFE preconditions not met / unavailable
}

func (e *eval) add(signal, value, effect string) {
	e.reasons = append(e.reasons, Reason{Signal: signal, Value: value, Effect: effect})
	switch effect {
	case EffectCritical:
		e.raise(Critical)
	case EffectWarn:
		e.raise(Warn)
	case EffectNeutral, EffectUnavailable:
		e.safeBlocks++
	}
}

// block records an unmet SAFE precondition without being a NEUTRAL cue.
func (e *eval) block(signal, value string) {
	e.reasons = append(e.reasons, Reason{Signal: signal, Value: value, Effect: EffectNeutral})
	e.safeBlocks++
}

func (e *eval) raise(t Tier) {
	if t > e.tier {
		e.tier = t
	}
}

// Evaluate applies the rubric. It is pure and deterministic: the same item
// and signals always produce the same tier and the same ordered reasons.
func Evaluate(it Item, s Signals) Result {
	e := &eval{}
	switch it.Kind {
	case KindEgress:
		evalEgress(e, it, s)
	case KindInbound:
		e.block("kind", "inbound items are at most NEUTRAL (no SAFE rule for inbound in §6.2; raw peer IPs are not retained, only buckets)")
	case KindExec:
		evalExec(e, it, s)
	case KindFile:
		evalFile(e, it, s)
	case KindDB:
		e.block("kind", "database operations are at most NEUTRAL (no SAFE rule for DB ops in §6.2)")
	case KindSecret:
		e.add("secret_access", it.Class, EffectWarn)
		evalCombo(e, s)
	default:
		e.add("kind", "unknown item kind "+string(it.Kind), EffectUnavailable)
	}
	if e.tier == Untiered {
		if e.safeBlocks == 0 && it.Kind == KindEgress {
			e.tier = Safe
		} else {
			e.tier = Neutral
		}
	}
	return Result{Tier: e.tier, Reasons: e.reasons, Rubric: RubricVersion}
}

func flagN(it Item, f string) uint64 { return it.Flags[f] }

// flagState reports a recorded flag: (count, available).
func flagState(it Item, s Signals, f string) (uint64, bool) {
	n := flagN(it, f)
	return n, s.FlagsRecorded && s.FlagSources[f]
}

var webServerComms = []string{"nginx", "apache2", "httpd", "php-fpm", "php-cgi", "php", "lighttpd", "caddy", "openresty", "uwsgi", "gunicorn"}

// IsWebServerPath reports whether an executable path looks like a web or
// application server (the §6.2 "webserver origin").
func IsWebServerPath(p string) bool {
	b := p
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		b = p[i+1:]
	}
	b = strings.ToLower(b)
	for _, w := range webServerComms {
		if b == w || strings.HasPrefix(b, w+"-") || strings.HasPrefix(b, w+"_") || strings.HasPrefix(b, w) && len(b) > len(w) && b[len(w)] >= '0' && b[len(w)] <= '9' {
			return true
		}
	}
	return false
}

// IsTmpOrWebrootPath reports /tmp-like and webroot executable locations.
func IsTmpOrWebrootPath(p string) bool {
	for _, pre := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/var/www/", "/srv/www/", "/usr/share/nginx/html/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// carve-out hosts: never SAFE unless the caller is a package manager.
var carveOutSuffixes = []string{
	"github.com", "githubusercontent.com", "github.io", "gist.github.com",
	"pastebin.com", "paste.ee", "hastebin.com", "transfer.sh", "ntfy.sh",
	"telegram.org", "t.me", "discord.com", "discordapp.com", "discord.gg", "slack.com",
	"drive.google.com", "docs.google.com", "dropbox.com", "dropboxusercontent.com",
	"onedrive.live.com", "1drv.ms", "webhook.site", "pipedream.net", "ngrok.io", "ngrok-free.app",
}

func hostHasSuffix(h, suf string) bool {
	return h == suf || strings.HasSuffix(h, "."+suf)
}

func carvedOut(hosts []string) string {
	for _, h := range hosts {
		for _, suf := range carveOutSuffixes {
			if hostHasSuffix(h, suf) {
				return h
			}
		}
	}
	return ""
}

// registrable is the public-suffix registrable domain (eTLD+1), so
// x.co.uk / y.co.uk and a.github.io / b.github.io are different owners.
// "" when it cannot be derived (the name is itself a public suffix, an IP
// or malformed): such names are only related by exact/suffix match.
func registrable(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	r, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	return r
}

// relatedNames is the relaxed SNI/DNS match used for the fronting test:
// exact, suffix containment, or the same registrable domain (eTLD+1).
func relatedNames(a, b string) bool {
	if a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a) {
		return true
	}
	ra := registrable(a)
	return ra != "" && ra == registrable(b)
}

func joinList(v []string) string {
	c := append([]string(nil), v...)
	sort.Strings(c)
	return strings.Join(c, ",")
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// isPrivateIP: RFC1918/ULA, loopback, link-local and CGNAT (100.64/10).
func isPrivateIP(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && (p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() || p.IsLinkLocalMulticast() || cgnat.Contains(p))
}

// IsPublicDestination reports a destination the direct-to-IP question
// applies to: a valid, non-private, non-unspecified/multicast address on a
// non-DNS port (a resolver is configured by IP; it is never "resolved").
func IsPublicDestination(ip string, port uint16) bool {
	p := net.ParseIP(ip)
	if p == nil || DNSPorts[port] || isPrivateIP(ip) || p.IsUnspecified() || p.IsMulticast() || p.IsInterfaceLocalMulticast() {
		return false
	}
	return true
}

// Direct-to-IP states of an egress destination (Phase L2.5 L1 feature).
const (
	// DirectResolved: the process resolved a name to this IP.
	DirectResolved = "resolved_by_process"
	// DirectNotResolved: no resolved name although the process's DNS was
	// observed through the captured path for every window of the item.
	DirectNotResolved = "not_resolved_observed"
	// DirectUnavailable: no name, and DNS attribution was not observed for
	// every window (DoH / nscd / nss-resolve varlink are invisible), or the
	// destination is private / a DNS port (not evaluated).
	DirectUnavailable = "unavailable"
)

// DirectToIP classifies an egress destination. dnsAttributed means the
// dns_attribution source bit held for every window containing the item.
func DirectToIP(ip string, port uint16, names []string, dnsAttributed bool) string {
	switch {
	case len(names) > 0:
		return DirectResolved
	case dnsAttributed && IsPublicDestination(ip, port):
		return DirectNotResolved
	}
	return DirectUnavailable
}

// UnknownDest: destclass says unknown AND the known-good check actually ran
// and found nothing. Without a known-good oracle the destination is merely
// unchecked, never "unknown".
func UnknownDest(s Signals) bool {
	return s.DestClass == "unknown" && s.KnownGoodAvailable && s.KnownGood == ""
}

// WeakName reports an observed weak-name fact: NRD, high DGA score, a
// loaded rank list that does not rank it, a cached oracle block or a
// threat/phishing list hit. nil reputation (unavailable) is never weak.
func WeakName(r *Reputation) bool {
	if r == nil {
		return false
	}
	return r.NRD || r.DGAScore >= DGAHigh || (r.RankLoaded && !r.Ranked) || r.OracleBlocked > 0 || r.hasCat("threat") || r.hasCat("phishing")
}

func evalCombo(e *eval, s Signals) {
	if s.ComboSensitiveUnknownDest {
		e.add("combo:sensitive_read+unknown_dest", s.ComboDetail, EffectCritical)
	} else if s.ComboSensitiveUnknownDestWeak {
		e.add("combo:sensitive_read+unknown_dest", "capped WARN: "+s.ComboDetail, EffectWarn)
	}
}

func evalEgress(e *eval, it Item, s Signals) {
	hosts := append(append([]string(nil), it.SNIs...), it.Names...)
	// Names exist only when a PID-attributed DNS source fed connstate. An
	// item without names is a bare-IP connect only if such a source was
	// active for every window of the item; otherwise "bare IP" is unknown
	// and can never raise the tier.
	noHost := len(it.Names) == 0 && len(it.SNIs) == 0
	dnsAttributed := s.FlagsRecorded && s.FlagSources[SourceDNSAttribution]
	direct := DirectToIP(it.IP, it.Port, it.Names, dnsAttributed)
	// Bare IP (the beacon CRITICAL path): no name, no SNI, and the process
	// demonstrably resolved through the observed path without resolving this
	// public destination.
	bareIP := noHost && direct == DirectNotResolved
	tlsPort := TLSPorts[it.Port] && it.Proto != "udp"

	// ---- reputation (offline feeds + cached oracle results) ----
	if r := s.Reputation; r == nil {
		e.add("reputation", "reputation service unavailable", EffectUnavailable)
	} else {
		if r.hasCat("threat") || r.hasCat("phishing") {
			e.add("intel_threat_list", joinList(r.Lists), EffectCritical)
		}
		if r.hasCat("tor") {
			e.add("tor_exit", joinList(r.Lists), EffectCritical)
		}
		if r.hasCat("asn") {
			e.add("asn_drop", joinList(r.Lists), EffectCritical)
		}
		weakRep := r.NRD || r.DGAScore >= DGAHigh || (r.RankLoaded && !r.Ranked)
		switch {
		case r.OracleBlocked >= 2:
			e.add("oracle_strong", joinList(r.OracleBy), EffectCritical)
		case r.OracleBlocked == 1 && weakRep:
			e.add("oracle_moderate+weak_reputation", fmt.Sprintf("%s nrd=%v dga=%.2f ranked=%v", joinList(r.OracleBy), r.NRD, r.DGAScore, r.Ranked || !r.RankLoaded), EffectCritical)
		case r.OracleBlocked == 1:
			e.add("oracle_moderate", joinList(r.OracleBy), EffectWarn)
		}
		if r.hasCat("dga") {
			e.add("dga_list", joinList(r.Lists), EffectWarn)
		}
		if r.DGAScore >= DGAHigh {
			e.add("dga_high", strconv.FormatFloat(r.DGAScore, 'f', 2, 64), EffectWarn)
		}
		if r.NRD {
			e.add("nrd", joinList(r.Lists), EffectWarn)
		}
		if len(r.Lists) > 0 {
			e.block("listed", joinList(r.Lists))
		} else {
			e.reasons = append(e.reasons, Reason{Signal: "intel", Value: "not on any loaded list or cached oracle block (absence is weak evidence)", Effect: EffectInfo})
		}
	}

	// ---- L1 per-destination flags ----
	if !s.FlagsRecorded {
		e.add("flags", "signal unavailable: window(s) recorded before L3 flag extraction", EffectUnavailable)
	}
	if n, ok := flagState(it, s, FlagIntelBadIP); n > 0 {
		e.add("intel_bad_ip", strconv.FormatUint(n, 10), EffectCritical)
	} else if !ok && s.FlagsRecorded {
		e.add("intel_bad_ip", "signal unavailable: intel feed off", EffectUnavailable)
	}
	if n, ok := flagState(it, s, FlagCDNFronting); n > 0 {
		e.add("cdn_sni_dns_mismatch", "fronting observed at connect ("+strconv.FormatUint(n, 10)+")", EffectCritical)
	} else if !ok && s.FlagsRecorded && s.CDNProvider != "" {
		// CDN destinations are never SAFE anyway; listed, not capping.
		e.reasons = append(e.reasons, Reason{Signal: "cdn_fronting", Value: "signal unavailable: cdndetect DNS cache off", Effect: EffectInfo})
	}
	if n, ok := flagState(it, s, FlagIMDSUnexpected); n > 0 {
		e.add("imds_unexpected_caller", strconv.FormatUint(n, 10), EffectCritical)
	} else if !ok && s.FlagsRecorded {
		e.add("imds_unexpected_caller", "signal unavailable: imds detector off", EffectUnavailable)
	}

	unknownDest := UnknownDest(s)
	weakName := !noHost && WeakName(s.Reputation)
	bareCrit := bareIP && s.KnownGood == "" && s.DestClass != "os_update" && s.DestClass != "dev_registry"
	messaging := s.HostClass == "messaging_platform" || s.HostClass == "webhook"
	beaconN, beaconOK := flagState(it, s, FlagBeacon)
	if beaconN > 0 && noHost && !dnsAttributed {
		e.add("bare_ip", "signal unavailable: dns attribution (no PID-attributed DNS source for every window; bare IP not established)", EffectUnavailable)
	} else if beaconN > 0 && noHost && !bareIP {
		e.reasons = append(e.reasons, Reason{Signal: "bare_ip", Value: "not evaluated: private or DNS-port destination", Effect: EffectInfo})
	}
	switch {
	case beaconN > 0 && (bareCrit || (unknownDest && weakName)):
		e.add("beacon_unknown_or_bare_ip", fmt.Sprintf("%d periodic-callback verdicts; dest_class=%s bare_ip=%v weak_name=%v", beaconN, orUnavail(s.DestClass), bareIP, weakName), EffectCritical)
	case beaconN > 0 && messaging && (bareIP || weakName):
		e.add("combo:messaging_platform+beacon", s.HostClass, EffectCritical)
	case beaconN > 0:
		e.add("beacon", strconv.FormatUint(beaconN, 10), EffectWarn)
	case !beaconOK && s.FlagsRecorded:
		e.add("beacon", "signal unavailable: beacon detector disabled", EffectUnavailable)
	}

	noSNIN, noSNIOK := flagState(it, s, FlagTLSNoSNI)
	internalDest := isPrivateIP(it.IP)
	if tlsPort {
		switch {
		case noSNIN > 0 && (s.TmpOrWebrootExec || s.WebServerOrigin) && internalDest:
			// Internal TLS (service mesh, DB, admin APIs) is commonly
			// addressed by IP: no SNI there is not C2-shaped.
			e.add("combo:no_sni_tls+tmp_or_webserver_origin", fmt.Sprintf("capped WARN: internal destination %s (private/loopback/link-local/CGNAT); tmp_or_webroot_exec=%v webserver=%v", it.IP, s.TmpOrWebrootExec, s.WebServerOrigin), EffectWarn)
		case noSNIN > 0 && (s.TmpOrWebrootExec || (s.WebServerOrigin && unknownDest && (weakName || bareIP))):
			e.add("combo:no_sni_tls+tmp_or_webserver_origin", fmt.Sprintf("tmp_or_webroot_exec=%v webserver=%v unknown_dest=%v weak_name=%v bare_ip=%v", s.TmpOrWebrootExec, s.WebServerOrigin, unknownDest, weakName, bareIP), EffectCritical)
		case noSNIN > 0 && s.WebServerOrigin:
			e.add("combo:no_sni_tls+tmp_or_webserver_origin", "capped WARN: web-server origin without observed unknown-destination evidence (weak name / observed bare IP)", EffectWarn)
		case noSNIN > 0:
			e.add("tls_no_sni", strconv.FormatUint(noSNIN, 10), EffectWarn)
		case !noSNIOK && s.FlagsRecorded:
			e.add("tls_no_sni", "signal unavailable: snicheck off or no SNI capture (dpi)", EffectUnavailable)
		case flagN(it, FlagTLSSNIUnobserved) > 0:
			e.add("tls_no_sni", "signal unavailable: "+strconv.FormatUint(flagN(it, FlagTLSSNIUnobserved), 10)+" flow(s) not tracked from connect while dpi capture ran (or port not captured)", EffectUnavailable)
		}
		if noSNIN > 0 && s.CDNProvider != "" {
			e.add("bare_ip_tls_to_cdn", s.CDNProvider, EffectWarn)
		}
	}
	if DNSPorts[it.Port] {
		e.add("dns_exfil", "signal unavailable: dnsexfil is host-level (no process attribution)", EffectUnavailable)
	}

	evalCombo(e, s)

	// ---- direct-to-IP (Phase L2.5) ----
	// WARN alone, never CRITICAL alone; it reaches CRITICAL only through a
	// combination above (beacon + bare IP).
	switch direct {
	case DirectResolved:
		e.reasons = append(e.reasons, Reason{Signal: "direct_to_ip", Value: DirectResolved, Effect: EffectInfo})
	case DirectNotResolved:
		if s.KnownGood == "" {
			e.add("direct_to_ip", DirectNotResolved+": public destination the process did not resolve while its DNS was observed", EffectWarn)
		} else {
			e.reasons = append(e.reasons, Reason{Signal: "direct_to_ip", Value: DirectNotResolved + " (knowngood-" + s.KnownGood + " destination)", Effect: EffectInfo})
		}
	default:
		v := "signal unavailable: dns attribution not observed for every window"
		if !IsPublicDestination(it.IP, it.Port) {
			v = "not evaluated: private or DNS-port destination"
		}
		e.reasons = append(e.reasons, Reason{Signal: "direct_to_ip", Value: v, Effect: EffectInfo})
	}

	// ---- SNI vs resolved DNS ----
	if len(it.SNIs) > 0 {
		if len(it.Names) == 0 {
			e.add("dns_matches_sni", "signal unavailable: no resolved DNS name recorded for this process (SNI-only trust refused)", EffectUnavailable)
		} else {
			exact, related := true, true
			for _, sni := range it.SNIs {
				ex, rel := false, false
				for _, n := range it.Names {
					if n == sni {
						ex = true
					}
					if relatedNames(n, sni) {
						rel = true
					}
				}
				exact = exact && ex
				related = related && rel
			}
			cdn := s.CDNProvider != "" || s.DestClass == "cdn"
			switch {
			case !related && cdn:
				// relatedNames is a heuristic, not an observed fronting
				// fact: WARN (FlagCDNFronting above stays CRITICAL).
				e.add("cdn_sni_dns_mismatch", "sni="+joinList(it.SNIs)+" dns="+joinList(it.Names)+" (heuristic; not an observed fronting flag)", EffectWarn)
			case !related:
				e.add("sni_dns_mismatch", "sni="+joinList(it.SNIs)+" dns="+joinList(it.Names), EffectWarn)
			case !exact:
				e.block("dns_matches_sni", "related but not exact: sni="+joinList(it.SNIs)+" dns="+joinList(it.Names))
			default:
				e.add("dns_matches_sni", "true", EffectSafe)
			}
		}
	}

	// ---- asset / brand / metadata ----
	if messaging {
		e.add("asset_class", s.HostClass, EffectWarn)
	}
	if s.BrandHigh {
		e.add("brand_lookalike", s.BrandDetail, EffectWarn)
	} else if !s.BrandAvailable && len(hosts) > 0 {
		e.reasons = append(e.reasons, Reason{Signal: "brand_lookalike", Value: "signal unavailable", Effect: EffectInfo})
	}
	if s.IMDS {
		e.block("metadata_endpoint", "cloud metadata endpoint is never SAFE")
	}
	switch s.HostClass {
	case "git_hosting", "blob_storage", "telemetry", "identity_provider":
		e.add("asset_class", s.HostClass, EffectNeutral)
	}

	// ---- destination class ----
	ownedNo := s.PackageOwned != Yes
	safeBase := false
	switch s.DestClass {
	case "":
		e.add("dest_class", "signal unavailable", EffectUnavailable)
	case "intel_bad":
		e.add("dest_class", "intel_bad ("+s.DestClassSource+")", EffectCritical)
	case "private":
		e.add("dest_class", "private", EffectSafe)
		safeBase = true
	case "os_update", "dev_registry":
		e.add("dest_class", s.DestClass+" ("+s.DestClassSource+")", EffectSafe)
		safeBase = true
	case "cdn", "cloud_provider":
		e.add("dest_class", s.DestClass+": shared CDN/cloud edge is never SAFE", EffectNeutral)
	case "unknown":
		switch {
		case s.KnownGood == "" && ownedNo:
			e.add("unknown_dest+non_package_binary", "dest_class=unknown package_owned="+s.PackageOwned.String(), EffectWarn)
		case s.KnownGood == "verified":
			e.reasons = append(e.reasons, Reason{Signal: "dest_class", Value: "unknown (knowngood-verified host)", Effect: EffectInfo})
		default:
			e.add("dest_class", "unknown", EffectNeutral)
		}
	default:
		e.add("dest_class", s.DestClass, EffectNeutral)
	}
	if s.CDNProvider != "" && s.DestClass != "cdn" {
		e.add("cdn_provider", s.CDNProvider+": shared CDN edge is never SAFE", EffectNeutral)
	}
	switch {
	case !s.KnownGoodAvailable:
		e.reasons = append(e.reasons, Reason{Signal: "knowngood", Value: "signal unavailable", Effect: EffectInfo})
	case s.KnownGood == "verified":
		e.add("knowngood", "verified "+s.KnownGoodCategory, EffectSafe)
		safeBase = true
	case s.KnownGood == "likely":
		e.reasons = append(e.reasons, Reason{Signal: "knowngood", Value: "likely " + s.KnownGoodCategory + " (not verified)", Effect: EffectInfo})
	}
	if !safeBase && s.DestClass != "" {
		e.block("safe_destination", "not private, os_update/dev_registry or knowngood-verified")
	}
	if isPrivateIP(it.IP) && s.DestClass != "private" && s.DestClass != "" {
		e.reasons = append(e.reasons, Reason{Signal: "private_ip", Value: it.IP + " classified " + s.DestClass, Effect: EffectInfo})
	}

	// ---- carve-outs ----
	if h := carvedOut(hosts); h != "" || messaging || s.HostClass == "git_hosting" {
		if h == "" {
			h = s.HostClass
		}
		if s.PackageManager {
			e.reasons = append(e.reasons, Reason{Signal: "carve_out", Value: h + " (caller is a package manager)", Effect: EffectInfo})
		} else {
			e.block("carve_out", h+": GitHub/SaaS/messaging are never SAFE unless the caller is a package manager")
		}
	}

	// ---- package ownership ----
	switch s.PackageOwned {
	case Yes:
		e.add("package_owned", s.PackageOwnedDetail, EffectSafe)
	case No:
		e.block("package_owned", "no: "+s.PackageOwnedDetail)
	default:
		e.add("package_owned", "signal unavailable: "+s.PackageOwnedDetail, EffectUnavailable)
	}

	// WARN cues that L1 does not record per item. They are not SAFE
	// preconditions in §6.2, so they are listed (never silently skipped)
	// without capping the tier.
	e.reasons = append(e.reasons, Reason{Signal: "not_evaluated", Value: "protocol≠port, fleet-rare, long-window fan-out, volume burst: not recorded per item (WARN cues only)", Effect: EffectInfo})
}

func orUnavail(s string) string {
	if s == "" {
		return "unavailable"
	}
	return s
}

func evalExec(e *eval, it Item, s Signals) {
	if !s.FlagsRecorded {
		e.add("flags", "signal unavailable: window(s) recorded before L3 flag extraction", EffectUnavailable)
	}
	for _, f := range []struct{ flag, signal string }{{FlagRevshell, "revshell"}, {FlagWebshell, "webshell_argv"}, {FlagYara, "yara"}} {
		n, ok := flagState(it, s, f.flag)
		switch {
		case n > 0:
			e.add(f.signal, strconv.FormatUint(n, 10), EffectCritical)
		case !ok && s.FlagsRecorded:
			e.add(f.signal, "signal unavailable: detector disabled", EffectUnavailable)
		}
	}
	if n, _ := flagState(it, s, FlagLolbinHigh); n > 0 {
		e.add("lolbin", "high ("+strconv.FormatUint(n, 10)+")", EffectWarn)
	} else if n, _ := flagState(it, s, FlagLolbinMedium); n > 0 {
		e.add("lolbin", "medium ("+strconv.FormatUint(n, 10)+")", EffectWarn)
	}
	if n, _ := flagState(it, s, FlagShmExec); n > 0 {
		e.add("shm_exec", strconv.FormatUint(n, 10), EffectWarn)
	}
	if IsTmpOrWebrootPath(it.Path) {
		e.add("exec_from_tmp_or_webroot", it.Path, EffectWarn)
	}
	e.block("kind", "exec items are at most NEUTRAL (ordinary exec children; no SAFE rule for exec in §6.2)")
}

// sensitiveFileClasses mirrors assetclass.Class.IsSensitive.
var sensitiveFileClasses = map[string]bool{
	"secret_file": true, "credential_store": true, "session_store": true, "workload_identity": true,
	"metadata_endpoint": true, "service_control": true, "persistence_surface": true, "customer_data": true, "backup_data": true,
}

// IsSensitiveFileClass reports assetclass sensitive classes.
func IsSensitiveFileClass(c string) bool { return sensitiveFileClasses[c] }

func evalFile(e *eval, it Item, s Signals) {
	if it.Writes > 0 && (it.Class == "persistence_surface" || it.Class == "secret_file") {
		e.add("write_"+it.Class, strconv.FormatUint(it.Writes, 10), EffectWarn)
	}
	if IsSensitiveFileClass(it.Class) {
		e.add("sensitive_class", it.Class+" (only non-sensitive classes are NEUTRAL)", EffectWarn)
	}
	evalCombo(e, s)
	if it.Writes > 0 && (it.Class == "code_root" || strings.HasPrefix(it.Path, "/var/www/")) {
		e.reasons = append(e.reasons, Reason{Signal: "webdrop", Value: "signal unavailable: FIM writes carry no process identity (not attributable to a unit)", Effect: EffectInfo})
	}
	e.block("kind", "file items are at most NEUTRAL (no SAFE rule for files in §6.2)")
}
