package domainrep

import (
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// NormalizeDomain lower-cases, trims the trailing dot and converts IDN
// names to their ASCII (punycode) form. It returns "" for anything that
// is not a plausible public DNS hostname (IP literals, single labels,
// over-long names, illegal characters).
func NormalizeDomain(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return ""
	}
	// Strip a port if someone handed us host:port (SNI never has one,
	// http_host often does).
	if i := strings.LastIndexByte(name, ':'); i > 0 && !strings.Contains(name[:i], ":") {
		name = name[:i]
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	ascii := true
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if !ascii {
		a, err := idna.Lookup.ToASCII(name)
		if err != nil {
			return ""
		}
		name = a
	}
	name = strings.ToLower(name)
	if !strings.Contains(name, ".") {
		return ""
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return ""
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return name
}

// Registrable returns the eTLD+1 of an already-normalised name and the
// registrable label (eTLD+1 minus the public suffix). For
// "a.b.example.co.uk" that is ("example.co.uk", "example"). Private PSL
// entries (cloudfront.net, github.io …) count as suffixes, matching how
// browsers scope cookies.
func Registrable(name string) (etld1, label string) {
	e, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return "", ""
	}
	ps, _ := publicsuffix.PublicSuffix(e)
	label = strings.TrimSuffix(e, "."+ps)
	return e, label
}

// isLocalName reports names that must never be looked up externally or
// matched: mDNS/LAN/split-horizon zones and reverse zones.
func isLocalName(name string) bool {
	for _, s := range []string{".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".in-addr.arpa", ".ip6.arpa", ".corp", ".localhost", ".test", ".invalid", ".example"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// suffixCandidates returns name and each parent domain with at least two
// labels, skipping parents that are themselves ICANN public suffixes
// ("co.uk"), longest first. Used for wildcard list matching.
func suffixCandidates(name string) []string {
	out := []string{name}
	for {
		i := strings.IndexByte(name, '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
		if !strings.Contains(name, ".") {
			break
		}
		if ps, icann := publicsuffix.PublicSuffix(name); icann && ps == name {
			continue
		}
		out = append(out, name)
	}
	return out
}

// hasDomainSuffix reports whether name equals s or is a subdomain of s.
func hasDomainSuffix(name, s string) bool {
	return name == s || strings.HasSuffix(name, "."+s)
}

// isPublicAddr reports whether ip is globally routable unicast. Feeds
// such as FireHOL level1 deliberately include bogons (10/8, 127/8,
// 192.168/16, 224/3 …); matching those would flag every LAN and
// loopback connection, so they are excluded at lookup time.
func isPublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		switch {
		case b[0] == 0, b[0] >= 240: // this-network, reserved/broadcast
			return false
		case b[0] == 100 && b[1]&0xc0 == 64: // 100.64/10 CGNAT
			return false
		case b[0] == 192 && b[1] == 0 && b[2] == 2, // TEST-NET-1
			b[0] == 198 && b[1] == 51 && b[2] == 100,  // TEST-NET-2
			b[0] == 203 && b[1] == 0 && b[2] == 113,   // TEST-NET-3
			b[0] == 198 && (b[1] == 18 || b[1] == 19): // benchmarking
			return false
		}
	}
	return true
}
