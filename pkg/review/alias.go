package review

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Owner-added items are keyed by WHAT THE OWNER TYPED (a domain, a path, a
// class), learned items by what was OBSERVED (a destination IP, a hash).
// The same behaviour can therefore have two different item ids. An owner
// item must never be able to launder a learned item: it is checked against
// every learned item (and every sticky-CRITICAL key of the item log) it
// aliases, and takes the HIGHEST tier among them; an alias of a CRITICAL
// item is itself CRITICAL, so it is refused on add and locks the review if
// it appears later.
//
// Matching, per kind:
//
//	egress  IP host     same IP and port as a learned egress item
//	        domain host a learned item whose names/snis contain the domain
//	                    (any port for CRITICAL, same port otherwise)
//	exec    same sha256, whatever the path
//	file    same path class (file: items by their class evidence,
//	        file_class: items by op and class)
//	listen  same proto and port (listen: and inbound: items)
//
// Honest limits: an owner IP is not resolved back to names, and a learned
// file:<path> item recorded without a class cannot be matched by class.

const (
	aliasCritical = "alias_of_critical"
	aliasLearned  = "alias_of_learned"
)

type aliasKey struct {
	kind  tier.Kind
	ip    string
	port  uint16
	names map[string]bool
	sha   string
	class string
	op    string
	proto string
}

func splitNames(v string) []string {
	var out []string
	for _, n := range strings.Split(strings.ToLower(v), ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func lastCut(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func parsePort(s string) uint16 {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return uint16(n)
}

// aliasOfKey derives the matchable identity of a learned item from its key
// and (when present) evidence.
func aliasOfKey(kind tier.Kind, key string, ev map[string]string) aliasKey {
	a := aliasKey{kind: kind, names: map[string]bool{}}
	for _, n := range splitNames(ev["names"]) {
		a.names[n] = true
	}
	for _, n := range splitNames(ev["snis"]) {
		a.names[n] = true
	}
	switch {
	case strings.HasPrefix(key, "egress:"):
		a.kind = tier.KindEgress
		rest := strings.TrimPrefix(key, "egress:")
		if strings.HasPrefix(rest, "name:") { // an owner-added item
			host, port, _ := lastCut(strings.TrimPrefix(rest, "name:"), "|")
			a.names[strings.ToLower(host)] = true
			a.port = parsePort(port)
		} else {
			// egress:<ip>|<port> (legacy, transport unknown to the key) or
			// egress:<ip>|<port>|<tcp|udp|unknown>.
			ip, port, _ := strings.Cut(rest, "|")
			port, transport, _ := strings.Cut(port, "|")
			if p := net.ParseIP(ip); p != nil {
				a.ip = p.String()
			}
			a.port = parsePort(port)
			if transport == "tcp" || transport == "udp" {
				a.proto = transport
			}
		}
	case strings.HasPrefix(key, "exec:"):
		a.kind = tier.KindExec
		a.sha, _, _ = strings.Cut(strings.TrimPrefix(key, "exec:"), "|")
	case strings.HasPrefix(key, "file_class:"):
		a.kind = tier.KindFile
		a.op, a.class, _ = strings.Cut(strings.TrimPrefix(key, "file_class:"), ":")
	case strings.HasPrefix(key, "file:"):
		a.kind = tier.KindFile
		a.class = ev["class"]
	case strings.HasPrefix(key, "listen:"):
		a.kind = tier.KindInbound
		a.proto, a.port = splitProtoPort(strings.TrimPrefix(key, "listen:"))
	case strings.HasPrefix(key, "inbound:"):
		a.kind = tier.KindInbound
		a.proto, a.port = splitProtoPort(strings.TrimPrefix(key, "inbound:"))
	}
	return a
}

// splitProtoPort parses "tcp:8080" or "tcp:8080|peer|bucket".
func splitProtoPort(s string) (string, uint16) {
	s, _, _ = strings.Cut(s, "|")
	proto, port, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0
	}
	return proto, parsePort(port)
}

// aliases reports whether the owner spec overlaps the learned identity a.
func (o OwnerSpec) aliases(a aliasKey, critical bool) bool {
	switch o.Kind {
	case "egress":
		if a.kind != tier.KindEgress {
			return false
		}
		if ip := net.ParseIP(o.Host); ip != nil {
			// A transport-keyed learned item overlaps the owner item only
			// over the same transport; a legacy (transport-less) one may
			// cover either, so it still aliases (conservative).
			return a.ip != "" && a.ip == ip.String() && a.port == o.Port && (a.proto == "" || a.proto == o.Proto)
		}
		if !a.names[strings.ToLower(o.Host)] {
			return false
		}
		if a.proto != "" && a.proto != o.Proto && !critical {
			return false
		}
		return critical || a.port == o.Port
	case "exec":
		return a.kind == tier.KindExec && a.sha != "" && a.sha == o.SHA256
	case "file":
		if a.kind != tier.KindFile || a.class == "" || a.class != o.Class {
			return false
		}
		return a.op == "" || a.op == o.Op || critical
	case "listen":
		return a.kind == tier.KindInbound && a.port == o.Port && a.port != 0 && (a.proto == "" || a.proto == o.Proto)
	}
	return false
}

// ownerAliasTier returns the highest tier among the learned items (and
// sticky-CRITICAL keys) the owner spec aliases, whether any of them is
// CRITICAL, and a short description for the reason value.
func ownerAliasTier(spec OwnerSpec, learned []Item, sticky []string) (tier.Tier, bool, string) {
	max := tier.Untiered
	crit := false
	var via []string
	for _, l := range learned {
		if l.Owner != nil {
			continue
		}
		a := aliasOfKey(l.Kind, l.Key, l.Evidence)
		if !spec.aliases(a, l.Tier == tier.Critical) {
			continue
		}
		if l.Tier > max {
			max = l.Tier
		}
		if l.Tier == tier.Critical {
			crit = true
		}
		via = append(via, l.ID+"("+l.Tier.String()+")")
	}
	for _, k := range sticky {
		a := aliasOfKey("", k, nil)
		if a.kind == "" || !spec.aliases(a, true) {
			continue
		}
		max, crit = tier.Critical, true
		via = append(via, "sticky:"+CleanText(k, 80))
	}
	sort.Strings(via)
	if len(via) > 4 {
		via = append(via[:4], "...")
	}
	return max, crit, strings.Join(via, ",")
}

// ApplyAlias raises an owner-added item to the highest tier of the learned
// items it aliases (CRITICAL if any is CRITICAL). It is deterministic and
// idempotent: the daemon applies it on every snapshot and the store applies
// it again on add. Non-owner items are returned unchanged.
func ApplyAlias(spec OwnerSpec, it Item, learned []Item, sticky []string) Item {
	max, crit, via := ownerAliasTier(spec, learned, sticky)
	if max == tier.Untiered || max <= it.Tier && !crit {
		return it
	}
	if crit {
		if it.Tier == tier.Critical && hasSignal(it, aliasCritical) {
			return it
		}
		it.Reasons = append(append([]tier.Reason(nil), it.Reasons...), tier.Reason{Signal: aliasCritical, Value: via, Effect: tier.EffectCritical})
		it.Tier = tier.Critical
		it.Finish()
		return it
	}
	if hasSignal(it, aliasLearned) && it.Tier >= max {
		return it
	}
	eff := tier.EffectInfo
	if max >= tier.Warn {
		eff = tier.EffectWarn
	}
	it.Reasons = append(append([]tier.Reason(nil), it.Reasons...), tier.Reason{Signal: aliasLearned, Value: via, Effect: eff})
	it.Tier = max
	it.Finish()
	return it
}

func hasSignal(it Item, sig string) bool {
	for _, r := range it.Reasons {
		if r.Signal == sig {
			return true
		}
	}
	return false
}
