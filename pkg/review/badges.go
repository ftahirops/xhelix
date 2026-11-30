package review

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Badges are display-only warning markers computed from an item's own
// evidence. They help the reviewer spot a CRITICAL-lookalike that learning
// absorbed (an attacker present during the window). They never change a
// tier and are not part of the evidence hash. Not available per item (and so
// NOT shown): sole-process-writer and per-item parent chains.
func Badges(it Item, now time.Time) []string {
	var b []string
	if (it.Tier == tier.Safe || it.Tier == tier.Neutral) && !it.FirstSeen.IsZero() && it.Owner == nil &&
		now.Sub(it.FirstSeen) < ObservedRecentlyDays*24*time.Hour {
		b = append(b, "observed_recently")
	}
	if d, err := strconv.Atoi(it.Evidence["active_days"]); err == nil && d > 0 && d <= 2 && it.Owner == nil {
		b = append(b, "few_days")
	}
	if it.Evidence["direct_to_ip"] == tier.DirectNotResolved {
		b = append(b, "direct_to_ip")
	}
	if it.Owner != nil {
		b = append(b, "owner_added")
	}
	if it.IncidentID != "" {
		b = append(b, "incident:"+CleanText(it.IncidentID, 40))
	}
	for _, r := range it.Reasons {
		sig := r.Signal
		switch {
		case strings.HasPrefix(sig, "combo:"):
			b = append(b, "combo")
		case sig == "nrd" || sig == "dga_high" || sig == "dga_list":
			b = append(b, strings.TrimSuffix(strings.TrimSuffix(sig, "_high"), "_list"))
		case sig == "listed" || strings.HasPrefix(sig, "intel_") || sig == "tor_exit" || sig == "asn_drop" || strings.HasPrefix(sig, "oracle_"):
			b = append(b, "reputation")
		case sig == "beacon" || sig == "beacon_unknown_or_bare_ip":
			b = append(b, "beacon")
		case sig == "tls_no_sni":
			if r.Effect == tier.EffectWarn {
				b = append(b, "no_sni")
			}
		}
	}
	// dedupe, stable order
	seen := map[string]bool{}
	out := b[:0]
	for _, x := range b {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
