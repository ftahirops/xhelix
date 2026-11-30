package baseline

import (
	"fmt"
	"strings"

	"github.com/xhelix/xhelix/pkg/tier"
)

// EvaluateOwnerItem tiers an owner-added item (Phase P3 review) with the SAME
// rubric as a learned item (pkg/tier Evaluate) and the profile-level and
// destination signals this profile's tier environment provides. An owner
// item has NO learned evidence: its L1 flags are "not recorded", so every
// flag-dependent signal is "unavailable" and an egress item can never reach
// SAFE (missing data caps at NEUTRAL). Only offline hooks are used.
//
// It is a pure evaluation: no log append, no incident, no alert.
func (p *ProfileDossier) EvaluateOwnerItem(it tier.Item) (tier.Result, error) {
	if !p.baseSet || p.tierEnv == nil {
		return tier.Result{}, fmt.Errorf("tier environment unavailable for owner item evaluation")
	}
	env := p.tierEnv
	sig := p.baseSig // FlagsRecorded stays false: no learned evidence
	if it.Kind == tier.KindEgress {
		v := p.classify(it.IP, it.Port, it.SNIs, it.Names)
		sig.DestClass, sig.DestClassSource = v.class, v.source
		sig.KnownGood, sig.KnownGoodCategory, sig.KnownGoodAvailable = v.knownGood, v.kgCategory, env.KnownGood != nil
		if env.Reputation != nil {
			sig.Reputation = env.Reputation(it.IP, append(append([]string(nil), it.Names...), it.SNIs...))
		}
		if env.HostClass != nil {
			sig.HostClass = env.HostClass(it.IP, primaryHost(it.SNIs, it.Names), it.Port)
		}
		if env.CDNProvider != nil && it.IP != "" {
			sig.CDNProvider = env.CDNProvider(it.IP)
		}
		if env.Brand != nil {
			sig.BrandAvailable = true
			for _, h := range append(append([]string(nil), it.SNIs...), it.Names...) {
				if hi, det := env.Brand(h); hi {
					sig.BrandHigh, sig.BrandDetail = true, h+": "+det
					break
				}
			}
		}
		if env.IsMetadata != nil && it.IP != "" {
			sig.IMDS = env.IsMetadata(it.IP)
		}
	}
	res := tier.Evaluate(it, sig)
	if env.Sticky != nil && it.Key != "" {
		if seq, ok := env.Sticky(p.Readiness.Unit, p.Readiness.SHA256, it.Key); ok && res.Tier != tier.Critical {
			res.Tier = tier.Critical
			res.Reasons = append(res.Reasons, tier.Reason{Signal: "sticky_critical", Value: "CRITICAL in item log at seq " + u64(seq) + "; released only by a reviewed learning incident", Effect: tier.EffectCritical})
		}
	}
	res.Reasons = append([]tier.Reason{{Signal: "owner_added", Value: strings.TrimSpace("no learned evidence: flag-dependent signals are unavailable, so the item cannot be SAFE unless the rubric yields it without them"), Effect: tier.EffectInfo}}, res.Reasons...)
	return res, nil
}
