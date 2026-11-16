package egressguard

import "github.com/xhelix/xhelix/pkg/brp"

// brpProfileLookup deliberately supplies no declared-peer authority. A role
// alone cannot select an application's approved tenant/version-bound contract.
// Scanning Matcher.Profiles would credit arbitrary same-role profiles, including
// unprofiled drafts, without matching their identity or confidence.
type brpProfileLookup struct{}

// NewBRPProfileLookup retains the legacy constructor while refusing to project
// signed BRP records into role-only authorization. ProfileLookup has no verified
// app, tenant, version or process binding, so qualified peer lookup is unavailable
// through this adapter until a scoped successor is implemented. Its explicit
// unavailable capability routes ordinary external traffic to verification after
// independent floors, rather than granting declared peers or unprofiled allow.
func NewBRPProfileLookup(_ *brp.Matcher) ProfileLookup {
	return &brpProfileLookup{}
}

func (*brpProfileLookup) UpstreamHostsForRole(_ string) []string { return nil }

func (*brpProfileLookup) ScopedPeerAuthorizationAvailable() bool { return false }
