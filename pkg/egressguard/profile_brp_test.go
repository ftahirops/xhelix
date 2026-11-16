package egressguard

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/brp"
	parser "github.com/xhelix/xhelix/pkg/brp/parser"
)

func signedRoleMatcher(t *testing.T, confidence brp.ConfidenceClass, apps ...string) *brp.Matcher {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := brp.NewMatcher(map[string]ed25519.PublicKey{"operator": pub})
	for _, app := range apps {
		p := brp.Profile{ProfileID: "test-" + app, Confidence: confidence, VersionRange: "1.0.0", Key: parser.ProfileKey{App: app, Role: "nginx-reverse-proxy", OSFamily: "test"}, Behavior: parser.ConfigDerivedBehavior{UpstreamHosts: []string{"api.example:443"}}}
		signed, err := brp.Sign(p, "operator", key)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AddProfile(signed); err != nil {
			t.Fatal(err)
		}
	}
	return m
}
func TestRoleOnlyBRPLookupCannotCreditSignedDraftsOrCrossAppProfiles(t *testing.T) {
	for _, tc := range []struct {
		name       string
		confidence brp.ConfidenceClass
		apps       []string
	}{
		{"signed-draft", brp.ConfidenceUnprofiled, []string{"shop"}},
		{"signed-strict", brp.ConfidenceStrict, []string{"shop"}},
		{"same-role-cross-app", brp.ConfidenceStrict, []string{"shop", "billing"}},
		{"same-role-adapted", brp.ConfidenceConstrainedAdaptation, []string{"shop", "billing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := signedRoleMatcher(t, tc.confidence, tc.apps...)
			if m.Size() != len(tc.apps) {
				t.Fatal("signed profile fixture not loaded")
			}
			lookup := NewBRPProfileLookup(m)
			if peers := lookup.UpstreamHostsForRole("nginx-reverse-proxy"); len(peers) != 0 {
				t.Fatal("role-only lookup credited an unbound profile", peers)
			}
			g := mkGuard(t, lookup, ModeShadow)
			d, reason := g.Decide(Request{AppName: "shop", AppRole: "nginx-reverse-proxy", DestIP: "203.0.113.7", DestPort: 443, SNI: "api.example", DNSName: "api.example"})
			if d != EgressVerify || !strings.Contains(reason, "scoped peer authorization unavailable") || strings.Contains(reason, "declared upstream") {
				t.Fatal("missing scope became declared-peer authorization", d, reason)
			}
			d, reason = g.Decide(Request{AppName: "shop", AppRole: "nginx-reverse-proxy", DestIP: "198.51.100.7", DestPort: 443, SNI: "undeclared.example", DNSName: "undeclared.example"})
			if d != EgressVerify || !strings.Contains(reason, "scoped peer authorization unavailable") {
				t.Fatal("formerly undeclared destination became permissive", d, reason)
			}
			d, reason = g.Decide(Request{AppRole: "nginx-reverse-proxy", DestIP: "127.0.0.1", DestPort: 8080})
			if d != EgressAllow || reason != "private/loopback" {
				t.Fatal("scope uncertainty overrode independent private-address floor", d, reason)
			}
			// Missing authorization routes to verification, not a native deny. The
			// independent raw-IP floor still takes precedence when SNI/DNS are absent.
			d, _ = g.Decide(Request{AppRole: "nginx-reverse-proxy", DestIP: "203.0.113.7", DestPort: 443})
			if d != EgressDeny {
				t.Fatal("removing unqualified profile credit disabled raw-IP floor", d)
			}
			d, _ = g.Decide(Request{AppRole: "nginx-reverse-proxy", DestIP: "203.0.113.7", DestPort: 443, SNI: "api.example", SecretTaint: "outbound_restricted"})
			if d != EgressDeny {
				t.Fatal("removing unqualified profile credit disabled secret-taint floor", d)
			}
		})
	}
}
func TestRoleOnlyBRPLookupWithoutMatcherHasNoAuthority(t *testing.T) {
	lookup := NewBRPProfileLookup(nil)
	for _, role := range []string{"", "nginx-reverse-proxy", "unknown"} {
		if peers := lookup.UpstreamHostsForRole(role); len(peers) != 0 {
			t.Fatal("absent profile library invented peers", peers)
		}
	}
}

// Explicit capability participants route unavailable evidence even if they
// accidentally retain old peers. Ordinary legacy fake lookups remain unchanged.
type capabilityProfileLookup struct {
	fakeProfileLookup
	available bool
}

func (p *capabilityProfileLookup) ScopedPeerAuthorizationAvailable() bool { return p.available }
func TestUnavailableScopedLookupCannotFallBackToLegacyPeers(t *testing.T) {
	source := &capabilityProfileLookup{fakeProfileLookup: fakeProfileLookup{byRole: map[string][]string{"worker": {"api.example:443"}}}}
	g := mkGuard(t, source, ModeShadow)
	request := Request{AppRole: "worker", DestIP: "203.0.113.7", DestPort: 443, DNSName: "api.example", SNI: "api.example"}
	d, reason := g.Decide(request)
	if d != EgressVerify || !strings.Contains(reason, "scoped peer authorization unavailable") {
		t.Fatal("unavailable source credited retained peers", d, reason)
	}
	source.available = true
	d, reason = g.Decide(request)
	if d != EgressAllow || reason != "destination matches declared upstream" {
		t.Fatal("legacy custom lookup compatibility changed", d, reason)
	}
}
