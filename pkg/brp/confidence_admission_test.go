package brp

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	parser "github.com/xhelix/xhelix/pkg/brp/parser"
)

func TestSignedUnprofiledCandidateCannotGainConfidenceAtAnyMatchTier(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := Profile{ProfileID: "synth-shop", Confidence: ConfidenceUnprofiled, VersionRange: "1.24.0", Key: parser.ProfileKey{App: "shop", OSFamily: "debian12", PackageOrigin: "deb", Role: "worker", FeatureFingerprint: "fp-a"}, Behavior: parser.ConfigDerivedBehavior{UpstreamHosts: []string{"203.0.113.7:443"}}}
	signed, err := Sign(p, "operator", key)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMatcher(map[string]ed25519.PublicKey{"operator": pub})
	if err := m.AddProfile(signed); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		in   MatchInput
	}{
		{"strict", MatchInput{App: "shop", OSFamily: "debian12", PackageOrigin: "deb", Role: "worker", FeatureFingerprint: "fp-a", Version: "1.24.0"}},
		{"stable", MatchInput{App: "shop", OSFamily: "debian12", PackageOrigin: "deb", Role: "worker", FeatureFingerprint: "fp-b", Version: "1.24.5"}},
		{"adapted", MatchInput{App: "shop", OSFamily: "rhel9", PackageOrigin: "rpm", Role: "worker", FeatureFingerprint: "fp-z", Version: "2.0.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matched := m.Match(tc.in)
			if matched.Profile == nil || matched.Confidence != ConfidenceUnprofiled {
				t.Fatalf("candidate upgraded by match tier: %+v", matched)
			}
			decision, _ := NewRuntime(DefaultInvariants()).Evaluate(matched, EventFacts{PID: 42, Action: "net_connect", DestHost: "203.0.113.7", DestPort: 443})
			if decision != DecisionUnknown {
				t.Fatal("candidate envelope became a runtime permission", decision)
			}
		})
	}
}
func TestRuntimeRefusesOverstatedOrInvalidConfidence(t *testing.T) {
	for _, tc := range []struct {
		name               string
		declared, resolved ConfidenceClass
	}{
		{"candidate-declared", ConfidenceUnprofiled, ConfidenceStrict},
		{"unknown-declared", ConfidenceUnknown, ConfidenceStrict},
		{"invalid-declared", ConfidenceClass(255), ConfidenceStrict},
		{"candidate-result", ConfidenceStrict, ConfidenceUnprofiled},
		{"unknown-result", ConfidenceStrict, ConfidenceUnknown},
		{"invalid-result", ConfidenceStrict, ConfidenceClass(255)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{Confidence: tc.declared, Behavior: parser.ConfigDerivedBehavior{UpstreamHosts: []string{"203.0.113.7:443"}}}
			result := MatchResult{Profile: &p, Confidence: tc.resolved}
			runtime := NewRuntime(DefaultInvariants())
			d, _ := runtime.Evaluate(result, EventFacts{PID: 42, Action: "net_connect", DestHost: "203.0.113.7", DestPort: 443})
			if d != DecisionUnknown {
				t.Fatal("overstated confidence granted an envelope", d)
			}
			d, _ = runtime.Evaluate(result, EventFacts{PID: 42, Action: "ptrace_attach"})
			if d != DecisionHardDeny {
				t.Fatal("unknown profile disabled independent hard invariant", d)
			}
		})
	}
}
func TestUnprofiledCandidateCannotInventRoleInvariant(t *testing.T) {
	runtime := NewRuntime(Invariants{DeniedExecsByRole: map[string][]string{"worker": {"/opt/helper"}}})
	for _, confidence := range []ConfidenceClass{ConfidenceUnknown, ConfidenceUnprofiled, ConfidenceClass(255)} {
		p := Profile{Confidence: confidence, Key: parser.ProfileKey{Role: "worker"}}
		d, _ := runtime.Evaluate(MatchResult{Profile: &p, Confidence: ConfidenceStrict}, EventFacts{PID: 42, Action: "exec", TargetImage: "/opt/helper"})
		if d != DecisionUnknown {
			t.Fatal("candidate supplied an authoritative role", confidence, d)
		}
	}
	p := Profile{Confidence: ConfidenceStrict, Key: parser.ProfileKey{Role: "worker"}}
	d, _ := runtime.Evaluate(MatchResult{Profile: &p, Confidence: ConfidenceStrict}, EventFacts{PID: 42, Action: "exec", TargetImage: "/opt/helper"})
	if d != DecisionHardDeny {
		t.Fatal("qualified static role invariant changed", d)
	}
}
