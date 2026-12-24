package cagedns

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func policyWith(names ...cagepolicy.NamedAllow) cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: "workload:dnsapp",
		EgressNamed: names}
	p.Hash = p.ComputeHash()
	return p
}

func TestNamesFromPolicySortedAndValidated(t *testing.T) {
	p := policyWith(
		cagepolicy.NamedAllow{Name: "b.example.com", Port: 443, Proto: "tcp"},
		cagepolicy.NamedAllow{Name: "a.example.com", Port: 53, Proto: "udp"})
	got, err := NamesFromPolicy(p)
	if err != nil || len(got) != 2 || got[0].Host != "a.example.com" || got[0].ProtoNumber() != 17 || got[1].Host != "b.example.com" {
		t.Fatalf("names %+v err %v", got, err)
	}
	if got, err := NamesFromPolicy(policyWith()); err != nil || len(got) != 0 {
		t.Fatalf("a policy with no hostnames (every old policy) must yield none: %v %v", got, err)
	}
}

// Tampering with the policy after signing/hashing: the names are not used.
func TestNamesFromPolicyRejectsTamperedPolicy(t *testing.T) {
	p := policyWith(cagepolicy.NamedAllow{Name: "api.example.com", Port: 443, Proto: "tcp"})
	p.EgressNamed = append(p.EgressNamed, cagepolicy.NamedAllow{Name: "evil.example.com", Port: 443, Proto: "tcp"}) // hash NOT recomputed
	got, err := NamesFromPolicy(p)
	if err == nil || !strings.Contains(err.Error(), "does not verify") || len(got) != 0 {
		t.Fatalf("tampered policy yielded names: %v %v", got, err)
	}
	q := policyWith(cagepolicy.NamedAllow{Name: "api.example.com", Port: 443, Proto: "tcp"})
	q.EgressNamed[0].Port = 22
	if _, err := NamesFromPolicy(q); err == nil {
		t.Fatal("changed port accepted")
	}
}

// Even a correctly hashed policy cannot smuggle a wildcard or IP literal.
func TestNamesFromPolicyRefusesWildcardAndLiterals(t *testing.T) {
	for _, bad := range []string{"*.example.com", "10.0.0.1", "localhost", "API.example.com"} {
		p := policyWith(cagepolicy.NamedAllow{Name: bad, Port: 443, Proto: "tcp"})
		if _, err := NamesFromPolicy(p); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
