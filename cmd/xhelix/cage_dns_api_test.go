package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func TestCageDNSStatusStates(t *testing.T) {
	if st := cageDNSStatus(false, nil, nil); st.Enabled || st.Running || !strings.Contains(st.Note, "false") {
		t.Fatalf("disabled: %+v", st)
	}
	st := cageDNSStatus(true, nil, nil)
	if !st.Enabled || st.Running || !strings.Contains(st.Note, "NOT resolved") {
		t.Fatalf("enabled without updater must say nothing runs: %+v", st)
	}
}

type fixedPolicySource struct {
	p   cagepolicy.Policy
	err error
}

func (f fixedPolicySource) ActivePolicy(string, string) (cagepolicy.Policy, error) { return f.p, f.err }

func signedPolicyWithName(host string) cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1, Unit: "workload:dnsapp",
		Egress:      []cagepolicy.EgressAllow{{IP: "203.0.113.9", Port: 5432, Proto: "tcp"}},
		EgressNamed: []cagepolicy.NamedAllow{{Name: host, Port: 443, Proto: "tcp"}}}
	p.Hash = p.ComputeHash()
	return p
}

// The refresher's only name source is the ACTIVE SIGNED policy.
func TestAllowedFromSourceTakesNamesAndStaticFromThePolicyOnly(t *testing.T) {
	a, err := allowedFromSource(fixedPolicySource{p: signedPolicyWithName("api.example.com")}, "dnsapp")
	if err != nil || len(a.Names) != 1 || a.Names[0].Host != "api.example.com" || len(a.Static) != 1 || a.Static[0].Port != 5432 {
		t.Fatalf("allowed %+v err %v", a, err)
	}
	tampered := signedPolicyWithName("api.example.com")
	tampered.EgressNamed[0].Name = "evil.example.com"
	if a, err := allowedFromSource(fixedPolicySource{p: tampered}, "dnsapp"); err == nil || len(a.Names) != 0 {
		t.Fatalf("tampered policy accepted: %+v %v", a, err)
	}
	if _, err := allowedFromSource(fixedPolicySource{err: errors.New("no active policy")}, "dnsapp"); err == nil {
		t.Fatal("missing policy accepted")
	}
}

func TestHostnamesOfShowsNamesOrTheError(t *testing.T) {
	rec := &cagearm.Record{Key: "workload:dnsapp"}
	v := hostnamesOf(fixedPolicySource{p: signedPolicyWithName("api.example.com")}, rec)
	if len(v.Hostnames) != 1 || v.HostnamesError != "" {
		t.Fatalf("%+v", v)
	}
	v = hostnamesOf(fixedPolicySource{err: errors.New("boom")}, rec)
	if len(v.Hostnames) != 0 || v.HostnamesError == "" {
		t.Fatalf("an unreadable policy must be reported, not shown as 'no names': %+v", v)
	}
}

func TestCageDNSStatusReportsIgnoredLegacyFiles(t *testing.T) {
	st := cageDNSStatus(true, nil, []string{"dnsapp.dns.json"})
	if len(st.LegacyFiles) != 1 {
		t.Fatalf("%+v", st)
	}
}
