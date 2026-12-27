package cagearm

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

func TestAssembleEffectiveDeepAndNames(t *testing.T) {
	st := dep("192.0.2.10", 443, 6)
	nm := dep("198.51.100.7", 443, 6)
	v := EffectiveView{Verified: true, Entries: []EffectiveEntry{
		{IP: "198.51.100.7", Port: 443, Proto: "tcp"},
		{IP: "203.0.113.66", Port: 4444, Proto: "tcp"}, // foreign; 192.0.2.10 is gone
	}}
	prov := map[egressguard.Endpoint][]string{st: {"static policy"}, nm: {"name api.example.com"}}
	dns := &cagedns.WorkloadStatus{Workload: "w", Names: []cagedns.NameStatus{{Host: "api.example.com", Addrs: []string{"198.51.100.7"}}}}
	out := AssembleEffective(v, []egressguard.Endpoint{st}, "", prov, dns)
	if out.Deep == nil || out.Deep.Match || len(out.Deep.Missing) != 1 || out.Deep.Missing[0].IP != "192.0.2.10" || len(out.Deep.Extra) != 1 || out.Deep.Extra[0].IP != "203.0.113.66" {
		t.Fatalf("deep: %+v", out.Deep)
	}
	if len(out.Names) != 1 || out.Names[0].Host != "api.example.com" {
		t.Fatalf("names: %+v", out.Names)
	}
	// an unreadable static policy: no deep verdict at all (never a false match)
	out = AssembleEffective(v, nil, "boom", prov, nil)
	if out.Deep != nil || out.ProvenanceError == "" {
		t.Fatalf("unreadable policy must give no deep verdict: %+v", out)
	}
	// an unverified view: nothing
	if out := AssembleEffective(EffectiveView{}, []egressguard.Endpoint{st}, "", prov, nil); out.Deep != nil || len(out.Explained) != 0 {
		t.Fatalf("unverified: %+v", out)
	}
}
