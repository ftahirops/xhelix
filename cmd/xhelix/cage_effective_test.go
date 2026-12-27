package main

import (
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

func TestExplainEffectiveNamesEveryReasonAndFlagsTheUnattributed(t *testing.T) {
	shared := egressguard.Endpoint{IP: netip.MustParseAddr("93.184.216.34"), Protocol: 6, Port: 443}
	v := cagearm.EffectiveView{Verified: true, Entries: []cagearm.EffectiveEntry{
		{IP: "93.184.216.34", Port: 443, Proto: "tcp"},
		{IP: "203.0.113.50", Port: 443, Proto: "tcp"},
	}}
	got := cagearm.ExplainEffective(v, map[egressguard.Endpoint][]string{shared: {"name a.example.com", "name b.example.com", "static policy"}})
	if len(got) != 2 || len(got[0].Sources) != 3 || got[1].Sources[0] != cagearm.Unattributed {
		t.Fatalf("explained: %+v", got)
	}
	if out := cagearm.ExplainEffective(cagearm.EffectiveView{Entries: v.Entries}, nil); len(out) != 0 {
		t.Fatalf("an unverified view must explain nothing: %+v", out)
	}
}
