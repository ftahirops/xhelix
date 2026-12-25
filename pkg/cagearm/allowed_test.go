package cagearm

import (
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func loopbackPolicy() cagepolicy.Policy {
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 4, Unit: "workload:app1", SHA256: sha1}
	p.Egress = []cagepolicy.EgressAllow{
		{IP: "127.0.0.1", Port: 5432, Proto: "tcp"},
		{IP: "127.0.0.53", Port: 53, Proto: "udp"},
	}
	p.Hash = p.ComputeHash()
	return p
}

// The pivot detections ask the ARMED policy whether a destination is one the
// workload may reach. Unarmed, unreadable, or not listed all answer false so
// the signal still fires.
func TestEgressAllowedFollowsArmedPolicy(t *testing.T) {
	e := newEnv(t)
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": loopbackPolicy()}}
	lo := netip.MustParseAddr("127.0.0.1")
	if e.a.EgressAllowed("app1", lo, 5432, "tcp") {
		t.Fatal("an unarmed workload allows nothing")
	}
	if _, err := e.a.Arm("app1", ""); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		w     string
		ip    string
		port  uint16
		proto string
		want  bool
	}{
		{"app1", "127.0.0.1", 5432, "tcp", true},
		{"app1", "127.0.0.53", 53, "udp", true},
		{"app1", "127.0.0.1", 5433, "tcp", false}, // unlisted loopback port
		{"app1", "127.0.0.1", 5432, "udp", false}, // wrong protocol
		{"app1", "10.9.9.9", 5432, "tcp", false},
		{"app2", "127.0.0.1", 5432, "tcp", false}, // another workload
	}
	for _, c := range cases {
		if got := e.a.EgressAllowed(c.w, netip.MustParseAddr(c.ip), c.port, c.proto); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}
