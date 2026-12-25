package cagearm

import (
	"reflect"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

func TestInboundPeerPlanEnforcesTCPClassesAndRefusesTheRest(t *testing.T) {
	ports, rules, notEnforced := inboundPeerPlan([]cagepolicy.ListenAllow{
		{Proto: "tcp", Port: 8080},                        // any peer
		{Proto: "tcp", Port: 8080},                        // duplicate
		{Proto: "tcp", Port: 9090, PeerClass: "private"},  // class rule
		{Proto: "tcp", Port: 9090, PeerClass: "loopback"}, // second class, same port
		{Proto: "tcp", Port: 7000, PeerClass: "unknown"},  // kernel cannot judge it
		{Proto: "udp", Port: 53},                          // udp any: bind only
		{Proto: "udp", Port: 5353, PeerClass: "private"},  // udp peer: not enforceable
		{Proto: "sctp", Port: 1},                          // not tcp/udp
	})
	wantPorts := []egressguard.InboundPort{{Protocol: 6, Port: 8080}, {Protocol: 6, Port: 9090}, {Protocol: 17, Port: 53}}
	wantRules := []egressguard.InboundPeerRule{{Port: 8080}, {Port: 9090, Class: "private"}, {Port: 9090, Class: "loopback"}}
	if !reflect.DeepEqual(ports, wantPorts) || !reflect.DeepEqual(rules, wantRules) || notEnforced != 3 {
		t.Fatalf("ports=%v rules=%v notEnforced=%d", ports, rules, notEnforced)
	}
}

type peerGuard struct {
	*richGuard
	ports [][]egressguard.InboundPort
	rules [][]egressguard.InboundPeerRule
}

func (g *peerGuard) InstallWorkloadInboundPeers(r egressguard.WorkloadPolicyReceipt, ports []egressguard.InboundPort, rules []egressguard.InboundPeerRule) (egressguard.WorkloadPolicyReceipt, error) {
	g.ports = append(g.ports, ports)
	g.rules = append(g.rules, rules)
	r.Inbound = &egressguard.InboundReceipt{Generation: 78, Ports: ports, Peers: rules, ProgramIDs: [2]uint32{1, 2}, PeerProgramID: 3}
	g.installed[r.CGroupID] = r
	return r, nil
}

func TestArmUsesThePeerInstallerWhenTheGuardHasIt(t *testing.T) {
	e, rg := richEnv(t)
	g := &peerGuard{richGuard: rg}
	e.a.Guard = g
	pol := withListen(sealed("workload:app1", sha1, 3, 443),
		cagepolicy.ListenAllow{Proto: "tcp", Port: 9090, PeerClass: "private"})
	e.a.Policies = fakePolicies{by: map[string]cagepolicy.Policy{"workload:app1": pol}}
	rec, err := e.a.Arm("app1", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(g.rules) != 1 || !reflect.DeepEqual(g.rules[0], []egressguard.InboundPeerRule{{Port: 9090, Class: "private"}}) {
		t.Fatalf("rules %v", g.rules)
	}
	// The peer-scoped entry is enforced now: it is no longer reported as not enforced.
	if rec.InboundPeerScopedNotEnforced != 0 || len(rg.inboundPorts) != 0 {
		t.Fatalf("record %+v legacy installs %v", rec, rg.inboundPorts)
	}
}
