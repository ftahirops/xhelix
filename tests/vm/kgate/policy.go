//go:build linux && xhelix_vm

package main

import (
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

// buildPolicy is the hand-sealed policy the cage is armed from AND the policy
// the shadow evaluator judges: the same value, so a disagreement can never be
// a policy mismatch.
//
// Wildcard-port entries are not representable: EgressAllow.Port 0 is refused
// by Policy.EgressEndpoints (see portZeroProbe in main.go).
func buildPolicy(name string) cagepolicy.Policy {
	ea := func(ip string, port int, proto string) cagepolicy.EgressAllow {
		return cagepolicy.EgressAllow{IP: ip, Port: uint16(port), Proto: proto, Basis: []cagepolicy.Basis{}}
	}
	den := func(id, key string) cagepolicy.Denied {
		return cagepolicy.Denied{ItemID: id, Kind: tier.KindEgress, Key: key, Tier: tier.Neutral,
			Marker: cagepolicy.MarkerExplicitDeny, DecidedBy: "kgate"}
	}
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, PolicyVersion: 1,
		Unit: "workload:" + name, SHA256: strings.Repeat("e", 64),
		Egress: []cagepolicy.EgressAllow{
			ea("127.0.0.1", pTCPAllow, "tcp"),
			ea("127.0.0.1", pUDPAllow, "udp"),
			ea("::1", pV6TCP, "tcp"),
			ea("::1", pV6UDP, "udp"),
			ea("127.0.0.7", pConflict, "tcp"),
			ea("127.0.0.8", pUDPDeny, "tcp"),
		},
		EgressNamed: []cagepolicy.NamedAllow{{Name: "localhost", Port: pNamed, Proto: "tcp", Basis: []cagepolicy.Basis{}}},
		Exec:        []cagepolicy.ExecAllow{},
		Listen: []cagepolicy.ListenAllow{
			{Proto: "tcp", Port: pBindTCP, Basis: []cagepolicy.Basis{}},
			{Proto: "udp", Port: pBindUDP, Basis: []cagepolicy.Basis{}},
		},
		Files: []cagepolicy.FileAllow{}, Records: []cagepolicy.RecordAllow{},
		NotAllowed: []cagepolicy.Denied{
			den("d1", "egress:127.0.0.6|"+strconv.Itoa(pDenied)+"|tcp"),
			den("d2", "egress:127.0.0.7|"+strconv.Itoa(pConflict)+"|tcp"),
			den("d3", "egress:127.0.0.8|"+strconv.Itoa(pUDPDeny)+"|udp"),
		},
	}
	p.Hash = p.ComputeHash()
	return p
}
