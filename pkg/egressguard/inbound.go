package egressguard

import (
	"errors"
	"sort"
)

// InboundPort is one (protocol, port) a caged workload may bind(). Protocol is
// the IP protocol number (TCP=6, UDP=17); the port is in host byte order.
type InboundPort struct {
	Protocol uint8  `json:"protocol"`
	Port     uint16 `json:"port"`
}

func (p InboundPort) Validate() error {
	if p.Protocol != 6 && p.Protocol != 17 {
		return errors.New("egressguard: inbound protocol must be TCP(6) or UDP(17)")
	}
	if p.Port == 0 {
		return errors.New("egressguard: inbound port must be nonzero")
	}
	return nil
}

// InboundReceipt is the proof that the kernel enforces a bind() policy on a
// cage: the exact sorted port set, the policy generation and the effective
// cgroup/bind4 and cgroup/bind6 program IDs.
type InboundReceipt struct {
	Generation uint64        `json:"generation"`
	Ports      []InboundPort `json:"ports"`
	ProgramIDs [2]uint32     `json:"program_ids"`
	// Peers is the exact sorted set of inbound TCP peer rules the kernel
	// enforces (who may open a connection to which local port), and
	// PeerProgramID the effective cgroup_skb/ingress program. Both are absent
	// in receipts written before peer filtering existed. See InboundPeerRule.
	Peers         []InboundPeerRule `json:"peers,omitempty"`
	PeerProgramID uint32            `json:"peer_program_id,omitempty"`
}

// Valid checks structure only (sorted, unique, valid ports, nonzero IDs); the
// kernel readback is the backend's job.
func (r InboundReceipt) Valid() bool {
	if r.Generation == 0 || r.ProgramIDs[0] == 0 || r.ProgramIDs[1] == 0 || len(r.Ports) > bindPerPolicyLimit {
		return false
	}
	for i, p := range r.Ports {
		if p.Validate() != nil {
			return false
		}
		if i > 0 && !inboundPortLess(r.Ports[i-1], p) {
			return false
		}
	}
	if len(r.Peers) > bindPerPolicyLimit {
		return false
	}
	for i, p := range r.Peers {
		if p.Validate() != nil {
			return false
		}
		if i > 0 && !peerRuleLess(r.Peers[i-1], p) {
			return false
		}
	}
	return true
}

func inboundPortLess(a, b InboundPort) bool {
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	return a.Port < b.Port
}

// NormalizeInboundPorts validates, rejects duplicates and sorts.
func NormalizeInboundPorts(ports []InboundPort) ([]InboundPort, error) {
	if len(ports) > bindPerPolicyLimit {
		return nil, errors.New("egressguard: oversized inbound port list")
	}
	out := make([]InboundPort, len(ports))
	copy(out, ports)
	for _, p := range out {
		if err := p.Validate(); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return inboundPortLess(out[i], out[j]) })
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, errors.New("egressguard: duplicate port in inbound list")
		}
	}
	return out, nil
}

// bindPerPolicyLimit mirrors the Linux backend's per-cage cap (kept here so the
// receipt type validates on every platform).
const bindPerPolicyLimit = 1024

// InboundPolicyBackend is the optional inbound (bind) enforcement capability.
type InboundPolicyBackend interface {
	InstallInboundPolicy(WorkloadPolicyReceipt, []InboundPort) (InboundReceipt, error)
}

// Peer classes mirror pkg/baseline.PeerBucket. PeerAny ("") matches every peer.
const (
	PeerAny       = ""
	PeerLoopback  = "loopback"
	PeerLinkLocal = "link_local"
	PeerPrivate   = "private"
	PeerPublic    = "public"
)

// InboundPeerRule allows one peer class to open TCP connections to one local
// port of a caged listener. Class "" means any peer. Only TCP is filtered;
// UDP has no connection setup the hook can judge.
type InboundPeerRule struct {
	Port  uint16 `json:"port"`
	Class string `json:"class,omitempty"`
}

// PeerClassID returns the kernel class number (0 = any) or false for a class
// the kernel cannot judge ("unknown" and anything else are NOT enforceable).
func PeerClassID(class string) (uint32, bool) {
	switch class {
	case PeerAny:
		return 0, true
	case PeerLoopback:
		return 1, true
	case PeerLinkLocal:
		return 2, true
	case PeerPrivate:
		return 3, true
	case PeerPublic:
		return 4, true
	}
	return 0, false
}

func (r InboundPeerRule) Validate() error {
	if r.Port == 0 {
		return errors.New("egressguard: inbound peer rule port must be nonzero")
	}
	if _, ok := PeerClassID(r.Class); !ok {
		return errors.New("egressguard: inbound peer rule class cannot be enforced: " + r.Class)
	}
	return nil
}

func peerRuleLess(a, b InboundPeerRule) bool {
	if a.Port != b.Port {
		return a.Port < b.Port
	}
	ia, _ := PeerClassID(a.Class)
	ib, _ := PeerClassID(b.Class)
	return ia < ib
}

// NormalizePeerRules validates, rejects duplicates and sorts.
func NormalizePeerRules(rules []InboundPeerRule) ([]InboundPeerRule, error) {
	if len(rules) > bindPerPolicyLimit {
		return nil, errors.New("egressguard: oversized inbound peer rule list")
	}
	out := make([]InboundPeerRule, len(rules))
	copy(out, rules)
	for _, r := range out {
		if err := r.Validate(); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return peerRuleLess(out[i], out[j]) })
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, errors.New("egressguard: duplicate inbound peer rule")
		}
	}
	return out, nil
}

// AnyPeerRules is the rule set of a bind-only policy: every TCP port in the
// list accepts connections from any peer (the behaviour before peer rules).
func AnyPeerRules(ports []InboundPort) []InboundPeerRule {
	var out []InboundPeerRule
	for _, p := range ports {
		if p.Protocol == 6 {
			out = append(out, InboundPeerRule{Port: p.Port})
		}
	}
	return out
}

// InboundPeerPolicyBackend installs the bind() policy together with explicit
// peer rules. InstallInboundPolicy (no rules given) means "any peer".
type InboundPeerPolicyBackend interface {
	InstallInboundPolicyPeers(WorkloadPolicyReceipt, []InboundPort, []InboundPeerRule) (InboundReceipt, error)
}
