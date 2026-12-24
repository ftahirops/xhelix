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
