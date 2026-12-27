package cagearm

import (
	"net/netip"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// The cage.effective payload (review finding 8): the VERIFIED view (finding 16)
// plus, per enforced tuple, which static rule and which names produced it, the
// signed hostnames with their answer and kernel-verification ages, and the
// signed-policy-versus-kernel comparison. Built here so the daemon and the VM
// proof fixtures run the same code.

// ExplainedEntry is one enforced tuple with the reasons that grant it.
type ExplainedEntry struct {
	EffectiveEntry
	Sources []string `json:"sources"`
}

// EffectivePayload is the cage.effective reply.
type EffectivePayload struct {
	EffectiveView
	Explained       []ExplainedEntry `json:"explained"`
	ProvenanceError string           `json:"provenance_error,omitempty"`
	// Names: the signed hostnames with their current addresses, the age of the
	// DNS answer and of the last kernel verification (empty when hostname
	// refresh is off). Deep: signed policy vs kernel readback; nil whenever it
	// could not be computed (never a silent match).
	Names []cagedns.NameStatus `json:"names"`
	Deep  *DeepResult          `json:"deep,omitempty"`
	// DeepUnverified: the cage does NOT verify (Verified is false); Deep was
	// computed from an unverified raw kernel listing to name what differs.
	DeepUnverified bool `json:"deep_unverified,omitempty"`
}

// Unattributed marks an enforced tuple no current rule or name answer explains.
const Unattributed = "unattributed: not in the current signed static policy or any current name answer"

// ExplainEffective attaches sources to the entries of a VERIFIED view; an
// unverified view explains nothing.
func ExplainEffective(v EffectiveView, prov map[egressguard.Endpoint][]string) []ExplainedEntry {
	out := []ExplainedEntry{}
	if !v.Verified {
		return out
	}
	for _, e := range v.Entries {
		item := ExplainedEntry{EffectiveEntry: e, Sources: []string{}}
		if ip, err := netip.ParseAddr(e.IP); err == nil {
			var proto uint8
			switch e.Proto {
			case "tcp":
				proto = 6
			case "udp":
				proto = 17
			}
			item.Sources = append(item.Sources, prov[egressguard.Endpoint{IP: ip, Protocol: proto, Port: e.Port}]...)
		}
		if len(item.Sources) == 0 {
			item.Sources = append(item.Sources, Unattributed)
		}
		out = append(out, item)
	}
	return out
}

// AssembleEffective builds the payload from its parts (pure). The deep
// comparison needs the static policy: when it is unreadable (staticErr) Deep
// stays nil and ProvenanceError says why.
func AssembleEffective(v EffectiveView, static []egressguard.Endpoint, staticErr string, prov map[egressguard.Endpoint][]string, dns *cagedns.WorkloadStatus) EffectivePayload {
	out := EffectivePayload{EffectiveView: v, Explained: []ExplainedEntry{}, Names: []cagedns.NameStatus{}}
	if !v.Verified {
		return out
	}
	if dns != nil && dns.Names != nil {
		out.Names = dns.Names
	}
	out.Explained = ExplainEffective(v, prov)
	if staticErr != "" {
		out.ProvenanceError = "static policy unreadable, sources are incomplete: " + staticErr
		return out
	}
	permitted := make([]egressguard.Endpoint, 0, len(prov))
	for e := range prov {
		permitted = append(permitted, e)
	}
	d := DeepCompare(static, permitted, v.Entries)
	out.Deep = &d
	return out
}

// BuildEffective is the daemon's cage.effective: verify the cage against the
// kernel, then attach provenance. allowed returns the signed policy's static
// tuples; ref may be nil (hostname refresh off).
func BuildEffective(a *Armer, workload string, allowed func(workload string) (cagedns.Allowed, error), ref *cagedns.Refresher) EffectivePayload {
	v := a.EffectiveAllows(workload)
	if !v.Verified {
		out := AssembleEffective(v, nil, "", nil, nil)
		// A cage that is broken (tampered kernel set, lost entry) still gets a
		// deep comparison so the operator sees WHICH tuples differ. It claims
		// nothing: Verified stays false and no entries are listed.
		if v.State == StateBroken {
			if raw, err := a.RawAllows(workload); err == nil {
				if al, err := allowed(workload); err == nil {
					permitted := al.Static
					d := DeepCompare(al.Static, permitted, raw)
					out.Deep, out.DeepUnverified = &d, true
				}
			}
		}
		return out
	}
	var static []egressguard.Endpoint
	staticErr := ""
	if al, err := allowed(workload); err != nil {
		staticErr = err.Error()
	} else {
		static = al.Static
	}
	var prov map[egressguard.Endpoint][]string
	var dns *cagedns.WorkloadStatus
	if ref != nil {
		prov = ref.Provenance(workload, static)
		for _, ws := range ref.Status().Workloads {
			if ws.Workload == workload {
				ws := ws
				dns = &ws
			}
		}
	} else {
		prov = map[egressguard.Endpoint][]string{}
		for _, e := range static {
			prov[e] = append(prov[e], "static policy")
		}
	}
	return AssembleEffective(v, static, staticErr, prov, dns)
}
