package cagearm

import (
	"net/netip"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// allowedTTL bounds how stale the answer of EgressAllowed may be (a policy
// swap or disarm is picked up within this).
const allowedTTL = 15 * time.Second

type allowedEntry struct {
	at  time.Time
	eps []egressguard.Endpoint
}

// EgressAllowed is ADVISORY. It answers from the signed policy's STATIC tuples,
// cached for allowedTTL, and knows nothing of DNS-derived grants, a replaced
// allow set or the kernel generation: it can say "listed" for a tuple the
// kernel no longer allows and "not listed" for one it does. It exists for
// pivot/beacon warnings, never for an operator explanation or an enforcement
// claim; those use EffectiveAllows (effective.go), which reads the receipt and
// the kernel back.
//
// EgressAllowed reports whether the ARMED policy of the workload lists this
// destination. It is the pivot detections' question ("is this loopback
// service one the workload is meant to use?"), so every doubt answers false:
// no receipt, an unreadable receipt, a policy that does not verify, a
// protocol other than tcp/udp. It never blocks anything.
func (a *Armer) EgressAllowed(workload string, ip netip.Addr, port uint16, proto string) bool {
	var p uint8
	switch proto {
	case "tcp":
		p = 6
	case "udp":
		p = 17
	default:
		return false
	}
	ip = ip.Unmap()
	for _, e := range a.armedEndpoints(workload) {
		if e.IP == ip && e.Port == port && e.Protocol == p {
			return true
		}
	}
	return false
}

func (a *Armer) armedEndpoints(workload string) []egressguard.Endpoint {
	now := a.now()
	a.allowMu.Lock()
	if c, ok := a.allowCache[workload]; ok && now.Sub(c.at) < allowedTTL {
		a.allowMu.Unlock()
		return c.eps
	}
	a.allowMu.Unlock()

	var eps []egressguard.Endpoint
	if rec, err := a.load(workload); err == nil && a.Policies != nil {
		if pol, err := a.Policies.ActivePolicy(rec.Key, rec.SHA256); err == nil && pol.Hash == rec.PolicyHash {
			if got, err := pol.EgressEndpoints(); err == nil {
				eps = got
			}
		}
	}
	if len(eps) == 0 {
		return nil // not cached: arming (or a fixed store) is seen at once
	}
	a.allowMu.Lock()
	if a.allowCache == nil || len(a.allowCache) >= 256 {
		a.allowCache = map[string]allowedEntry{}
	}
	a.allowCache[workload] = allowedEntry{at: now, eps: eps}
	a.allowMu.Unlock()
	return eps
}
