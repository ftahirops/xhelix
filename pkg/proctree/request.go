package proctree

import (
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/source"
)

// RequestAttachResult is the outcome of AttachRequestRoot (P2b-E).
type RequestAttachResult uint8

const (
	RequestAttachNoNode   RequestAttachResult = iota // generation/cgroup mismatch, unknown, or a legacy node that cannot be proven the same lifetime
	RequestAttachSet                                 // node had no root: request root set
	RequestAttachAlready                             // node already carried exactly this root
	RequestAttachReplaced                            // an allowed previous/launcher root was replaced
	RequestAttachConflict                            // node carries a root the caller may not replace: left untouched
)

// AttachRequestRoot makes anchor the process's CURRENT request root. Unlike
// AttributeSourceProcess it REPLACES instead of accumulating: every id in the
// node's causal set for which drop reports true (the previous request root, an
// inherited systemd/container launcher root, a vhost root) is removed and
// anchor becomes the primary source. Foreign taint (file/ptrace/session roots
// that drop rejects) is kept, so a worker carrying other provenance stays
// Ambiguous rather than having it silently washed. When the node's PRIMARY
// source is something drop rejects (e.g. an ssh session root) nothing changes
// and RequestAttachConflict is returned: a wrong root is worse than none.
//
// Generation-checked: id must be a kernel-observed identity; a pid-only node
// (bootstrap/reconcile seeded) is re-keyed to id only when its /proc start
// time matches id's kernel start time (same lifetime), exactly like the
// spawn path does. cgroupID must match the node's cgroup (a legacy node with
// an unknown cgroup adopts it). The previous primary source is returned so
// the caller can remember the parent scope (the unit root).
func (g *Graph) AttachRequestRoot(id ProcessIdentity, cgroupID uint64, anchor lineage.LineageID, drop func(lineage.LineageID) bool) (RequestAttachResult, lineage.LineageID) {
	if anchor == 0 || !id.Valid() || cgroupID == 0 {
		return RequestAttachNoNode, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := g.active[id.PID]
	if !ok {
		return RequestAttachNoNode, 0
	}
	n := g.nodes[key]
	if n == nil {
		return RequestAttachNoNode, 0
	}
	if !n.Identity.Valid() {
		// Legacy pid-only node: same lifetime only if the kernel start time
		// matches the /proc start time recorded at bootstrap.
		if g.nodes[id] != nil || !bootstrapStartMatches(n, id.StartBootNS) || (n.CGroupID != 0 && n.CGroupID != cgroupID) {
			return RequestAttachNoNode, 0
		}
		n.CGroupID = cgroupID
		g.rekeyLocked(key, id)
	} else if !n.Identity.SameGeneration(id) || n.CGroupID != cgroupID {
		return RequestAttachNoNode, 0
	}
	if n.PrimarySource == anchor && !n.LineageUncertain {
		n.CausalSet.Add(anchor)
		return RequestAttachAlready, 0
	}
	prev := n.PrimarySource
	res := RequestAttachSet
	// Foreign taint (every causal-set id drop rejects) is KEPT on both paths: an
	// uncertain inherited lineage is superseded as the primary source, but taint
	// the worker really carries is never silently washed (fail safe: the worker
	// stays Ambiguous, counted by the caller as worker_tainted).
	var keep []lineage.LineageID
	uncertain := n.LineageUncertain
	if uncertain {
		// The worker's own kernel-observed request identity supersedes an
		// uncertain inherited primary (same rule as a bound ssh session).
		n.LineageUncertain = false
		if prev != 0 {
			res = RequestAttachReplaced
		}
	} else if prev != 0 {
		if drop == nil || !drop(prev) {
			return RequestAttachConflict, 0
		}
		res = RequestAttachReplaced
	}
	for _, x := range n.CausalSet.Slice() {
		if x != anchor && (drop == nil || !drop(x)) {
			keep = append(keep, x)
		}
	}
	n.PrimarySource = anchor
	n.CausalSet = source.NewCausalSet(append(keep, anchor)...)
	return res, prev
}

// DetachRequestRoot removes every id for which drop reports true from the
// process's causal set and clears its primary source if that was one of them.
// Other taint stays. Generation + cgroup checked. Returns whether the node was
// found and changed.
func (g *Graph) DetachRequestRoot(id ProcessIdentity, cgroupID uint64, drop func(lineage.LineageID) bool) bool {
	if !id.Valid() || cgroupID == 0 || drop == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.nodes[g.active[id.PID]]
	if n == nil || !n.Identity.SameGeneration(id) || n.CGroupID != cgroupID {
		return false
	}
	changed := false
	var keep []lineage.LineageID
	for _, x := range n.CausalSet.Slice() {
		if drop(x) {
			changed = true
			continue
		}
		keep = append(keep, x)
	}
	if n.PrimarySource != 0 && drop(n.PrimarySource) {
		n.PrimarySource = 0
		changed = true
	}
	if changed {
		n.CausalSet = source.NewCausalSet(keep...)
	}
	return changed
}
