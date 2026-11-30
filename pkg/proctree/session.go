package proctree

import (
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/source"
)

// relaxCGroupMoveLocked is the ONLY place a cgroup difference between parent
// and child is tolerated (P2b-D). sshd's privsep child is moved by
// PAM/logind into session-N.scope, so a node's recorded cgroup goes stale and
// the strict equality check would cut the edge to the user's shell. Two
// narrow cases, both requiring kernel evidence in the SAME record as the
// child's own generation naming this exact parent generation (so PID reuse and
// pid-namespace aliasing are excluded exactly as for any other edge):
//
//	A. parent moved: the record is a fork record (it carries the forking
//	   parent's cgroup at fork time, ClaimedParentCGroupID) whose parent
//	   cgroup equals the child's cgroup (the child inherited it; no
//	   CLONE_INTO_CGROUP) but differs from the cgroup recorded on the parent
//	   node. The parent's own record is first-hand evidence that it moved, so
//	   the node is updated. The parent must already be linked by a
//	   kernel-observed edge.
//	B. child moved: the child node already holds a kernel-observed edge to
//	   this very parent generation (created by its fork record) and its
//	   cgroup changed since (it was moved before exec). The existing proven
//	   edge is kept; nothing new is claimed.
//
// Not relaxed: a NEW spawn whose parent cgroup at fork time differs from the
// child's cgroup (CLONE_INTO_CGROUP, cgroup-crossing pid collisions), and an
// exec record of a child with no prior observed edge whose parent's recorded
// cgroup differs (the exec header carries no parent cgroup, so the move
// cannot be proven). A cgroup move never changes real_parent, so keeping a
// proven edge cannot graft a process under a parent that did not create it;
// it also stops "move yourself to a new cgroup" from shedding inherited
// taint, which the strict check allowed.
func (g *Graph) relaxCGroupMoveLocked(parent *Node, parentKey, childKey ProcessIdentity, n *Node, v scopeVerdict) scopeVerdict {
	if parent == nil || n == nil || !parent.Identity.Valid() || !n.Identity.Valid() || n.ClaimedParent.StartBootNS == 0 {
		return v
	}
	// Everything except cgroup equality must hold: same boot, parent older
	// than child, equal non-zero pid namespaces, record names this parent.
	if parent.Identity.BootID != n.Identity.BootID || parent.Identity.StartBootNS > n.Identity.StartBootNS ||
		parent.CGroupID == 0 || n.CGroupID == 0 ||
		parent.Identity.PIDNamespaceID == 0 || n.Identity.PIDNamespaceID == 0 ||
		parent.Identity.PIDNamespaceID != n.Identity.PIDNamespaceID ||
		n.ClaimedParent.StartBootNS != parent.Identity.StartBootNS ||
		(n.ClaimedParent.PIDNamespaceID != 0 && n.ClaimedParent.PIDNamespaceID != parent.Identity.PIDNamespaceID) {
		return v
	}
	// Case A.
	if n.ClaimedParentCGroupID != 0 {
		if n.ClaimedParentCGroupID == n.CGroupID && n.ClaimedParentCGroupID != parent.CGroupID &&
			parent.HasParent && parent.Provenance == ProvObserved && !parent.Reparented {
			parent.CGroupID = n.ClaimedParentCGroupID
			parent.CGroupMoves++
			g.ctr.cgroupMoveParent.Add(1)
			return verdictOK
		}
		return v
	}
	// Case B (exec record of a node already observed-linked to this parent).
	old := g.nodes[childKey]
	if old != nil && old.HasParent && old.Provenance == ProvObserved && !old.Reparented && old.Parent == parentKey &&
		old.Identity.SameGeneration(n.Identity) && old.CGroupID != 0 && old.CGroupID != n.CGroupID {
		n.CGroupMoves++
		g.ctr.cgroupMoveChild.Add(1)
		return verdictOK
	}
	return v
}

// AuditOfPID returns the audit login session of the active node for pid.
// Generation-correct for the active node only (a retired generation is never
// returned); ok is false when the node is unknown or carries no session.
func (g *Graph) AuditOfPID(pid uint32) (loginUID, sessionID uint32, ok bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := g.nodes[g.active[pid]]
	if n == nil || !n.AuditKnown {
		return 0, 0, false
	}
	return n.AuditLoginUID, n.AuditSessionID, true
}

// AncestorRef is one proven ancestor of a process.
type AncestorRef struct {
	Identity   ProcessIdentity
	PID        uint32
	Provenance EdgeProvenance
	CGroupID   uint64 // the ancestor's own cgroup (0 = unknown)
}

// ProvenAncestors walks parent edges upward from id (parent first, at most
// max) and stops at the first edge that is not a creator edge established by
// kernel evidence: only observed and repaired (/proc start-time verified)
// edges that are not adopter (Reparented) edges are followed. The chain is
// therefore "who really created whom", suitable as join evidence.
func (g *Graph) ProvenAncestors(id ProcessIdentity, cgroupID uint64, max int) []AncestorRef {
	if !id.Valid() || max <= 0 {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := g.nodes[g.active[id.PID]]
	if n == nil || !n.Identity.SameGeneration(id) || (cgroupID != 0 && n.CGroupID != cgroupID) {
		return nil
	}
	var out []AncestorRef
	for len(out) < max {
		if !n.HasParent || n.Reparented || (n.Provenance != ProvObserved && n.Provenance != ProvRepaired) || n.Parent == n.Identity {
			break
		}
		p := g.nodes[n.Parent]
		if p == nil {
			break
		}
		out = append(out, AncestorRef{Identity: p.Identity, PID: p.PID, Provenance: n.Provenance, CGroupID: p.CGroupID})
		n = p
	}
	return out
}

// PIDInfo is the identity-event view of the ACTIVE node for a pid.
type PIDInfo struct {
	Found      bool
	Uncertain  bool // lineage uncertain: the primary source is not trustworthy
	Ambiguous  bool // causal set has several members
	AuditKnown bool // the node carries a kernel audit login session
	Primary    lineage.LineageID
	// Facts used to verify that a log line's pid really is the daemon it
	// names (kernel-observed, not taken from the line). KernelObserved is
	// false for bootstrap/reconciler nodes and for nodes with no complete
	// kernel process identity.
	KernelObserved bool
	Image          string
	UID            uint32
	FirstSeen      time.Time
}

// InfoOfPID resolves a pid that arrived WITHOUT kernel identity (sudo/su log
// lines name the process by pid only) to its active node. Unlike SourceOf it
// sees kernel-identity nodes. The caller must treat the answer as a hint
// about "the process the log line names", not as a process generation.
func (g *Graph) InfoOfPID(pid uint32) PIDInfo {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := g.nodes[g.active[pid]]
	if n == nil {
		return PIDInfo{}
	}
	return PIDInfo{Found: true, Uncertain: n.LineageUncertain, Ambiguous: n.CausalSet.Ambiguous(), AuditKnown: n.AuditKnown, Primary: n.PrimarySource,
		KernelObserved: !n.Synthetic && n.Identity.Valid(), Image: n.ExecImage, UID: n.UID, FirstSeen: n.FirstSeen}
}

// SessionAttachResult describes AttachSessionRoot's outcome.
type SessionAttachResult uint8

const (
	SessionAttachNoNode   SessionAttachResult = iota // generation/cgroup mismatch or unknown
	SessionAttachSet                                 // root set (node had none)
	SessionAttachAlready                             // node already carried exactly this root
	SessionAttachReplaced                            // an allowed inherited root was replaced
	SessionAttachConflict                            // node carries a different root: left untouched
)

// AttachSessionRoot sets anchor as the process's session source when the process
// generation (and, when cgroupID != 0, cgroup) match the active node. If the node already has a
// different primary source it is replaced only when allowReplace(current)
// says that source is merely an inherited launcher root (e.g. the sshd
// service unit); otherwise nothing changes and SessionAttachConflict is
// returned: a wrong root is worse than none. Replacement resets the causal
// set to {anchor} so the session root is unambiguous.
func (g *Graph) AttachSessionRoot(id ProcessIdentity, cgroupID uint64, anchor lineage.LineageID, allowReplace func(lineage.LineageID) bool) SessionAttachResult {
	if anchor == 0 || !id.Valid() {
		return SessionAttachNoNode
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.nodes[g.active[id.PID]]
	if n == nil || !n.Identity.SameGeneration(id) || (cgroupID != 0 && n.CGroupID != cgroupID) {
		return SessionAttachNoNode
	}
	if n.PrimarySource == anchor && !n.LineageUncertain {
		n.CausalSet.Add(anchor)
		return SessionAttachAlready
	}
	res := SessionAttachSet
	var keep []lineage.LineageID
	if n.LineageUncertain {
		// Same semantics as AttributeSourceProcess: the kernel-proven session
		// identity supersedes an uncertain inherited lineage.
		n.LineageUncertain = false
	} else {
		if n.PrimarySource != 0 && n.PrimarySource != anchor {
			if allowReplace == nil || !allowReplace(n.PrimarySource) {
				return SessionAttachConflict
			}
			res = SessionAttachReplaced
		}
		for _, id := range n.CausalSet.Slice() {
			if id != n.PrimarySource || res != SessionAttachReplaced {
				keep = append(keep, id) // other taint (files, ptrace) is never dropped
			}
		}
	}
	n.PrimarySource = anchor
	n.CausalSet = source.NewCausalSet(append(keep, anchor)...)
	return res
}

// DetachSessionRoot withdraws a session root that turned out to be unreliable
// (a second conflicting login line claimed the session): every node whose
// primary source is anchor loses it, and the anchor leaves its causal set
// (other taint is kept). Returns the number of nodes changed. Rare operation:
// scans the graph under the write lock.
func (g *Graph) DetachSessionRoot(anchor lineage.LineageID) int {
	if anchor == 0 {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	changed := 0
	for _, n := range g.nodes {
		if n.PrimarySource != anchor && !n.CausalSet.Contains(anchor) {
			continue
		}
		var keep []lineage.LineageID
		for _, id := range n.CausalSet.Slice() {
			if id != anchor {
				keep = append(keep, id)
			}
		}
		if n.PrimarySource == anchor {
			n.PrimarySource = 0
		}
		n.CausalSet = source.NewCausalSet(keep...)
		changed++
	}
	return changed
}

// ExecInfo is the executable a process generation is running, from kernel
// evidence only.
type ExecInfo struct {
	Image  string // canonical exe path as the kernel exec record named it ("" = unknown)
	UID    uint32
	Source string // "exec_record", "inherited_exec_record" or "bootstrap_proc_exe"
}

// maxExecWalk bounds the fork-only ancestor walk.
const maxExecWalk = 8

// ExecImageOfProcess resolves the executable a process generation runs.
//
//   - the generation's own exec record (ExecImage) wins;
//   - a fork-only process (a web-server worker: fork, no exec) runs its
//     parent's image, so the nearest ancestor generation with an exec record
//     (or a /proc/<pid>/exe bootstrap read whose start time matches) names it.
//     The walk stops at a reparented or lineage-uncertain edge, at a missing
//     parent, and after maxExecWalk hops: unknown beats a guess.
//
// A pid-only bootstrap node is accepted for a kernel generation only when its
// /proc start time matches (the same PID-reuse guard as the identity upgrade).
// Residual (documented, not closed here): a fork child whose exec record was
// lost is reported with its parent's image.
func (g *Graph) ExecImageOfProcess(id ProcessIdentity) ExecInfo {
	if !id.Valid() {
		return ExecInfo{}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := g.nodes[id]
	if n == nil {
		if legacy, ok := g.active[id.PID]; ok && !legacy.Valid() {
			if ln := g.nodes[legacy]; ln != nil && bootstrapStartMatches(ln, id.StartBootNS) {
				n = ln
			}
		}
	}
	if n == nil {
		return ExecInfo{}
	}
	uid := n.UID
	for hop := 0; n != nil && hop < maxExecWalk; hop++ {
		if n.ExecImage != "" {
			src := "exec_record"
			if hop > 0 {
				src = "inherited_exec_record"
			}
			return ExecInfo{Image: n.ExecImage, UID: uid, Source: src}
		}
		if n.Synthetic && n.Image != "" && n.BootstrapStartBootNS != 0 {
			return ExecInfo{Image: n.Image, UID: uid, Source: "bootstrap_proc_exe"}
		}
		if !n.HasParent || n.Reparented || n.LineageUncertain || n.Parent == n.Identity {
			return ExecInfo{}
		}
		n = g.nodes[n.Parent]
	}
	return ExecInfo{}
}
