package proctree

import "sync/atomic"

// EdgeProvenance says how a node's parent edge was established. It is a
// closed set; an edge is never given a stronger label than its evidence.
type EdgeProvenance string

const (
	// ProvObserved: a kernel fork/exec record carried the child's own
	// generation AND named the parent's generation (start time + pid
	// namespace), and the parent node held under that pid is that generation.
	ProvObserved EdgeProvenance = "observed"
	// ProvRepaired: reconstructed after the fact, either from /proc
	// (ppid + start-time verification) or from Linux orphan-adoption
	// semantics. With Node.Reparented set the parent is an adopter, not the
	// creator.
	ProvRepaired EdgeProvenance = "repaired"
	// ProvLegacy: linked by PID only (older sensor records / bootstrap seeding)
	// with no generation evidence. Counted separately and NOT as attached in
	// the attach ratio; the reconciler upgrades it to repaired or removes it.
	ProvLegacy EdgeProvenance = "legacy"
	// ProvUnknown: no parent is known. Reported, never fabricated.
	ProvUnknown EdgeProvenance = "unknown"
)

const (
	classNone uint8 = iota
	classObserved
	classRepaired
	classLegacy
	classUnknown
)

// edgeLabel is the label surfaced on lineage APIs: the provenance when an edge
// exists, "unknown" for a non-root without an edge, "" for a root (ppid 0).
func (n *Node) edgeLabel() string {
	if n.HasParent {
		if n.Provenance == "" {
			return string(ProvLegacy)
		}
		return string(n.Provenance)
	}
	if n.PPID != 0 && n.PPID != n.PID {
		return string(ProvUnknown)
	}
	return ""
}

// lineageCounters are cheap atomics: they are bumped on the hot spawn path and
// read lock-free.
type lineageCounters struct {
	observed, repaired, legacy, unknown atomic.Uint64
	// wrongParentRejected counts links REFUSED because the evidence named a
	// different parent generation (PID reuse, stale parent, impossible start
	// order). scopeRejected counts refusals at a pid-namespace / cgroup
	// boundary (deliberately unlinked, not a conflict).
	wrongParentRejected, scopeRejected atomic.Uint64
	repairs, reconcileRuns             atomic.Uint64
	reconcileScanned, reconcileRejects atomic.Uint64
	reapedNodes, reparentedEdges       atomic.Uint64
	// reapAborted: reap phases skipped because /proc could not be listed or the
	// listing was implausibly small. reapUnknown: liveness probes that could
	// not tell alive from gone (never treated as dead).
	reapAborted, reapUnknown atomic.Uint64
	// reconcilerCreated: nodes the reconciler inserted from /proc.
	// observedReplaced: kernel-observed edges the reconciler replaced.
	reconcilerCreated, observedReplaced atomic.Uint64
	// cgroupMoveParent / cgroupMoveChild: cgroup moves tolerated (P2b-D).
	cgroupMoveParent, cgroupMoveChild atomic.Uint64
}

// LossCounters are the evidence-loss counters that explain missing spawn
// records, printed beside the ratios so a reader can see what the ratios do
// NOT cover. Filled by the daemon through Graph.SetLossReporter.
type LossCounters struct {
	RingbufDrops  uint64 `json:"ringbuf_drops"`
	ConsumerDrops uint64 `json:"consumer_drops"`
	DecodeDrops   uint64 `json:"decode_drops"`
	KernelDrops   uint64 `json:"kernel_drops"`
	ForkRateDrops uint64 `json:"fork_rate_drops"`
}

// LineageStats reports parent-edge accuracy. Event counters classify each real
// spawn-class record (fork or exec with ppid != 0) once at ingestion; a later
// repair moves the node's event from unknown/legacy to repaired. Roots
// (ppid 0) and bootstrap/reconcile-seeded nodes are not events.
type LineageStats struct {
	EventsWithObservedParent uint64 `json:"events_with_observed_parent"`
	EventsWithRepairedParent uint64 `json:"events_with_repaired_parent"`
	EventsParentLegacy       uint64 `json:"events_parent_legacy"`
	EventsParentUnknown      uint64 `json:"events_parent_unknown"`
	// AttachRatio = (observed+repaired) / (observed+repaired+legacy+unknown)
	// over spawn-class EVENTS that reached the graph at ingestion. It does NOT
	// see: synthetic/reconciler-created nodes, roots, or spawns lost before
	// the graph (kernel/ringbuf/decode drops, see Loss), and a repaired
	// adopter edge counts as attached. 1 when there are no events yet.
	AttachRatio float64 `json:"attach_ratio"`
	// CensusAttachRatio = nodes with an observed|repaired parent edge / ALL
	// live non-root nodes in the graph (synthetic and reconciler-created
	// included, adopter edges included). It still cannot see processes that
	// are in no node at all.
	CensusAttachRatio float64 `json:"census_attach_ratio"`
	// CreatorOnlyRatio is CensusAttachRatio with adopter (Reparented) edges
	// removed from the numerator: how many nodes have an edge to a parent that
	// is not an adopter. Edges with no kernel creator claim count as adopter.
	CreatorOnlyRatio float64 `json:"creator_only_ratio"`
	// CensusNonRootNodes is the shared denominator; NodesSynthetic how many of
	// them were not kernel spawn events.
	CensusNonRootNodes uint64 `json:"census_non_root_nodes"`
	NodesSynthetic     uint64 `json:"nodes_synthetic"`
	// ReconcilerCreatedNodes counts nodes inserted from /proc (cumulative).
	ReconcilerCreatedNodes uint64 `json:"reconciler_created_nodes"`
	// ObservedEdgesReplaced counts kernel-observed edges the reconciler
	// replaced (their old parent is kept in Node.PrevParent).
	ObservedEdgesReplaced uint64 `json:"observed_edges_replaced"`
	// ReapAborted / ReapUnknown: see lineageCounters.
	// CGroupMovesTolerated: a PAM/logind/systemd-run cgroup move that did NOT
	// cut a kernel-observed edge (P2b-D). ...ParentMoved: the forking parent's
	// own record reported a new cgroup that its child shares; ...ChildMoved: a
	// child already observed-linked to this exact parent generation changed
	// cgroup before its exec. New spawns whose parent cgroup differs at fork
	// time are NOT counted here: they stay refused (ScopeRejected).
	CGroupMovesParentMoved uint64 `json:"cgroup_moves_parent_moved"`
	CGroupMovesChildMoved  uint64 `json:"cgroup_moves_child_moved"`
	ReapAborted            uint64 `json:"reap_aborted"`
	ReapUnknown            uint64 `json:"reap_unknown"`
	WrongParentRejected    uint64 `json:"wrong_parent_rejected"`
	ScopeRejected          uint64 `json:"scope_rejected"`
	Repairs                uint64 `json:"repairs"`
	ReconcileRuns          uint64 `json:"reconcile_runs"`
	ReconcileScanned       uint64 `json:"reconcile_scanned"`
	ReconcileRejected      uint64 `json:"reconcile_rejected"`
	ReapedNodes            uint64 `json:"reaped_nodes"`
	// Live census of the current graph (not event counts).
	NodesObserved uint64 `json:"nodes_edge_observed"`
	NodesRepaired uint64 `json:"nodes_edge_repaired"`
	NodesReparent uint64 `json:"nodes_reparented"`
	NodesLegacy   uint64 `json:"nodes_edge_legacy"`
	NodesUnknown  uint64 `json:"nodes_edge_unknown"`
}

func (g *Graph) lineageStatsLocked() LineageStats {
	c := &g.ctr
	st := LineageStats{
		EventsWithObservedParent: c.observed.Load(),
		EventsWithRepairedParent: c.repaired.Load(),
		EventsParentLegacy:       c.legacy.Load(),
		EventsParentUnknown:      c.unknown.Load(),
		WrongParentRejected:      c.wrongParentRejected.Load(),
		ScopeRejected:            c.scopeRejected.Load(),
		Repairs:                  c.repairs.Load(),
		ReconcileRuns:            c.reconcileRuns.Load(),
		ReconcileScanned:         c.reconcileScanned.Load(),
		ReconcileRejected:        c.reconcileRejects.Load(),
		ReapedNodes:              c.reapedNodes.Load(),
		ReapAborted:              c.reapAborted.Load(),
		ReapUnknown:              c.reapUnknown.Load(),
		ReconcilerCreatedNodes:   c.reconcilerCreated.Load(),
		ObservedEdgesReplaced:    c.observedReplaced.Load(),
		CGroupMovesParentMoved:   c.cgroupMoveParent.Load(),
		CGroupMovesChildMoved:    c.cgroupMoveChild.Load(),
		AttachRatio:              1,
		CensusAttachRatio:        1,
		CreatorOnlyRatio:         1,
	}
	if all := st.EventsWithObservedParent + st.EventsWithRepairedParent + st.EventsParentLegacy + st.EventsParentUnknown; all > 0 {
		st.AttachRatio = float64(st.EventsWithObservedParent+st.EventsWithRepairedParent) / float64(all)
	}
	var attached, creatorOnly uint64
	for _, n := range g.nodes {
		if n.PPID != 0 && n.PPID != n.PID {
			st.CensusNonRootNodes++
			if n.Synthetic {
				st.NodesSynthetic++
			}
			if n.HasParent && (n.Provenance == ProvObserved || n.Provenance == ProvRepaired) {
				attached++
				if !n.Reparented {
					creatorOnly++
				}
			}
		}
		switch {
		case n.HasParent && n.Provenance == ProvObserved:
			st.NodesObserved++
		case n.HasParent && n.Provenance == ProvRepaired:
			st.NodesRepaired++
		case n.HasParent:
			st.NodesLegacy++
		case n.PPID != 0 && n.PPID != n.PID:
			st.NodesUnknown++
		}
		if n.HasParent && n.Reparented {
			st.NodesReparent++
		}
	}
	if st.CensusNonRootNodes > 0 {
		st.CensusAttachRatio = float64(attached) / float64(st.CensusNonRootNodes)
		st.CreatorOnlyRatio = float64(creatorOnly) / float64(st.CensusNonRootNodes)
	}
	return st
}

// countSpawnEventLocked classifies one spawn-class record. n's edge has just
// been decided. Synthetic nodes and roots are not events.
func (g *Graph) countSpawnEventLocked(n *Node, v scopeVerdict) {
	if n.Synthetic || n.PPID == 0 || n.PPID == n.PID {
		return
	}
	switch {
	case n.HasParent && n.Provenance == ProvObserved:
		g.ctr.observed.Add(1)
		n.eventClass = classObserved
	case n.HasParent && n.Provenance == ProvRepaired:
		g.ctr.repaired.Add(1)
		n.eventClass = classRepaired
	case n.HasParent:
		g.ctr.legacy.Add(1)
		n.eventClass = classLegacy
	default:
		g.ctr.unknown.Add(1)
		n.eventClass = classUnknown
		switch v {
		case verdictConflict:
			g.ctr.wrongParentRejected.Add(1)
		case verdictScope:
			g.ctr.scopeRejected.Add(1)
		}
	}
}

// reclassifyEventLocked moves a node's counted event to repaired after the
// reconciler attached a verified edge. No-op for nodes that were not counted.
func (g *Graph) reclassifyEventLocked(n *Node) {
	var from *atomic.Uint64
	switch n.eventClass {
	case classLegacy:
		from = &g.ctr.legacy
	case classUnknown:
		from = &g.ctr.unknown
	default:
		return
	}
	from.Add(^uint64(0))
	g.ctr.repaired.Add(1)
	n.eventClass = classRepaired
}

// EdgeRecord is one node's identity and parent edge, for audits and tooling.
type EdgeRecord struct {
	PID        uint32
	Identity   ProcessIdentity
	HasParent  bool
	Parent     ProcessIdentity
	Provenance EdgeProvenance
	Reparented bool
	Synthetic  bool
	// PrevParent/PrevProvenance: the edge a reconciler repair replaced (nil
	// when none), so replaced kernel evidence is not lost.
	PrevParent     *ProcessIdentity `json:"prev_parent,omitempty"`
	PrevProvenance EdgeProvenance   `json:"prev_provenance,omitempty"`
	// LegacyStartBootNS is the /proc start time (tick-truncated) a pid-only
	// node was seeded with; 0 for kernel-generation nodes.
	LegacyStartBootNS uint64
}

// ParentOf returns the parent edge of the node holding exactly generation id
// (kernel identity). ok is false when that generation is not in the graph.
// Without an edge, hasParent is false (the edge is unknown).
func (g *Graph) ParentOf(id ProcessIdentity) (parent ProcessIdentity, prov EdgeProvenance, reparented, hasParent, ok bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n := g.nodes[g.active[id.PID]]
	if n == nil || !n.Identity.SameGeneration(id) {
		return ProcessIdentity{}, "", false, false, false
	}
	if !n.HasParent {
		return ProcessIdentity{}, ProvUnknown, false, false, true
	}
	return n.Parent, n.Provenance, n.Reparented, true, true
}

// Edges copies every node's parent edge.
func (g *Graph) Edges() []EdgeRecord {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]EdgeRecord, 0, len(g.nodes))
	for id, n := range g.nodes {
		rec := EdgeRecord{PID: n.PID, Identity: id, HasParent: n.HasParent, Parent: n.Parent, Provenance: n.Provenance, Reparented: n.Reparented, Synthetic: n.Synthetic, LegacyStartBootNS: n.BootstrapStartBootNS, PrevProvenance: n.PrevProvenance}
		if n.PrevProvenance != "" {
			pp := n.PrevParent
			rec.PrevParent = &pp
		}
		out = append(out, rec)
	}
	return out
}
