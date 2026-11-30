package proctree

import (
	"context"
	"sort"
	"time"
)

// ProcSnap is one live process as read from /proc.
type ProcSnap struct {
	PID, PPID uint32
	// StartNS is /proc/<pid>/stat starttime in ns since boot, truncated to one
	// clock tick (TickNS): the kernel's exact start_boottime lies in
	// [StartNS, StartNS+TickNS).
	StartNS, TickNS uint64
	PIDNS, CGroupID uint64
	// NSInit is true when the process is the init (NSpid == 1) of its own pid
	// namespace: it adopts that namespace's orphans.
	NSInit bool
	UID    uint32
	Comm   string
	Image  string
	Argv   []string
}

// ProbeState is the outcome of a cheap liveness probe.
type ProbeState uint8

const (
	// ProbeUnknown: the read failed for a reason that does not prove the
	// process is gone (EMFILE, EACCES, EIO, unparsable stat). Never a reason
	// to retire a node.
	ProbeUnknown ProbeState = iota
	// ProbeAlive: the process exists; StartNS/TickNS identify its lifetime.
	ProbeAlive
	// ProbeGone: positive evidence of exit (ENOENT/ESRCH, state X, or a
	// zombie whose thread group has no other live thread).
	ProbeGone
)

// ProcProbe is one single-read liveness observation of a pid.
type ProcProbe struct {
	State           ProbeState
	StartNS, TickNS uint64
}

// ProcSource abstracts /proc so the reconciler is testable and the non-Linux
// build compiles (its source is nil: reconciliation is a no-op).
type ProcSource interface {
	// PIDs lists live pids. An error (EMFILE/ENFILE/ENOMEM, ...) means the
	// listing is untrusted: the reconciler must not infer anything from it.
	PIDs() ([]uint32, error)
	// Probe is the cheap check (one stat read) used by the reap phase.
	Probe(pid uint32) ProcProbe
	// Snapshot is the deep read (identity, ns, cgroup, image) used to repair.
	Snapshot(pid uint32) (ProcSnap, bool)
}

// SetProcSource replaces the /proc view (tests, non-default mounts).
func (g *Graph) SetProcSource(src ProcSource) {
	g.mu.Lock()
	g.proc = src
	g.mu.Unlock()
}

// ReconcileConfig bounds one reconcile pass.
type ReconcileConfig struct {
	// MaxPIDs bounds DEEP /proc snapshots per pass; they are spent only on
	// repairs (each candidate costs up to two: itself and its parent). <=0
	// selects 2048.
	MaxPIDs int
	// ReapProbes bounds the cheap one-read liveness probes per pass,
	// independently of MaxPIDs so reaping can never starve repair (or the
	// reverse). <=0 selects 2*MaxPIDs.
	ReapProbes int
	// ReapGrace: only nodes without an event for this long are liveness-checked
	// for reaping. <=0 selects 3s.
	ReapGrace time.Duration
}

// ReconcileResult is the outcome of one pass.
type ReconcileResult struct {
	Scanned   int // /proc snapshots read
	Created   int // live processes missing from the graph that were added
	Repaired  int // edges attached/upgraded with start-time verification
	Rejected  int // candidates whose verification failed (edge left unknown)
	Reaped    int // nodes whose process is gone (exit event was lost)
	Remaining int // candidates left for later passes (bound hit)
	// ReapAborted: the reap phase was skipped (untrusted /proc listing).
	ReapAborted bool
	ReapUnknown int // probes that could not tell alive from gone
}

func (c ReconcileConfig) norm() ReconcileConfig {
	if c.MaxPIDs <= 0 {
		c.MaxPIDs = 2048
	}
	if c.ReapProbes <= 0 {
		c.ReapProbes = 2 * c.MaxPIDs
	}
	if c.ReapGrace <= 0 {
		c.ReapGrace = 3 * time.Second
	}
	return c
}

// startWindowMatches reports whether a kernel start_boottime (ns) is the one
// /proc reports as (snapStart, tick): kernel value in [snapStart, snapStart+tick)
// with slack both ways for clock rounding.
func startWindowMatches(kernelNS, snapStart, tick uint64) bool {
	if snapStart == 0 || tick == 0 || kernelNS == 0 {
		return false
	}
	lo := uint64(0)
	if snapStart > bootstrapStartSlackNS {
		lo = snapStart - bootstrapStartSlackNS
	}
	return kernelNS >= lo && kernelNS <= snapStart+tick+bootstrapStartSlackNS
}

// nodeMatchesSnap reports whether graph node n is the SAME process lifetime as
// the live /proc snapshot. Nodes with no usable start time cannot be verified.
func nodeMatchesSnap(n *Node, s ProcSnap) bool {
	if n.Identity.Valid() {
		return startWindowMatches(n.Identity.StartBootNS, s.StartNS, s.TickNS)
	}
	if n.BootstrapStartBootNS == 0 || s.StartNS == 0 {
		return false
	}
	d := n.BootstrapStartBootNS - s.StartNS
	if s.StartNS > n.BootstrapStartBootNS {
		d = s.StartNS - n.BootstrapStartBootNS
	}
	return d <= bootstrapStartSlackNS
}

func isKernelThread(s ProcSnap) bool { return s.PID == 2 || s.PPID == 2 }

// Reconcile runs one bounded repair/GC pass against /proc. It never invents a
// parent: an edge is attached only when /proc's ppid names a graph node whose
// own generation is verified by start time and the pair is scope-consistent.
//
// Phase A (reap) and Phase B (repair) have SEPARATE budgets (ReapProbes cheap
// stat reads vs MaxPIDs deep snapshots), so a host with thousands of live idle
// processes cannot starve repair. Phase A never infers death from a failed or
// implausible read: only positive evidence retires a node.
func (g *Graph) Reconcile(cfg ReconcileConfig) ReconcileResult {
	var res ReconcileResult
	if g == nil {
		return res
	}
	g.mu.RLock()
	src := g.proc
	activeNodes := len(g.active)
	g.mu.RUnlock()
	if src == nil {
		return res
	}
	cfg = cfg.norm()
	g.ctr.reconcileRuns.Add(1)

	live, listErr := src.PIDs()
	// An empty or much-too-small listing (EMFILE, truncated ReadDir, ...) is
	// untrusted: abort reaping and repair rather than act on it.
	if listErr != nil || len(live) == 0 || (activeNodes >= 256 && len(live)*8 < activeNodes) {
		g.ctr.reapAborted.Add(1)
		res.ReapAborted = true
		return res
	}

	// ---- Phase A: reap nodes whose process is gone (lost exit event).
	g.reapPhase(src, cfg, &res)

	// ---- Phase B: repair. Candidates: live pids missing from the graph, or
	// nodes with no/legacy/adopter parent edge.
	g.mu.RLock()
	var cands []uint32
	nowB := time.Now()
	for _, pid := range live {
		key, ok := g.active[pid]
		n := g.nodes[key]
		if !ok || n == nil {
			if t, dead := g.deadSeen[pid]; dead && nowB.Sub(t) < deadCacheTTL {
				continue
			}
			cands = append(cands, pid)
			continue
		}
		if g.repairCandidateLocked(key, n, nowB) {
			cands = append(cands, pid)
		}
	}
	rcursor := g.repairCursor
	g.mu.RUnlock()
	cands = rotateFrom(cands, func(p uint32) uint32 { return p }, rcursor)
	// Each candidate costs up to two snapshots (itself + its parent).
	if maxC := (cfg.MaxPIDs + 1) / 2; len(cands) > maxC {
		res.Remaining += len(cands) - maxC
		cands = cands[:maxC]
	}
	type snapped struct {
		snap   ProcSnap
		parent ProcSnap
		hasPar bool
	}
	snaps := make([]snapped, 0, len(cands))
	for _, pid := range cands {
		s, ok := src.Snapshot(pid)
		res.Scanned++
		if !ok {
			// A failed deep read is UNKNOWN; only a positive Gone probe
			// suppresses the pid (and never retires an existing node here).
			if src.Probe(pid).State == ProbeGone {
				g.markDead(pid)
			}
			g.mu.Lock()
			g.repairCursor = pid
			g.mu.Unlock()
			continue
		}
		sn := snapped{snap: s}
		if s.PPID != 0 {
			sn.parent, sn.hasPar = src.Snapshot(s.PPID)
			res.Scanned++
		}
		snaps = append(snaps, sn)
	}
	// Parents first: a parent that is also missing must be inserted before its
	// child is attached.
	sort.SliceStable(snaps, func(i, j int) bool { return snaps[i].snap.StartNS < snaps[j].snap.StartNS })
	for _, sn := range snaps {
		out := g.repairOne(sn.snap, sn.parent, sn.hasPar)
		res.Created += out.created
		res.Repaired += out.repaired
		res.Rejected += out.rejected
	}
	g.ctr.reconcileScanned.Add(uint64(res.Scanned))
	g.ctr.reconcileRejects.Add(uint64(res.Rejected))
	g.ctr.reconcilerCreated.Add(uint64(res.Created))
	return res
}

// repairCandidateLocked decides whether a graph node needs a repair look.
//
// Kernel-observed edges are evidence: an observed edge is a candidate only
// when its recorded parent generation is no longer live in the graph. A node
// the negative cache already rejected against the same (child, parent)
// generation pair is skipped until the entry expires or the parent changes.
func (g *Graph) repairCandidateLocked(key ProcessIdentity, n *Node, now time.Time) bool {
	if n.PPID == 0 && !n.HasParent {
		return false
	}
	if n.HasParent && n.Provenance == ProvObserved {
		if !n.Reparented || g.parentLiveLocked(n) {
			return false
		}
	} else if n.HasParent && n.Provenance != ProvLegacy && n.Provenance != "" {
		// Repaired edge: re-snapshot only if not yet verified against /proc
		// (or its parent changed); an already-verified adopter/uncertain edge
		// must not burn the repair budget every pass.
		if !n.Reparented || (n.edgeVerified && g.parentLiveLocked(n)) {
			return false
		}
	}
	if e, ok := g.rejects[key]; ok && now.Before(e.until) && g.active[n.PPID] == e.parent {
		return false
	}
	return true
}

// parentLiveLocked reports whether n's recorded parent generation is still the
// live node holding its pid.
func (g *Graph) parentLiveLocked(n *Node) bool {
	return g.nodes[n.Parent] != nil && g.active[n.Parent.PID] == n.Parent
}

// reapPhase retires nodes whose process is gone. Candidates are pids idle past
// ReapGrace, taken in pid order from a rotating cursor and capped at
// ReapProbes; each costs one stat read.
func (g *Graph) reapPhase(src ProcSource, cfg ReconcileConfig, res *ReconcileResult) {
	g.mu.RLock()
	cutoff := time.Now().Add(-cfg.ReapGrace)
	var pids []uint32
	for _, n := range g.nodes {
		if !n.LastEvent.After(cutoff) {
			pids = append(pids, n.PID)
		}
	}
	cursor := g.reapCursor
	g.mu.RUnlock()
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	pids = rotateFrom(pids, func(p uint32) uint32 { return p }, cursor)
	if len(pids) > cfg.ReapProbes {
		res.Remaining += len(pids) - cfg.ReapProbes
		pids = pids[:cfg.ReapProbes]
	}
	for _, pid := range pids {
		g.mu.RLock()
		key, ok := g.active[pid]
		n := g.nodes[key]
		stale := ok && n != nil && !n.LastEvent.After(cutoff)
		g.mu.RUnlock()
		if !stale {
			continue
		}
		pr := src.Probe(pid)
		if pr.State == ProbeUnknown {
			res.ReapUnknown++
			g.ctr.reapUnknown.Add(1)
			g.mu.Lock()
			g.reapCursor = pid
			g.mu.Unlock()
			continue
		}
		if pr.State == ProbeGone {
			g.markDead(pid)
		}
		g.mu.Lock()
		g.reapCursor = pid
		if n := g.nodes[key]; n != nil && g.active[pid] == key {
			switch {
			case pr.State == ProbeGone:
				if g.retireLocked(key, false) {
					res.Reaped++
					g.ctr.reapedNodes.Add(1)
				}
			case n.Identity.Valid() || n.BootstrapStartBootNS != 0:
				if !nodeMatchesSnap(n, ProcSnap{StartNS: pr.StartNS, TickNS: pr.TickNS}) && g.retireLocked(key, true) {
					res.Reaped++ // PID was reused; the old generation is gone
					g.ctr.reapedNodes.Add(1)
				}
			}
		}
		g.mu.Unlock()
	}
}

func (g *Graph) markDead(pid uint32) {
	g.mu.Lock()
	g.markDeadLocked(pid)
	g.mu.Unlock()
}

func (g *Graph) markDeadLocked(pid uint32) {
	if g.deadSeen == nil || len(g.deadSeen) >= deadCacheMax {
		g.deadSeen = make(map[uint32]time.Time, 256)
	}
	g.deadSeen[pid] = time.Now()
}

// rotateFrom returns xs (sorted by key) starting at the first key > cursor,
// wrapping around, so successive bounded passes cover everything.
func rotateFrom[T any](xs []T, key func(T) uint32, cursor uint32) []T {
	i := sort.Search(len(xs), func(i int) bool { return key(xs[i]) > cursor })
	if i == 0 || i >= len(xs) {
		return xs
	}
	out := make([]T, 0, len(xs))
	out = append(out, xs[i:]...)
	return append(out, xs[:i]...)
}

type repairOutcome struct{ created, repaired, rejected int }

// repairOne attaches one live process (taking g.mu itself; the graph is only
// ever mutated under it, one process at a time).
func (g *Graph) repairOne(cs, ps ProcSnap, haveParent bool) repairOutcome {
	var out repairOutcome
	g.mu.Lock()
	defer g.mu.Unlock()
	g.repairCursor = cs.PID
	key, ok := g.active[cs.PID]
	n := g.nodes[key]
	if ok && n != nil && !nodeMatchesSnap(n, cs) {
		// A different generation holds this pid (or we cannot verify it): leave
		// it to the reap phase; never attach edges to an unverified node.
		return out
	}
	if (!ok || n == nil) && isKernelThread(cs) {
		// Never graph kernel threads from /proc (noise); one that bootstrap
		// already seeded is still verified below.
		g.markDeadLocked(cs.PID)
		return out
	}
	if !ok || n == nil {
		node := Node{
			PID: cs.PID, PPID: cs.PPID, Comm: cs.Comm, Image: cs.Image, UID: cs.UID,
			Argv: cs.Argv, CGroupID: cs.CGroupID,
			BootstrapStartBootNS: cs.StartNS, BootstrapStartTickNS: cs.TickNS,
			Synthetic: true, DeferParent: true,
		}
		g.mu.Unlock()
		inserted := g.OnSpawn(node)
		g.mu.Lock()
		if !inserted {
			return out
		}
		key, ok = g.active[cs.PID]
		n = g.nodes[key]
		if !ok || n == nil || !nodeMatchesSnap(n, cs) {
			return out
		}
		out.created++
	}
	if cs.PPID == 0 || cs.PPID == cs.PID || !haveParent {
		// Parent is gone or unreadable: an existing legacy edge to a parent we
		// cannot verify is withdrawn; otherwise leave unknown.
		g.withdrawUnverifiedLocked(n, &out)
		return out
	}
	g.attachVerifiedLocked(key, n, cs, ps, &out)
	return out
}

// withdrawUnverifiedLocked removes a legacy (pid-only) edge that could not be
// verified. Observed edges are kernel evidence and are never withdrawn here.
func (g *Graph) withdrawUnverifiedLocked(n *Node, out *repairOutcome) {
	if !n.HasParent || n.Provenance != ProvLegacy {
		return
	}
	g.detachLocked(n)
	g.demoteEventLocked(n)
	out.rejected++
}

func (g *Graph) detachLocked(n *Node) {
	if p := g.nodes[n.Parent]; p != nil {
		delete(p.Children, n.Identity)
	}
	n.Parent, n.HasParent, n.Provenance, n.Reparented = ProcessIdentity{}, false, "", false
}

// demoteEventLocked moves a counted legacy event to unknown after its edge was
// refuted.
func (g *Graph) demoteEventLocked(n *Node) {
	if n.eventClass == classLegacy {
		g.ctr.legacy.Add(^uint64(0))
		g.ctr.unknown.Add(1)
		n.eventClass = classUnknown
	}
}

// Rejection reasons for the negative cache.
const (
	rejStale uint8 = iota + 1 // node under ppid is not the live generation
	rejScope                  // pid-namespace / cgroup boundary
	rejOrder                  // parent started after the child
	rejCycle                  // edge would create a cycle
)

const (
	rejectTTL = 5 * time.Minute
	rejectMax = 1 << 15
)

// rejectEntry remembers one rejection: the (child generation, parent
// generation, reason) triple, so a repeat evaluation of the same facts is
// neither re-counted nor re-snapshotted.
type rejectEntry struct {
	childStart, parentStart uint64
	parent                  ProcessIdentity
	reason                  uint8
	until                   time.Time
}

// rejectLocked refuses a candidate edge. Counters and out.rejected move only
// on the TRANSITION into a new (child gen, parent gen, reason); re-evaluating
// the same rejected facts is silent. The cache is bounded (cleared when full,
// which can at worst re-count one rejection per entry).
func (g *Graph) rejectLocked(key ProcessIdentity, n *Node, cs, ps ProcSnap, pkey ProcessIdentity, reason uint8, out *repairOutcome) {
	e := rejectEntry{childStart: cs.StartNS, parentStart: ps.StartNS, parent: pkey, reason: reason}
	if old, ok := g.rejects[key]; ok && old.childStart == e.childStart && old.parentStart == e.parentStart && old.parent == e.parent && old.reason == e.reason {
		g.withdrawUnverifiedLocked(n, out)
		return
	}
	if g.rejects == nil || len(g.rejects) >= rejectMax {
		g.rejects = make(map[ProcessIdentity]rejectEntry, 256)
	}
	e.until = time.Now().Add(rejectTTL)
	g.rejects[key] = e
	if reason == rejScope {
		g.ctr.scopeRejected.Add(1)
	} else {
		g.ctr.wrongParentRejected.Add(1)
	}
	out.rejected++
	g.withdrawUnverifiedLocked(n, out)
}

// attachVerifiedLocked applies the repair rules. All of:
//  1. a graph node exists under ppid and is the LIVE generation of that pid
//     (start time verified against /proc);
//  2. same pid namespace (both known);
//  3. creator edges: parent started no later than the child and same cgroup;
//     adopter edges (ppid 1, a pid-namespace init, or a parent that
//     contradicts the child's own kernel claim) skip ordering/cgroup but are
//     marked Reparented and never inherit source;
//  4. if the child's own kernel record named a parent generation, a creator
//     edge must match it; a mismatch means the creator is gone and /proc
//     shows an adopter;
//  5. no cycle;
//  6. a kernel-observed edge whose parent is still live is never replaced; a
//     replaced edge is remembered in Node.PrevParent/PrevProvenance.
//
// An edge with NO kernel creator claim cannot be proven to be the creator
// (subreapers: systemd --user, container shims, PR_SET_CHILD_SUBREAPER
// supervisors adopt orphans too), so it is Reparented even to a non-init
// parent; the ordering and cgroup sanity checks still apply to it.
func (g *Graph) attachVerifiedLocked(key ProcessIdentity, n *Node, cs, ps ProcSnap, out *repairOutcome) {
	pkey, ok := g.active[cs.PPID]
	pn := g.nodes[pkey]
	if !ok || pn == nil || pn == n {
		// Parent not in graph: nothing to attach to. An existing legacy edge
		// stays (it names a node, so the node exists) -- unreachable here.
		g.withdrawUnverifiedLocked(n, out)
		return
	}
	if !nodeMatchesSnap(pn, ps) {
		// The node under that pid is not the live process: stale/reused.
		g.rejectLocked(key, n, cs, ps, pkey, rejStale, out)
		return
	}
	if cs.PIDNS == 0 || ps.PIDNS == 0 || cs.PIDNS != ps.PIDNS ||
		(n.Identity.PIDNamespaceID != 0 && n.Identity.PIDNamespaceID != cs.PIDNS) {
		g.rejectLocked(key, n, cs, ps, pkey, rejScope, out)
		return
	}
	adopter := cs.PPID == 1 || ps.NSInit
	claim := n.ClaimedParent
	if claim.StartBootNS != 0 && !startWindowMatches(claim.StartBootNS, ps.StartNS, ps.TickNS) {
		// The kernel told us who created it, and that is not the live parent.
		adopter = true
	}
	if !adopter {
		if ps.StartNS > cs.StartNS {
			g.rejectLocked(key, n, cs, ps, pkey, rejOrder, out)
			return
		}
		if cs.CGroupID == 0 || ps.CGroupID == 0 || cs.CGroupID != ps.CGroupID {
			g.rejectLocked(key, n, cs, ps, pkey, rejScope, out)
			return
		}
	}
	if g.wouldCreateCycleLocked(key, pkey) {
		g.rejectLocked(key, n, cs, ps, pkey, rejCycle, out)
		return
	}
	reparented := adopter || claim.StartBootNS == 0
	prov := ProvRepaired
	if !reparented && n.Identity.Valid() {
		// The kernel record named exactly this parent generation; the parent
		// simply was not in the graph when the record arrived.
		prov = ProvObserved
	}
	if n.HasParent && n.Parent == pkey && n.Provenance == prov && n.Reparented == reparented {
		n.edgeVerified = true
		delete(g.rejects, key)
		return // already correct
	}
	if n.HasParent && n.Provenance == ProvObserved && n.Parent != pkey && g.parentLiveLocked(n) {
		return // kernel evidence with a live parent is not overwritten
	}
	if n.HasParent {
		if p := g.nodes[n.Parent]; p != nil {
			delete(p.Children, key)
		}
		if n.Parent != pkey {
			n.PrevParent, n.PrevProvenance = n.Parent, n.Provenance
			if n.Provenance == ProvObserved {
				g.ctr.observedReplaced.Add(1)
			}
		}
	}
	n.Parent, n.HasParent, n.Provenance, n.Reparented = pkey, true, prov, reparented
	n.edgeVerified = true
	delete(g.rejects, key)
	pn.Children[key] = struct{}{}
	if reparented {
		g.ctr.reparentedEdges.Add(1)
	}
	if prov == ProvObserved && n.eventClass != classObserved && n.eventClass != classNone {
		moveClass(g, n, classObserved)
	} else if prov == ProvRepaired {
		g.reclassifyEventLocked(n)
	}
	g.ctr.repairs.Add(1)
	out.repaired++
}

func moveClass(g *Graph, n *Node, to uint8) {
	switch n.eventClass {
	case classLegacy:
		g.ctr.legacy.Add(^uint64(0))
	case classUnknown:
		g.ctr.unknown.Add(^uint64(0))
	case classRepaired:
		g.ctr.repaired.Add(^uint64(0))
	default:
		return
	}
	if to == classObserved {
		g.ctr.observed.Add(1)
	}
	n.eventClass = to
}

// ReconcilerOptions configures RunReconciler.
type ReconcilerOptions struct {
	// Loss returns a monotonically increasing evidence-loss counter (ring
	// buffer + consumer + decode + kernel + fork-rate-guard drops). An increase
	// schedules a reconcile pass.
	Loss func() uint64
	// Poll is how often Loss is sampled (default 1s). Debounce delays a
	// triggered pass so a burst settles first (default 500ms). MinGap is the
	// minimum time between passes (default 2s). Sweep is the periodic pass
	// interval with no loss (default 60s).
	Poll, Debounce, MinGap, Sweep time.Duration
	Config                        ReconcileConfig
	// OnPass, if set, is called after every pass (logging).
	OnPass func(reason string, r ReconcileResult)
}

// RunReconciler runs a startup pass (repeated until nothing remains, at most
// 16 bounded passes), then loss-triggered and periodic passes, until ctx ends.
// Work per pass is bounded by Config.MaxPIDs and passes are rate-limited.
func (g *Graph) RunReconciler(ctx context.Context, o ReconcilerOptions) {
	if g == nil {
		return
	}
	if o.Poll <= 0 {
		o.Poll = time.Second
	}
	if o.Debounce <= 0 {
		o.Debounce = 500 * time.Millisecond
	}
	if o.MinGap <= 0 {
		o.MinGap = 2 * time.Second
	}
	if o.Sweep <= 0 {
		o.Sweep = time.Minute
	}
	pass := func(reason string) ReconcileResult {
		r := g.Reconcile(o.Config)
		if o.OnPass != nil {
			o.OnPass(reason, r)
		}
		return r
	}
	// Startup: repeat bounded passes while they still change something. A pass
	// that creates/repairs/reaps/rejects nothing new ends the loop even if
	// unrepairable candidates remain (they are rejected-and-cached or unknown).
	for i := 0; i < 16; i++ {
		r := pass("startup")
		if r.Remaining == 0 || r.ReapAborted || r.Created+r.Repaired+r.Reaped+r.Rejected == 0 {
			break
		}
	}
	var lastLoss uint64
	if o.Loss != nil {
		lastLoss = o.Loss()
	}
	lastRun := time.Now()
	lastSweep := time.Now()
	tick := time.NewTicker(o.Poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		reason := ""
		if o.Loss != nil {
			if cur := o.Loss(); cur > lastLoss {
				lastLoss, reason = cur, "loss"
			}
		}
		if reason == "" && time.Since(lastSweep) >= o.Sweep {
			reason = "sweep"
		}
		if reason == "" {
			continue
		}
		if reason == "loss" {
			select {
			case <-ctx.Done():
				return
			case <-time.After(o.Debounce):
			}
		}
		if wait := o.MinGap - time.Since(lastRun); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		pass(reason)
		lastRun = time.Now()
		if reason == "sweep" {
			lastSweep = lastRun
		}
	}
}
