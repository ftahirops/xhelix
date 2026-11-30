package proctree

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/source"
)

// Fix 1: thousands of live idle nodes must not consume the repair budget.
func TestReapDoesNotStarveRepair(t *testing.T) {
	g := New(1000)
	init := snap(1, 0, 10, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	m := map[uint32]ProcSnap{1: init}
	for i := uint32(0); i < 200; i++ { // live, idle, already attached
		c := snap(100+i, 1, 1_000+uint64(i), 7)
		m[c.PID] = c
		g.OnSpawn(Node{PID: c.PID, PPID: 1, Identity: gen(c), CGroupID: 7, ClaimedParent: gen(init)})
	}
	missed := snap(9000, 1, 50_000, 7) // live, never graphed
	m[missed.PID] = missed
	fp := &fakeProc{m: m}
	g.SetProcSource(fp)
	res := g.Reconcile(ReconcileConfig{MaxPIDs: 10, ReapGrace: time.Nanosecond})
	if res.Created != 1 || res.Repaired != 1 {
		t.Fatalf("repair starved by reap candidates: %+v", res)
	}
	if fp.probes > 20 {
		t.Fatalf("reap probes %d exceed ReapProbes bound", fp.probes)
	}
	// Reaping itself still rotates through everything over several passes.
	for i := 0; i < 20; i++ {
		g.Reconcile(ReconcileConfig{MaxPIDs: 10, ReapGrace: time.Nanosecond})
	}
	if g.Count() != 202 { // init + 200 + missed
		t.Fatalf("live nodes lost: %d", g.Count())
	}
}

// Fix 2: a failed /proc listing (EMFILE...) must not mass-reap the graph.
func TestPIDsFailureLeavesGraphIntact(t *testing.T) {
	for name, fp := range map[string]*fakeProc{
		"error": {m: map[uint32]ProcSnap{}, pidsErr: errors.New("EMFILE")},
		"empty": {m: map[uint32]ProcSnap{}},
	} {
		g := New(100)
		for i := uint32(0); i < 5; i++ {
			s := snap(100+i, 1, 1_000+uint64(i), 7)
			g.OnSpawn(Node{PID: s.PID, Identity: gen(s), CGroupID: 7})
		}
		g.SetProcSource(fp)
		res := g.Reconcile(staleCfg())
		if g.Count() != 5 || res.Reaped != 0 || !res.ReapAborted || g.Stats().Lineage.ReapAborted != 1 {
			t.Fatalf("%s: graph damaged or abort not counted: count=%d res=%+v", name, g.Count(), res)
		}
	}
}

// Fix 2: an implausibly small listing (far below the node count) aborts.
func TestImplausiblySmallListingAborts(t *testing.T) {
	g := New(1000)
	m := map[uint32]ProcSnap{}
	for i := uint32(0); i < 300; i++ {
		s := snap(100+i, 1, 1_000+uint64(i), 7)
		m[s.PID] = s
		g.OnSpawn(Node{PID: s.PID, Identity: gen(s), CGroupID: 7})
	}
	small := &fakeProc{m: map[uint32]ProcSnap{100: m[100]}}
	g.SetProcSource(small)
	res := g.Reconcile(staleCfg())
	if !res.ReapAborted || g.Count() != 300 {
		t.Fatalf("res=%+v count=%d", res, g.Count())
	}
}

// Fix 2: a liveness probe that cannot tell is UNKNOWN, never dead.
func TestUnknownProbeNeverRetires(t *testing.T) {
	g := New(100)
	init, c := snap(1, 0, 10, 7), snap(100, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: gen(c), CGroupID: 7, ClaimedParent: gen(init)})
	fp := &fakeProc{m: map[uint32]ProcSnap{1: init}, probeUnknown: map[uint32]bool{100: true}}
	g.SetProcSource(fp)
	res := g.Reconcile(staleCfg())
	if g.Count() != 2 || res.Reaped != 0 || res.ReapUnknown != 1 || g.Stats().Lineage.ReapUnknown != 1 {
		t.Fatalf("unknown probe retired a node: count=%d res=%+v", g.Count(), res)
	}
	// Positive evidence (ENOENT) does retire it.
	fp.probeUnknown = nil
	if res := g.Reconcile(staleCfg()); res.Reaped != 1 {
		t.Fatalf("gone not reaped: %+v", res)
	}
}

// A failed deep Snapshot of a live process (probe says alive) neither retires
// nor negative-caches an existing node.
func TestSnapshotFailureIsNotDeath(t *testing.T) {
	g := New(100)
	init, c := snap(1, 0, 10, 7), snap(100, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: gen(c), CGroupID: 7}) // unclaimed => repair candidate
	fp := &fakeProc{m: map[uint32]ProcSnap{1: init, 100: c}, snapFail: map[uint32]bool{100: true}}
	g.SetProcSource(fp)
	g.Reconcile(staleCfg())
	if g.Count() != 2 {
		t.Fatal("snapshot failure retired a live node")
	}
	if _, ok := g.deadSeen[100]; ok {
		t.Fatal("snapshot failure of a live pid was negative-cached as dead")
	}
}

// Fix 3: re-evaluating the same rejected facts does not grow the counters and
// stops costing snapshots.
func TestRejectCountersIdempotentAcrossPasses(t *testing.T) {
	g := New(100)
	P, C := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 8) // cgroup boundary
	g.OnSpawn(Node{PID: 100, Identity: gen(P), CGroupID: 7})
	fp := &fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}}
	g.SetProcSource(fp)
	g.Reconcile(staleCfg())
	snapsAfter1 := fp.snaps
	for i := 0; i < 5; i++ {
		g.Reconcile(staleCfg())
	}
	if st := g.Stats().Lineage; st.ScopeRejected != 1 {
		t.Fatalf("scope_rejected grew on re-evaluation: %d", st.ScopeRejected)
	}
	if fp.snaps != snapsAfter1 {
		t.Fatalf("rejected candidate re-snapshotted: %d -> %d", snapsAfter1, fp.snaps)
	}
	// Even when the candidate filter is bypassed, re-evaluating the same
	// (child gen, parent gen, reason) facts is silent.
	for i := 0; i < 5; i++ {
		g.repairOne(C, P, true)
	}
	if st := g.Stats().Lineage; st.ScopeRejected != 1 {
		t.Fatalf("scope_rejected grew on direct re-evaluation: %d", st.ScopeRejected)
	}
	// wrong-parent (impossible order) likewise.
	g2 := New(100)
	P2, C2 := snap(100, 1, 5_000, 7), snap(200, 100, 2_000, 7)
	g2.OnSpawn(Node{PID: 100, Identity: gen(P2), CGroupID: 7})
	g2.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P2, 200: C2}})
	for i := 0; i < 5; i++ {
		g2.Reconcile(staleCfg())
	}
	if st := g2.Stats().Lineage; st.WrongParentRejected != 1 {
		t.Fatalf("wrong_parent_rejected grew: %d", st.WrongParentRejected)
	}
}

// Fix 3: the startup loop ends when passes stop changing anything.
func TestStartupLoopTerminatesOnNoProgress(t *testing.T) {
	g := New(1000)
	P := snap(100, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 100, Identity: gen(P), CGroupID: 7})
	m := map[uint32]ProcSnap{100: P}
	for i := uint32(0); i < 30; i++ { // all unrepairable: cgroup boundary
		c := snap(200+i, 100, 2_000+uint64(i), 8)
		m[c.PID] = c
	}
	g.SetProcSource(&fakeProc{m: m})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n := 0
	g.RunReconciler(ctx, ReconcilerOptions{Config: ReconcileConfig{MaxPIDs: 8, ReapGrace: time.Hour}, OnPass: func(string, ReconcileResult) { n++ }})
	if n >= 16 {
		t.Fatalf("startup loop burned %d passes", n)
	}
	if st := g.Stats().Lineage; st.ScopeRejected != 30 {
		t.Fatalf("each unrepairable child must be counted once: %d", st.ScopeRejected)
	}
}

// Fix 4: census/creator-only ratios, reconciler-created nodes and loss
// counters are reported next to the event attach ratio.
func TestCensusRatiosAndLossCounters(t *testing.T) {
	g := New(100)
	init, a, synth := snap(1, 0, 10, 7), snap(100, 1, 1_000, 7), snap(101, 1, 1_100, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: gen(a), CGroupID: 7, ClaimedParent: gen(init)}) // observed, creator
	g.OnSpawn(Node{PID: 102, PPID: 999, Identity: gen(snap(102, 999, 1_200, 7)), CGroupID: 7})  // unknown
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{1: init, 100: a, 101: synth, 102: snap(102, 999, 1_200, 7)}})
	g.SetLossReporter(func() LossCounters { return LossCounters{KernelDrops: 3, ForkRateDrops: 4} })
	g.Reconcile(ReconcileConfig{MaxPIDs: 100, ReapGrace: time.Hour})
	st := g.Stats()
	l := st.Lineage
	// non-root nodes: 100 (observed), 101 (reconciler, repaired+reparented), 102 (unknown)
	if l.CensusNonRootNodes != 3 || l.ReconcilerCreatedNodes != 1 || l.NodesSynthetic != 1 {
		t.Fatalf("%+v", l)
	}
	if want := 2.0 / 3.0; l.CensusAttachRatio < want-1e-9 || l.CensusAttachRatio > want+1e-9 {
		t.Fatalf("census ratio %v", l.CensusAttachRatio)
	}
	if want := 1.0 / 3.0; l.CreatorOnlyRatio < want-1e-9 || l.CreatorOnlyRatio > want+1e-9 {
		t.Fatalf("creator-only ratio %v", l.CreatorOnlyRatio)
	}
	// Event ratio excludes the synthetic node: 1 observed / (1 observed + 1 unknown).
	if l.AttachRatio != 0.5 {
		t.Fatalf("event attach ratio %v", l.AttachRatio)
	}
	if st.Loss.KernelDrops != 3 || st.Loss.ForkRateDrops != 4 {
		t.Fatalf("loss %+v", st.Loss)
	}
}

// Fix 5: an orphan with NO kernel claim under a non-init subreaper is not a
// creator edge.
func TestNoClaimOrphanUnderSubreaperIsNotCreatorEdge(t *testing.T) {
	g := New(100)
	sub, kid := snap(70, 1, 500, 7), snap(300, 70, 4_000, 7)
	g.OnSpawn(Node{PID: 70, Identity: gen(sub), CGroupID: 7})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{70: sub, 300: kid}})
	g.Reconcile(staleCfg())
	e, re, par := edgeOf(g, 300)
	if e != "repaired" || !re || par != 70 {
		t.Fatalf("%q reparented=%v parent=%d", e, re, par)
	}
	if st := g.Stats().Lineage; st.CreatorOnlyRatio != 0 {
		t.Fatalf("unproven edge counted as creator: %v", st.CreatorOnlyRatio)
	}
}

// Fix 6: a kernel-observed edge whose parent is still live is not a repair
// candidate and is never overwritten; a replaced edge leaves a note.
func TestObservedEdgeNotOverwrittenAndReplacementRecorded(t *testing.T) {
	g := New(100)
	init, P, C := snap(1, 0, 10, 7), snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: gen(P), CGroupID: 7, ClaimedParent: gen(init)})
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: gen(C), CGroupID: 7, ClaimedParent: gen(P)})
	g.nodes[g.active[200]].Reparented = true // as after a later record naming another parent
	C2 := C
	C2.PPID = 1 // /proc now claims init adopted it while its observed parent node is still live
	fp := &fakeProc{m: map[uint32]ProcSnap{1: init, 100: P, 200: C2}}
	g.SetProcSource(fp)
	g.Reconcile(staleCfg())
	if e, _, par := edgeOf(g, 200); e != "observed" || par != 100 {
		t.Fatalf("observed edge overwritten: %q parent=%d", e, par)
	}
	if fp.snapPIDs[200] != 0 {
		t.Fatalf("observed edge with live parent was a repair candidate (%d snapshots)", fp.snapPIDs[200])
	}
	// Parent retires: orphan semantics replace the edge, the old one is noted.
	g.OnExitProcess(gen(P), 7)
	n := g.nodes[g.active[200]]
	if !n.HasParent || n.Parent.PID != 1 || n.PrevProvenance != ProvObserved || n.PrevParent.PID != 100 {
		t.Fatalf("replacement not recorded: %+v", n)
	}
	var found bool
	for _, e := range g.Edges() {
		if e.PID == 200 && e.PrevParent != nil && e.PrevParent.PID == 100 && e.PrevProvenance == ProvObserved {
			found = true
		}
	}
	if !found {
		t.Fatal("EdgeRecord lacks the replaced edge")
	}
}

// Fix 8: clone(CLONE_PARENT) must not launder the forker's taint.
func TestCloneParentChildInheritsForkerCausalSet(t *testing.T) {
	g := New(100)
	gp, forker, child := snap(50, 1, 100, 7), snap(100, 50, 1_000, 7), snap(200, 50, 2_000, 7)
	g.OnSpawn(Node{PID: 50, Identity: gen(gp), CGroupID: 7, PrimarySource: lineage.LineageID(3)})
	g.OnSpawn(Node{PID: 100, PPID: 50, Identity: gen(forker), CGroupID: 7, ClaimedParent: gen(gp)})
	g.AttributeSourceProcess(gen(forker), 7, lineage.LineageID(9)) // forker tainted
	g.OnSpawn(Node{PID: 200, PPID: 50, Identity: gen(child), CGroupID: 7, ClaimedParent: gen(gp), ForkerIdentity: gen(forker)})
	prim, set := g.SourceOfProcess(gen(child), 7)
	var cs source.CausalSet = set
	if !cs.Contains(9) || !cs.Contains(3) || prim != 3 {
		t.Fatalf("clone-parent laundered the forker's taint: primary=%d set=%v", prim, cs.Slice())
	}
	// A child WITHOUT the forker record (plain fork from gp) is unaffected.
	other := snap(201, 50, 2_100, 7)
	g.OnSpawn(Node{PID: 201, PPID: 50, Identity: gen(other), CGroupID: 7, ClaimedParent: gen(gp)})
	if _, s2 := g.SourceOfProcess(gen(other), 7); s2.Contains(9) {
		t.Fatal("unrelated sibling absorbed forker taint")
	}
}
