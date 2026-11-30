package proctree

import (
	"sort"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
)

type fakeProc struct {
	m map[uint32]ProcSnap
	// failure injection
	pidsErr      error
	probeUnknown map[uint32]bool // Probe -> ProbeUnknown
	snapFail     map[uint32]bool // Snapshot -> false (but Probe says alive)
	probes       int
	snaps        int
	snapPIDs     map[uint32]int
}

func (f *fakeProc) PIDs() ([]uint32, error) {
	if f.pidsErr != nil {
		return nil, f.pidsErr
	}
	out := make([]uint32, 0, len(f.m))
	for p := range f.m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}
func (f *fakeProc) Probe(pid uint32) ProcProbe {
	f.probes++
	if f.probeUnknown[pid] {
		return ProcProbe{}
	}
	s, ok := f.m[pid]
	if !ok {
		return ProcProbe{State: ProbeGone}
	}
	return ProcProbe{State: ProbeAlive, StartNS: s.StartNS, TickNS: s.TickNS}
}
func (f *fakeProc) Snapshot(pid uint32) (ProcSnap, bool) {
	f.snaps++
	if f.snapPIDs == nil {
		f.snapPIDs = map[uint32]int{}
	}
	f.snapPIDs[pid]++
	if f.snapFail[pid] {
		return ProcSnap{}, false
	}
	s, ok := f.m[pid]
	return s, ok
}

const fakeTick = uint64(10 * time.Millisecond)

// snap builds a live process: starttime (fakeTick-truncated) in ms since boot.
func snap(pid, ppid uint32, startMS uint64, cg uint64) ProcSnap {
	return ProcSnap{PID: pid, PPID: ppid, StartNS: startMS * uint64(time.Millisecond), TickNS: fakeTick, PIDNS: hostNS, CGroupID: cg, Comm: "p"}
}

// kernelStart is the exact kernel start_boottime for a snap (inside its fakeTick).
func kernelStart(s ProcSnap) uint64 { return s.StartNS + 3*uint64(time.Millisecond) }

func gen(s ProcSnap) ProcessIdentity {
	return ProcessIdentity{BootID: "b", PID: s.PID, StartBootNS: kernelStart(s), PIDNamespaceID: hostNS}
}

func staleCfg() ReconcileConfig { return ReconcileConfig{MaxPIDs: 100, ReapGrace: time.Nanosecond} }

func edgeOf(g *Graph, pid uint32) (string, bool, uint32) {
	anc := g.Ancestors(pid, 2)
	if len(anc) == 0 {
		return "missing", false, 0
	}
	var par uint32
	if len(anc) > 1 {
		par = anc[1].PID
	}
	return anc[0].ParentEdge, anc[0].Reparented, par
}

// A missed fork record: the child is live in /proc but absent from the graph.
// The reconciler creates it with a verified, explicitly "repaired" edge.
func TestReconcileRepairsMissedFork(t *testing.T) {
	g := New(100)
	P, C := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 100, PPID: 0, Identity: gen(P), CGroupID: 7, PrimarySource: 9})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}})
	res := g.Reconcile(staleCfg())
	if res.Created != 1 || res.Repaired != 1 {
		t.Fatalf("result %+v", res)
	}
	// No kernel creator claim: /proc cannot prove 100 created 200 (it could be
	// a subreaper), so the edge is repaired AND flagged reparented.
	if e, re, par := edgeOf(g, 200); e != "repaired" || !re || par != 100 {
		t.Fatalf("edge=%q reparented=%v parent=%d", e, re, par)
	}
	if p, _ := g.SourceOf(200); p != 0 {
		t.Fatal("repaired edge must not inherit source")
	}
	if st := g.Stats().Lineage; st.Repairs != 1 || st.ReconcileRuns != 1 {
		t.Fatalf("%+v", st)
	}
}

// PID reuse: the graph holds a stale generation for pid 100. A live child of
// the NEW pid 100 must not be attached to the stale node; the stale node is
// reaped, never used as a parent.
func TestReconcileRefusesWrongParentUnderPIDReuse(t *testing.T) {
	g := New(100)
	old := snap(100, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 100, Identity: gen(old), CGroupID: 7})
	reused, child := snap(100, 1, 9_000, 7), snap(300, 100, 9_500, 7)
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: reused, 300: child}})
	res := g.Reconcile(staleCfg())
	if res.Reaped != 1 {
		t.Fatalf("stale generation not reaped: %+v", res)
	}
	if e, _, par := edgeOf(g, 300); par == 100 && e != "unknown" {
		// After the reap pass pid 100 may be re-created from /proc as a NEW
		// node; the child may legitimately attach to THAT, never the stale key.
		if k := g.active[100]; k.StartBootNS == gen(old).StartBootNS {
			t.Fatal("child attached to the stale generation")
		}
	}
	for _, n := range g.nodes {
		if n.PID == 300 && n.HasParent && n.Parent.StartBootNS == gen(old).StartBootNS {
			t.Fatal("wrong parent: edge points at stale generation")
		}
	}
}

// An existing node's edge to a parent that /proc says started AFTER the child
// is refused (impossible creator edge) and, if legacy, withdrawn.
func TestReconcileWithdrawsImpossibleLegacyEdge(t *testing.T) {
	g := New(100)
	P, C := snap(100, 1, 5_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 100, Comm: "p", BootstrapStartBootNS: P.StartNS, BootstrapStartTickNS: fakeTick})
	g.OnSpawn(Node{PID: 200, PPID: 100, Comm: "p", BootstrapStartBootNS: C.StartNS, BootstrapStartTickNS: fakeTick})
	if e, _, _ := edgeOf(g, 200); e != "legacy" {
		t.Fatalf("seed edge = %q", e)
	}
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}})
	g.Reconcile(staleCfg())
	if e, _, par := edgeOf(g, 200); e != "unknown" || par != 0 {
		t.Fatalf("impossible edge survived: %q parent=%d", e, par)
	}
	if st := g.Stats().Lineage; st.WrongParentRejected != 1 {
		t.Fatalf("%+v", st)
	}
}

// A consistent legacy (pid-only) edge is upgraded to repaired.
func TestReconcileUpgradesLegacyEdge(t *testing.T) {
	g := New(100)
	P, C := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 100, BootstrapStartBootNS: P.StartNS, BootstrapStartTickNS: fakeTick, Synthetic: true})
	g.OnSpawn(Node{PID: 200, PPID: 100, BootstrapStartBootNS: C.StartNS, BootstrapStartTickNS: fakeTick, Synthetic: true})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}})
	g.Reconcile(staleCfg())
	if e, re, par := edgeOf(g, 200); e != "repaired" || !re || par != 100 {
		t.Fatalf("%q %v %d", e, re, par) // no creator claim => never a creator edge
	}
}

// Adoption: /proc ppid 1 (or a pid-ns init) is attached as repaired+reparented
// and is never claimed as the creator; no source inheritance.
func TestReconcileMarksReparented(t *testing.T) {
	g := New(100)
	init, orphan := snap(1, 0, 10, 1), snap(500, 1, 3_000, 99) // different cgroup: fine for adopters
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 1, PrimarySource: lineage.LineageID(4)})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{1: init, 500: orphan}})
	g.Reconcile(staleCfg())
	if e, re, par := edgeOf(g, 500); e != "repaired" || !re || par != 1 {
		t.Fatalf("%q reparented=%v parent=%d", e, re, par)
	}
	if p, _ := g.SourceOf(500); p != 0 {
		t.Fatal("adopter edge inherited source")
	}
}

// The child's own kernel record named creator X (a generation we hold dead /
// different); /proc shows a different live parent: that is an adoption by an
// unknown subreaper, flagged reparented, not attributed to the creator.
func TestReconcileClaimMismatchMeansReparented(t *testing.T) {
	g := New(100)
	adopter, child := snap(70, 1, 500, 7), snap(300, 70, 4_000, 7)
	creator := snap(60, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 70, Identity: gen(adopter), CGroupID: 7})
	// child node known but parent link missing (creator generation absent).
	g.OnSpawn(Node{PID: 300, PPID: 60, Identity: gen(child), CGroupID: 7, ClaimedParent: gen(creator)})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{70: adopter, 300: child}})
	// /proc ppid of 300 is 70 (adopter), kernel record named 60.
	g.Reconcile(staleCfg())
	if e, re, par := edgeOf(g, 300); e != "repaired" || !re || par != 70 {
		t.Fatalf("%q reparented=%v parent=%d", e, re, par)
	}
}

// A late-arriving parent: the kernel record named the right generation, the
// parent was just not graphed yet. Reconcile attaches it as OBSERVED.
func TestReconcileLateParentBecomesObserved(t *testing.T) {
	g := New(100)
	P, C := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: gen(C), CGroupID: 7, ClaimedParent: gen(P)})
	st0 := g.Stats().Lineage
	if st0.EventsParentUnknown != 1 || st0.AttachRatio != 0 {
		t.Fatalf("%+v", st0)
	}
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}})
	g.Reconcile(staleCfg())
	if e, _, par := edgeOf(g, 200); e != "observed" || par != 100 {
		t.Fatalf("%q %d", e, par)
	}
	st := g.Stats().Lineage
	if st.EventsParentUnknown != 0 || st.EventsWithObservedParent != 1 || st.AttachRatio != 1 {
		t.Fatalf("event class not moved: %+v", st)
	}
}

// Scope boundary: different cgroup or pid namespace is never linked for a
// creator edge and is counted as scope-rejected, not as a conflict.
func TestReconcileScopeBoundaryNotLinked(t *testing.T) {
	g := New(100)
	P, C := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 8)
	g.OnSpawn(Node{PID: 100, Identity: gen(P), CGroupID: 7})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}})
	g.Reconcile(staleCfg())
	if e, _, par := edgeOf(g, 200); e != "unknown" || par != 0 {
		t.Fatalf("%q %d", e, par)
	}
	C.CGroupID, C.PIDNS = 7, 4026532999
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{100: P, 200: C}})
	g.nodes[g.active[200]].CGroupID = 7
	g.Reconcile(staleCfg())
	if e, _, _ := edgeOf(g, 200); e == "repaired" {
		t.Fatal("linked across a pid namespace")
	}
	if g.Stats().Lineage.ScopeRejected == 0 {
		t.Fatal("scope rejection not counted")
	}
}

// Exit-event GC: a node whose exit record was dropped is reaped via /proc
// liveness; its live child is reparented, never left pointing at a ghost.
func TestReconcileReapsExitDroppedNode(t *testing.T) {
	g := New(100)
	init := snap(1, 0, 10, 7)
	dead, kid := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: gen(dead), CGroupID: 7, ClaimedParent: gen(init)})
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: gen(kid), CGroupID: 7, ClaimedParent: gen(dead)})
	if g.Count() != 3 {
		t.Fatal("setup")
	}
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{1: init, 200: snap(200, 1, 2_000, 7)}})
	res := g.Reconcile(staleCfg())
	if res.Reaped != 1 || g.Count() != 2 {
		t.Fatalf("res=%+v count=%d", res, g.Count())
	}
	if e, re, par := edgeOf(g, 200); e != "repaired" || !re || par != 1 {
		t.Fatalf("orphan edge %q reparented=%v parent=%d", e, re, par)
	}
	if g.Stats().Lineage.ReapedNodes != 1 {
		t.Fatal("reap not counted")
	}
}

// Fresh nodes (event within the grace window) are never liveness-reaped.
func TestReconcileReapGraceProtectsFreshNodes(t *testing.T) {
	g := New(100)
	g.OnSpawn(Node{PID: 100, Identity: gen(snap(100, 1, 1_000, 7)), CGroupID: 7})
	g.SetProcSource(&fakeProc{m: map[uint32]ProcSnap{}})
	if res := g.Reconcile(ReconcileConfig{ReapGrace: time.Hour}); res.Reaped != 0 || g.Count() != 1 {
		t.Fatalf("%+v", res)
	}
}

// Work per pass is bounded and the cursor makes successive passes cover the
// remaining candidates.
func TestReconcileBoundedWorkAndCursor(t *testing.T) {
	g := New(1000)
	m := map[uint32]ProcSnap{1: snap(1, 0, 10, 7)}
	g.OnSpawn(Node{PID: 1, Identity: gen(m[1]), CGroupID: 7})
	for i := uint32(0); i < 50; i++ {
		m[100+i] = snap(100+i, 1, 1_000+uint64(i), 7)
	}
	g.SetProcSource(&fakeProc{m: m})
	cfg := ReconcileConfig{MaxPIDs: 20, ReapGrace: time.Hour}
	total := 0
	for i := 0; i < 20 && total < 50; i++ {
		res := g.Reconcile(cfg)
		if res.Scanned > 20 {
			t.Fatalf("pass scanned %d > bound", res.Scanned)
		}
		total += res.Created
	}
	if total != 50 {
		t.Fatalf("created %d of 50 across bounded passes", total)
	}
}

// Capacity: reconcile never exceeds the graph cap (admission drops instead).
func TestReconcileRespectsGraphCap(t *testing.T) {
	g := New(10)
	m := map[uint32]ProcSnap{}
	for i := uint32(0); i < 40; i++ {
		m[100+i] = snap(100+i, 0, 1_000+uint64(i), 7)
	}
	g.SetProcSource(&fakeProc{m: m})
	g.Reconcile(ReconcileConfig{MaxPIDs: 100, ReapGrace: time.Hour})
	if g.Count() > 10 {
		t.Fatalf("count %d exceeds cap", g.Count())
	}
}

// The first exec/fork record of a bootstrap-seeded pid-only node re-keys it in
// place: children and source survive (previously retired as a reused PID).
func TestExecUpgradesLegacySelfNode(t *testing.T) {
	g := New(100)
	S := snap(100, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 100, BootstrapStartBootNS: S.StartNS, BootstrapStartTickNS: fakeTick, Synthetic: true, PrimarySource: 5})
	g.OnSpawn(Node{PID: 150, PPID: 100, Synthetic: true})
	if !g.OnSpawn(Node{PID: 100, Identity: gen(S), CGroupID: 7}) {
		t.Fatal("exec rejected")
	}
	if p, _ := g.SourceOfProcess(gen(S), 7); p != 5 {
		t.Fatalf("source lost across self-upgrade: %d", p)
	}
	if anc := g.Ancestors(150, 2); len(anc) != 2 || anc[1].PID != 100 {
		t.Fatalf("child orphaned by self-upgrade: %+v", anc)
	}
	if g.Count() != 2 || g.Stats().IdentityUpgrades != 1 {
		t.Fatalf("count=%d upgrades=%d", g.Count(), g.Stats().IdentityUpgrades)
	}
	// A different start time (PID reuse) is NOT the same lifetime.
	g2 := New(100)
	g2.OnSpawn(Node{PID: 100, BootstrapStartBootNS: S.StartNS, BootstrapStartTickNS: fakeTick, Synthetic: true, PrimarySource: 5})
	g2.OnSpawn(Node{PID: 100, Identity: gen(snap(100, 1, 8_000, 7)), CGroupID: 7})
	if p, _ := g2.SourceOfProcess(gen(snap(100, 1, 8_000, 7)), 7); p != 0 || g2.Stats().IdentityUpgrades != 0 {
		t.Fatal("reused pid upgraded the stale legacy node")
	}
}

// Exit reparenting is marked: the adopter edge is repaired+reparented.
func TestOnExitMarksOrphansReparented(t *testing.T) {
	g := New(100)
	init, par, kid := snap(1, 0, 10, 7), snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 1, Identity: gen(init), CGroupID: 7})
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: gen(par), CGroupID: 7, ClaimedParent: gen(init)})
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: gen(kid), CGroupID: 7, ClaimedParent: gen(par)})
	if e, re, _ := edgeOf(g, 200); e != "observed" || re {
		t.Fatalf("%q %v", e, re)
	}
	if !g.OnExitProcess(gen(par), 7) {
		t.Fatal("exit")
	}
	if e, re, p := edgeOf(g, 200); e != "repaired" || !re || p != 1 {
		t.Fatalf("%q reparented=%v parent=%d", e, re, p)
	}
}

// A later record whose real_parent is a node we do not hold must not erase the
// creator edge; it is kept and flagged reparented.
func TestRefreshKeepsCreatorEdgeWhenAdopterUnknown(t *testing.T) {
	g := New(100)
	par, kid := snap(100, 1, 1_000, 7), snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 100, Identity: gen(par), CGroupID: 7})
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: gen(kid), CGroupID: 7, ClaimedParent: gen(par), ClaimedParentCGroupID: 7})
	// exec record after the kernel reparented the child to unknown pid 55.
	g.OnSpawn(Node{PID: 200, PPID: 55, Identity: gen(kid), CGroupID: 7, ClaimedParent: gen(snap(55, 1, 10, 7))})
	if e, re, p := edgeOf(g, 200); e != "observed" || !re || p != 100 {
		t.Fatalf("%q reparented=%v parent=%d", e, re, p)
	}
}

// Counters: observed vs unknown vs conflict, and the attach ratio.
func TestLineageCountersAndAttachRatio(t *testing.T) {
	g := New(100)
	P := snap(100, 1, 1_000, 7)
	g.OnSpawn(Node{PID: 100, PPID: 0, Identity: gen(P), CGroupID: 7}) // root: not an event
	ok := snap(200, 100, 2_000, 7)
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: gen(ok), CGroupID: 7, ClaimedParent: gen(P)})
	// claim names a different generation of pid 100 (PID reuse): refused.
	bad := snap(201, 100, 2_100, 7)
	g.OnSpawn(Node{PID: 201, PPID: 100, Identity: gen(bad), CGroupID: 7, ClaimedParent: gen(snap(100, 1, 1_500, 7))})
	// parent never seen.
	lost := snap(202, 999, 2_200, 7)
	g.OnSpawn(Node{PID: 202, PPID: 999, Identity: gen(lost), CGroupID: 7, ClaimedParent: gen(snap(999, 1, 5, 7))})
	st := g.Stats().Lineage
	if st.EventsWithObservedParent != 1 || st.EventsParentUnknown != 2 || st.WrongParentRejected != 1 {
		t.Fatalf("%+v", st)
	}
	if want := 1.0 / 3.0; st.AttachRatio < want-1e-9 || st.AttachRatio > want+1e-9 {
		t.Fatalf("ratio %v", st.AttachRatio)
	}
	if e, _, par := edgeOf(g, 201); e != "unknown" || par != 0 {
		t.Fatalf("wrong parent attached: %q %d", e, par)
	}
}
