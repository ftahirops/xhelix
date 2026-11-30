package proctree

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
)

const (
	cgSSHD  = uint64(100) // sshd.service
	cgScope = uint64(200) // session-N.scope
	cgOther = uint64(300)
)

// sshd privsep case A: the session leader is moved into session-N.scope, then
// forks the shell. The fork record carries the parent's cgroup at fork time
// (== the child's), so the stale cgroup on the parent node must not cut the
// edge, and the parent's recorded cgroup is updated.
func TestCGroupMoveParentMovedKeepsObservedEdge(t *testing.T) {
	g := New(100)
	sshd := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: sshd, CGroupID: cgSSHD, PrimarySource: 5})
	leader := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 100, Identity: leader, CGroupID: cgSSHD, ClaimedParent: sshd, ClaimedParentCGroupID: cgSSHD})
	if p, _ := g.SourceOfProcess(leader, cgSSHD); p != 5 {
		t.Fatalf("leader did not inherit: %d", p)
	}
	// leader moves to session scope, then forks the shell: the fork record's
	// header describes the leader in its NEW cgroup.
	shell := generation("b", 160, 3_000, hostNS)
	g.OnSpawn(Node{PID: 160, PPID: 150, Identity: shell, CGroupID: cgScope, ClaimedParent: leader, ClaimedParentCGroupID: cgScope})
	if p, _ := g.SourceOfProcess(shell, cgScope); p != 5 {
		t.Fatalf("shell lost the edge across the cgroup move: source=%d", p)
	}
	if anc := g.Ancestors(160, 0); len(anc) < 3 || anc[1].PID != 150 || anc[1].ParentEdge != "observed" && anc[0].ParentEdge != "observed" {
		t.Fatalf("edge not observed: %+v", anc)
	}
	if st := g.Stats().Lineage; st.CGroupMovesParentMoved != 1 {
		t.Fatalf("parent_moved=%d want 1", st.CGroupMovesParentMoved)
	}
}

// Case B: the child was forked in sshd.service (observed edge), then moved
// into the scope, then exec'd the shell. The exec record has no parent
// cgroup, but the node already holds a kernel-observed edge to this parent
// generation, so the edge is kept.
func TestCGroupMoveChildMovedBeforeExecKeepsObservedEdge(t *testing.T) {
	g := New(100)
	sshd := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: sshd, CGroupID: cgSSHD, PrimarySource: 5})
	child := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 100, Identity: child, CGroupID: cgSSHD, ClaimedParent: sshd, ClaimedParentCGroupID: cgSSHD})
	// exec in the new cgroup
	g.OnSpawn(Node{PID: 150, PPID: 100, Identity: child, CGroupID: cgScope, Comm: "bash", ClaimedParent: sshd})
	if p, _ := g.SourceOfProcess(child, cgScope); p != 5 {
		t.Fatalf("exec after a cgroup move lost the edge: %d", p)
	}
	if st := g.Stats().Lineage; st.CGroupMovesChildMoved != 1 || st.ScopeRejected != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// NOT relaxed: a new spawn whose parent's cgroup at fork time differs from the
// child's (CLONE_INTO_CGROUP / a cgroup-crossing pid collision).
func TestCGroupMoveNotRelaxedForNewSpawnAcrossCGroups(t *testing.T) {
	g := New(100)
	sshd := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: sshd, CGroupID: cgSSHD, PrimarySource: 5})
	leader := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 100, Identity: leader, CGroupID: cgSSHD, ClaimedParent: sshd, ClaimedParentCGroupID: cgSSHD})
	// child placed elsewhere at birth: parent cgroup at fork (cgSSHD) != child's (cgOther)
	kid := generation("b", 170, 3_000, hostNS)
	g.OnSpawn(Node{PID: 170, PPID: 150, Identity: kid, CGroupID: cgOther, ClaimedParent: leader, ClaimedParentCGroupID: cgSSHD})
	if p, _ := g.SourceOfProcess(kid, cgOther); p != 0 {
		t.Fatalf("a spawn into a different cgroup inherited the parent's source: %d", p)
	}
	if anc := g.Ancestors(170, 0); len(anc) != 1 {
		t.Fatalf("edge created across cgroups: %+v", anc)
	}
	st := g.Stats().Lineage
	if st.CGroupMovesParentMoved+st.CGroupMovesChildMoved != 0 || st.ScopeRejected != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// NOT relaxed: an exec record of a child with no prior observed edge, whose
// parent's recorded cgroup differs (the exec header cannot prove a move).
func TestCGroupMoveNotRelaxedForExecWithoutPriorEdge(t *testing.T) {
	g := New(100)
	leader := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 1, Identity: leader, CGroupID: cgSSHD, PrimarySource: 5})
	shell := generation("b", 160, 3_000, hostNS)
	g.OnSpawn(Node{PID: 160, PPID: 150, Identity: shell, CGroupID: cgScope, Comm: "bash", ClaimedParent: leader})
	if p, _ := g.SourceOfProcess(shell, cgScope); p != 0 {
		t.Fatalf("unproven cgroup difference grafted a source: %d", p)
	}
}

// The relaxation never rescues a wrong generation: a claimed parent start time
// that does not match the node under that pid is still a conflict.
func TestCGroupMoveStillRejectsReusedParentGeneration(t *testing.T) {
	g := New(100)
	sshd := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: sshd, CGroupID: cgSSHD, PrimarySource: 5})
	leader := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 100, Identity: leader, CGroupID: cgSSHD, ClaimedParent: sshd, ClaimedParentCGroupID: cgSSHD})
	stale := generation("b", 150, 1_999, hostNS) // names another generation of pid 150
	shell := generation("b", 160, 3_000, hostNS)
	g.OnSpawn(Node{PID: 160, PPID: 150, Identity: shell, CGroupID: cgScope, ClaimedParent: stale, ClaimedParentCGroupID: cgScope})
	if p, _ := g.SourceOfProcess(shell, cgScope); p != 0 {
		t.Fatalf("reused-pid parent accepted via the cgroup relaxation: %d", p)
	}
}

// A parent that was never kernel-observed-linked (no edge of its own) is not
// updated from a child's claim: Case A requires an observed parent edge.
func TestCGroupMoveParentMustBeObservedLinked(t *testing.T) {
	g := New(100)
	leader := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 1, Identity: leader, CGroupID: cgSSHD, PrimarySource: 5}) // root-level, no edge
	shell := generation("b", 160, 3_000, hostNS)
	g.OnSpawn(Node{PID: 160, PPID: 150, Identity: shell, CGroupID: cgScope, ClaimedParent: leader, ClaimedParentCGroupID: cgScope})
	if p, _ := g.SourceOfProcess(shell, cgScope); p != 0 {
		t.Fatalf("unlinked parent's cgroup was rewritten from a child's claim: %d", p)
	}
}

func TestProvenAncestorsFollowsOnlyCreatorEdges(t *testing.T) {
	g := New(100)
	a := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: a, CGroupID: 7})
	b := generation("b", 150, 2_000, hostNS)
	g.OnSpawn(Node{PID: 150, PPID: 100, Identity: b, CGroupID: 7, ClaimedParent: a, ClaimedParentCGroupID: 7})
	c := generation("b", 160, 3_000, hostNS)
	g.OnSpawn(Node{PID: 160, PPID: 150, Identity: c, CGroupID: 7, ClaimedParent: b, ClaimedParentCGroupID: 7})
	got := g.ProvenAncestors(c, 7, 16)
	if len(got) != 1 || got[0].PID != 150 {
		// b's own edge to a is observed, so a is a proven ancestor too
		if len(got) != 2 || got[0].PID != 150 || got[1].PID != 100 {
			t.Fatalf("ancestors %+v", got)
		}
	}
	// legacy (pid-only) edges are not proof
	g2 := New(100)
	g2.OnSpawn(Node{PID: 100, PPID: 1, Comm: "x"})
	g2.OnSpawn(Node{PID: 150, PPID: 100, Comm: "y"})
	if got := g2.ProvenAncestors(ProcessIdentity{BootID: "b", PID: 150, StartBootNS: 1}, 0, 4); len(got) != 0 {
		t.Fatalf("legacy edge treated as proof: %+v", got)
	}
}

func TestAttachSessionRootRules(t *testing.T) {
	g := New(100)
	id := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: id, CGroupID: 7})
	if r := g.AttachSessionRoot(id, 7, 9, nil); r != SessionAttachSet {
		t.Fatalf("set: %v", r)
	}
	if r := g.AttachSessionRoot(id, 7, 9, nil); r != SessionAttachAlready {
		t.Fatalf("already: %v", r)
	}
	// a different root is a conflict unless explicitly replaceable
	if r := g.AttachSessionRoot(id, 7, 10, func(c lineage.LineageID) bool { return false }); r != SessionAttachConflict {
		t.Fatalf("conflict: %v", r)
	}
	if p, _ := g.SourceOfProcess(id, 7); p != 9 {
		t.Fatalf("conflict changed the root: %d", p)
	}
	// wrong generation / wrong cgroup never attach
	if r := g.AttachSessionRoot(generation("b", 100, 1_001, hostNS), 7, 10, nil); r != SessionAttachNoNode {
		t.Fatalf("other generation: %v", r)
	}
	if r := g.AttachSessionRoot(id, 8, 10, nil); r != SessionAttachNoNode {
		t.Fatalf("other cgroup: %v", r)
	}
	if r := g.AttachSessionRoot(id, 0, 10, func(c lineage.LineageID) bool { return true }); r != SessionAttachReplaced {
		t.Fatalf("replace (cgroup unchecked at 0): %v", r)
	}
	if p, set := g.SourceOfProcess(id, 7); p != 10 || set.Ambiguous() {
		t.Fatalf("replace result %d ambiguous=%v", p, set.Ambiguous())
	}
}
