package proctree

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/source"
)

func rqID(pid uint32, start uint64) ProcessIdentity {
	return ProcessIdentity{BootID: "b", PID: pid, StartBootNS: start, PIDNamespaceID: 1}
}

func dropSet(ids ...lineage.LineageID) func(lineage.LineageID) bool {
	return func(x lineage.LineageID) bool {
		for _, i := range ids {
			if i == x {
				return true
			}
		}
		return false
	}
}

func TestAttachRequestRootReplaceKeepsForeignTaint(t *testing.T) {
	g := New(0)
	id := rqID(10, 1000)
	g.OnSpawn(Node{PID: 10, PPID: 1, Identity: id, CGroupID: 5})
	if r, _ := g.AttachRequestRoot(id, 5, 100, dropSet(100, 101)); r != RequestAttachSet {
		t.Fatalf("first attach %v", r)
	}
	if r, prev := g.AttachRequestRoot(id, 5, 101, dropSet(100, 101)); r != RequestAttachReplaced || prev != 100 {
		t.Fatalf("replace %v prev %d", r, prev)
	}
	if r, _ := g.AttachRequestRoot(id, 5, 101, dropSet(100, 101)); r != RequestAttachAlready {
		t.Fatalf("already %v", r)
	}
	// foreign taint (file read) joins: the worker is Ambiguous, and the next
	// request keeps that taint (never washed) but drops the old request root.
	g.MergeCausalSetProcess(id, 5, source.NewCausalSet(900))
	g.AttachRequestRoot(id, 5, 102, dropSet(100, 101, 102))
	p, set := g.SourceOfProcess(id, 5)
	if p != 102 || !set.Contains(900) || set.Contains(101) || set.Len() != 2 || !set.Ambiguous() {
		t.Fatalf("primary=%d set=%v", p, set.Slice())
	}
}

func TestAttachRequestRootConflictAndGeneration(t *testing.T) {
	g := New(0)
	id := rqID(10, 1000)
	g.OnSpawn(Node{PID: 10, PPID: 1, Identity: id, CGroupID: 5})
	g.AttributeSourceProcess(id, 5, 777) // e.g. an ssh session root
	if r, _ := g.AttachRequestRoot(id, 5, 100, dropSet(100)); r != RequestAttachConflict {
		t.Fatalf("conflict %v", r)
	}
	if p, _ := g.SourceOfProcess(id, 5); p != 777 {
		t.Fatalf("conflicting root replaced: %d", p)
	}
	// pid reuse: same pid, other start time / wrong cgroup / bare identity
	if r, _ := g.AttachRequestRoot(rqID(10, 2000), 5, 100, dropSet(777)); r != RequestAttachNoNode {
		t.Fatalf("wrong generation %v", r)
	}
	if r, _ := g.AttachRequestRoot(id, 6, 100, dropSet(777)); r != RequestAttachNoNode {
		t.Fatalf("wrong cgroup %v", r)
	}
	if r, _ := g.AttachRequestRoot(ProcessIdentity{PID: 10}, 5, 100, dropSet(777)); r != RequestAttachNoNode {
		t.Fatalf("invalid identity %v", r)
	}
}

func TestDetachRequestRoot(t *testing.T) {
	g := New(0)
	id := rqID(10, 1000)
	g.OnSpawn(Node{PID: 10, PPID: 1, Identity: id, CGroupID: 5})
	g.AttachRequestRoot(id, 5, 100, dropSet(100))
	g.MergeCausalSetProcess(id, 5, source.NewCausalSet(900))
	if !g.DetachRequestRoot(id, 5, dropSet(100)) {
		t.Fatal("not detached")
	}
	p, set := g.SourceOfProcess(id, 5)
	if p != 0 || set.Len() != 1 || !set.Contains(900) {
		t.Fatalf("after detach primary=%d set=%v", p, set.Slice())
	}
	if g.DetachRequestRoot(rqID(10, 9), 5, dropSet(100)) {
		t.Fatal("detached another generation")
	}
}

// A bootstrap (pid-only) worker is upgraded to its kernel generation by the
// first request attach only when the /proc start time matches; a mismatching
// start (pid reuse) is refused.
func TestAttachRequestRootUpgradesBootstrapWorker(t *testing.T) {
	const start, tick = uint64(5_000_000_000), uint64(10_000_000)
	g := New(0)
	g.OnSpawn(Node{PID: 10, PPID: 1, CGroupID: 5, BootstrapStartBootNS: start, BootstrapStartTickNS: tick})
	if r, _ := g.AttachRequestRoot(rqID(10, start+tick*3), 5, 100, dropSet(100)); r != RequestAttachNoNode {
		t.Fatalf("different lifetime attached: %v", r)
	}
	id := rqID(10, start+tick/2)
	if r, _ := g.AttachRequestRoot(id, 5, 100, dropSet(100)); r != RequestAttachSet {
		t.Fatalf("matching bootstrap worker not attached: %v", r)
	}
	if p, _ := g.SourceOfProcess(id, 5); p != 100 {
		t.Fatalf("primary %d", p)
	}
	if g.Stats().IdentityUpgrades != 1 {
		t.Fatalf("upgrades=%d", g.Stats().IdentityUpgrades)
	}
}

// An uncertain inherited lineage is superseded as the primary source, but taint
// the worker really carries (a non-droppable root) is kept, never washed.
func TestAttachRequestRootUncertainLineageKeepsForeignTaint(t *testing.T) {
	g := New(0)
	id := rqID(10, 1000)
	g.OnSpawn(Node{PID: 10, PPID: 1, Identity: id, CGroupID: 5})
	g.AttachRequestRoot(id, 5, 100, dropSet(100, 101))
	g.MergeCausalSetProcess(id, 5, source.NewCausalSet(900)) // foreign taint
	g.mu.Lock()
	g.nodes[g.active[id.PID]].LineageUncertain = true
	g.mu.Unlock()
	g.AttachRequestRoot(id, 5, 101, dropSet(100, 101))
	p, set := g.SourceOfProcess(id, 5)
	if p != 101 || !set.Contains(900) || !set.Ambiguous() {
		t.Fatalf("uncertain-lineage attach washed foreign taint: primary=%d set=%v", p, set.Slice())
	}
}
