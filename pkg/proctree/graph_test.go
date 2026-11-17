package proctree

import (
	"fmt"
	"sync"
	"testing"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/source"
)

func generation(boot string, pid uint32, start, ns uint64) ProcessIdentity {
	return ProcessIdentity{BootID: boot, PID: pid, StartBootNS: start, PIDNamespaceID: ns}
}

func TestGraphGenerationReuseAndScopeUncertainty(t *testing.T) {
	g := New(0)
	old := generation("boot", 41, 100, 7)
	newer := generation("boot", 41, 300, 7)
	if !g.OnSpawn(Node{PID: 41, Identity: old, CGroupID: 9, PrimarySource: 12}) {
		t.Fatal("old spawn rejected")
	}
	if !g.OnSpawn(Node{PID: 42, PPID: 41, Identity: generation("boot", 42, 200, 7), CGroupID: 9}) {
		t.Fatal("child spawn rejected")
	}
	if !g.OnSpawn(Node{PID: 41, Identity: newer, CGroupID: 9}) {
		t.Fatal("reused spawn rejected")
	}
	if primary, _ := g.SourceOfProcess(newer, 9); primary != 0 {
		t.Fatalf("reused process inherited stale source %d", primary)
	}
	if g.OnExitProcess(old, 9) {
		t.Fatal("stale exit retired current generation")
	}
	if !g.TouchProcess(newer, 9) {
		t.Fatal("current generation was lost")
	}
	if primary, _ := g.SourceOfProcess(generation("boot", 42, 200, 7), 9); primary != 0 {
		t.Fatalf("descendant kept source after parent PID reuse: %d", primary)
	}

	unknownNS := New(0)
	parent := generation("boot", 50, 100, 0)
	child := generation("boot", 51, 200, 0)
	unknownNS.OnSpawn(Node{PID: 50, Identity: parent, CGroupID: 3, PrimarySource: 88})
	unknownNS.OnSpawn(Node{PID: 51, PPID: 50, Identity: child, CGroupID: 3})
	if primary, _ := unknownNS.SourceOfProcess(child, 3); primary != 0 {
		t.Fatalf("unknown PID namespace inherited source %d", primary)
	}
	if ancestors := unknownNS.Ancestors(51, 4); len(ancestors) != 1 {
		t.Fatalf("unknown PID namespace fabricated parent ancestry: %+v", ancestors)
	}

	knownNS := New(0)
	parent = generation("boot", 60, 100, 11)
	child = generation("boot", 61, 200, 11)
	knownNS.OnSpawn(Node{PID: 60, Identity: parent, CGroupID: 3, PrimarySource: 88})
	knownNS.OnSpawn(Node{PID: 61, PPID: 60, Identity: child, CGroupID: 3})
	if primary, _ := knownNS.SourceOfProcess(child, 3); primary != 88 {
		t.Fatalf("matching trusted namespace should inherit source, got %d", primary)
	}
}

func TestIdentityFromEventRequiresObservedKernelGeneration(t *testing.T) {
	ev := model.Event{PID: 8, KernelIdentity: &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: 20, EventBootNS: 30}}
	id, ok := IdentityFromEvent(ev)
	if !ok || id.PID != ev.PID || id.PIDNamespaceID != 0 {
		t.Fatalf("valid observed identity = %+v, %v", id, ok)
	}
	ev.KernelIdentity.Observed = false
	if _, ok := IdentityFromEvent(ev); ok {
		t.Fatal("caller supplied non-observed identity was trusted")
	}
}

func TestGraphWorkloadBindingIsExactGenerationOnly(t *testing.T) {
	g := New(0)
	parent := generation("boot", 70, 100, 5)
	child := generation("boot", 71, 200, 5)
	workload := &model.WorkloadContext{Authenticated: true, NativeReplica: &model.NativeReplicaIdentity{BindingID: "proof-a"}}
	g.OnSpawn(Node{PID: 70, Identity: parent, CGroupID: 4})
	g.OnSpawn(Node{PID: 71, PPID: 70, Identity: child, CGroupID: 4})
	if !g.BindWorkload(parent, 4, workload) {
		t.Fatal("exact workload bind rejected")
	}
	workload.NativeReplica.BindingID = "caller-mutated"
	stored, ok := g.WorkloadOfProcess(parent, 4)
	if !ok || stored.NativeReplica.BindingID != "proof-a" {
		t.Fatal("graph retained caller-owned nested identity proof")
	}
	stored.NativeReplica.BindingID = "reader-mutated"
	storedAgain, ok := g.WorkloadOfProcess(parent, 4)
	if !ok || storedAgain.NativeReplica.BindingID != "proof-a" {
		t.Fatal("graph exposed retained nested identity proof")
	}
	if _, ok := g.WorkloadOfProcess(child, 4); ok {
		t.Fatal("authenticated workload inherited by child")
	}
	if _, ok := g.WorkloadOfProcess(parent, 99); ok {
		t.Fatal("workload returned for mismatched cgroup")
	}
	reused := generation("boot", 70, 300, 5)
	g.OnSpawn(Node{PID: 70, Identity: reused, CGroupID: 4})
	if _, ok := g.WorkloadOfProcess(reused, 4); ok {
		t.Fatal("workload survived PID reuse")
	}
}

func TestGraphGenerationOperationsRace(t *testing.T) {
	g := New(0)
	const workers, iterations = 8, 200
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 1; i <= iterations; i++ {
				pid := uint32(100 + worker)
				id := generation("boot", pid, uint64(i*workers+worker+1), 2)
				g.OnSpawn(Node{PID: pid, Identity: id, CGroupID: uint64(worker + 1), Comm: fmt.Sprint(worker)})
				g.TouchProcess(id, uint64(worker+1))
				g.AttributeSourceProcess(id, uint64(worker+1), lineage.LineageID(i))
				g.SourceOfProcess(id, uint64(worker+1))
				g.OnExitProcess(id, uint64(worker+1))
			}
		}(worker)
	}
	wg.Wait()
}

func TestGraphAncestors(t *testing.T) {
	g := New(0)
	// init -> sshd -> bash -> curl
	g.OnSpawn(Node{PID: 1, PPID: 0, Comm: "init"})
	g.OnSpawn(Node{PID: 100, PPID: 1, Comm: "sshd"})
	g.OnSpawn(Node{PID: 200, PPID: 100, Comm: "bash"})
	g.OnSpawn(Node{PID: 300, PPID: 200, Comm: "curl"})

	chain := g.Ancestors(300, 0)
	if len(chain) != 4 {
		t.Fatalf("ancestors len = %d, want 4", len(chain))
	}
	want := []string{"curl", "bash", "sshd", "init"}
	for i, w := range want {
		if chain[i].Comm != w {
			t.Errorf("ancestors[%d] = %q, want %q", i, chain[i].Comm, w)
		}
	}
}

func TestGraphExitReparentsChildren(t *testing.T) {
	g := New(0)
	g.OnSpawn(Node{PID: 1, PPID: 0, Comm: "init"})
	g.OnSpawn(Node{PID: 100, PPID: 1, Comm: "sshd"})
	g.OnSpawn(Node{PID: 200, PPID: 100, Comm: "bash"})

	g.OnExit(100)

	// bash's PPID should now be 1
	chain := g.Ancestors(200, 0)
	if len(chain) != 2 {
		t.Fatalf("after exit, ancestors len = %d, want 2", len(chain))
	}
	if chain[1].Comm != "init" {
		t.Errorf("after reparent, parent = %q, want init", chain[1].Comm)
	}
}

// ─────────────────────────────────────────────────────────────────────
// T02: SourceAnchor propagation tests
// ─────────────────────────────────────────────────────────────────────

func TestSourceAttribution_InheritFromParent(t *testing.T) {
	g := New(0)
	// init has no source. sshd gets the SSH login anchor stamped.
	g.OnSpawn(Node{PID: 1, PPID: 0, Comm: "init"})
	g.OnSpawn(Node{PID: 100, PPID: 1, Comm: "sshd", PrimarySource: lineage.LineageID(42)})

	// A child shell spawned by sshd MUST inherit 42 without explicit
	// stamping (this is the core T02 propagation rule).
	g.OnSpawn(Node{PID: 200, PPID: 100, Comm: "bash"})
	primary, cs := g.SourceOf(200)
	if primary != 42 {
		t.Errorf("child PrimarySource = %d, want 42 (inherited from parent)", primary)
	}
	if cs.Len() != 1 || !cs.Contains(42) {
		t.Errorf("child CausalSet = %v, want {42}", cs.Slice())
	}

	// Spawn a grandchild — inheritance should propagate transitively.
	g.OnSpawn(Node{PID: 300, PPID: 200, Comm: "curl"})
	primary2, _ := g.SourceOf(300)
	if primary2 != 42 {
		t.Errorf("grandchild PrimarySource = %d, want 42 (transitive inherit)", primary2)
	}
}

func TestSourceAttribution_ExplicitOverridesInherit(t *testing.T) {
	g := New(0)
	g.OnSpawn(Node{PID: 100, PPID: 0, Comm: "sshd", PrimarySource: 42})
	// Spawn with an explicit source — this happens when sudo mints its
	// own anchor and the post-sudo shell is attributed to that anchor.
	g.OnSpawn(Node{PID: 200, PPID: 100, Comm: "bash", PrimarySource: 99})

	primary, _ := g.SourceOf(200)
	if primary != 99 {
		t.Errorf("explicit PrimarySource should override parent, got %d want 99", primary)
	}
}

func TestSourceAttribution_NoParentNoInherit(t *testing.T) {
	g := New(0)
	// Orphaned spawn (no known parent) — must stay unattributed.
	g.OnSpawn(Node{PID: 500, PPID: 999999, Comm: "weird"})
	primary, cs := g.SourceOf(500)
	if primary != 0 || !cs.IsEmpty() {
		t.Errorf("orphan should have no source, got primary=%d cs=%v", primary, cs.Slice())
	}
}

func TestAttributeSource_AddsToCausalSet(t *testing.T) {
	g := New(0)
	g.OnSpawn(Node{PID: 100, PPID: 0, Comm: "sshd"})

	// First attribution sets PrimarySource.
	g.AttributeSource(100, lineage.LineageID(7))
	primary, cs := g.SourceOf(100)
	if primary != 7 || cs.Len() != 1 {
		t.Errorf("after first attribution: primary=%d cs.len=%d", primary, cs.Len())
	}

	// Second attribution merges into CausalSet → Ambiguous.
	g.AttributeSource(100, lineage.LineageID(8))
	_, cs2 := g.SourceOf(100)
	if !cs2.Ambiguous() {
		t.Error("two sources should produce Ambiguous CausalSet")
	}
	if !cs2.Contains(7) || !cs2.Contains(8) {
		t.Errorf("CausalSet should contain {7,8}, got %v", cs2.Slice())
	}

	// Zero id is a no-op.
	primaryBefore, _ := g.SourceOf(100)
	g.AttributeSource(100, 0)
	primaryAfter, _ := g.SourceOf(100)
	if primaryBefore != primaryAfter {
		t.Error("AttributeSource(0) must be a no-op")
	}
}

func TestAttributeSource_MissingPidNoop(t *testing.T) {
	g := New(0)
	g.AttributeSource(99999, lineage.LineageID(7)) // must not panic
	primary, cs := g.SourceOf(99999)
	if primary != 0 || !cs.IsEmpty() {
		t.Error("AttributeSource on unknown pid should be silent no-op")
	}
}

func TestMergeCausalSet_FileMediatedTaint(t *testing.T) {
	g := New(0)
	g.OnSpawn(Node{PID: 100, PPID: 0, Comm: "reader"})

	// Simulate: file was written by some session whose anchors are {7,8,9}.
	// The reader picks up the file → its CausalSet absorbs the writer set.
	writerCS := source.NewCausalSet(7, 8, 9)
	changed := g.MergeCausalSet(100, writerCS)
	if !changed {
		t.Error("expected MergeCausalSet to report change")
	}
	_, cs := g.SourceOf(100)
	if cs.Len() != 3 {
		t.Errorf("reader CausalSet size = %d, want 3", cs.Len())
	}
	if !cs.Ambiguous() {
		t.Error("reader after merge should be Ambiguous")
	}

	// Re-merging the identical set must NOT report change.
	if g.MergeCausalSet(100, writerCS) {
		t.Error("idempotent re-merge should report no change")
	}
}

func TestMergeCausalSet_EmptyNoop(t *testing.T) {
	g := New(0)
	g.OnSpawn(Node{PID: 100, PPID: 0, Comm: "x"})
	if g.MergeCausalSet(100, source.CausalSet{}) {
		t.Error("merging empty set should report no change")
	}
}

func TestGraphEviction(t *testing.T) {
	g := New(10)
	for i := uint32(1); i <= 20; i++ {
		g.OnSpawn(Node{PID: i, PPID: 0, Comm: "x"})
	}
	if g.Count() > 10 {
		t.Errorf("count = %d, want <= 10 after eviction", g.Count())
	}
}

func TestGraphRejectsCyclicParentAndStaysWithinCapacity(t *testing.T) {
	g := New(2)
	if !g.OnSpawn(Node{PID: 1, Comm: "one"}) || !g.OnSpawn(Node{PID: 2, PPID: 1, Comm: "two"}) {
		t.Fatal("initial process nodes rejected")
	}
	// A duplicate observation that revises PPID must not create a cyclic
	// relation in incomplete legacy telemetry.
	if !g.OnSpawn(Node{PID: 1, PPID: 2, Comm: "one"}) {
		t.Fatal("duplicate process observation was not retained")
	}
	if primary, _ := g.SourceOf(1); primary != 0 {
		t.Fatalf("cyclic parent claim retained source attribution %d", primary)
	}
	for pid := uint32(3); pid < 20; pid++ {
		if !g.OnSpawn(Node{PID: pid, PPID: pid - 1, Comm: "worker"}) {
			t.Fatalf("spawn %d rejected despite evictable leaves", pid)
		}
		if count := g.Count(); count > 2 {
			t.Fatalf("process graph exceeded hard capacity: %d", count)
		}
	}
	if stats := g.Stats(); stats.NodeCount > stats.Capacity || stats.EvictionCount == 0 {
		t.Fatalf("capacity eviction was not reflected in stats: %+v", stats)
	}
}

func TestGraphAdmissionFailsClosedWhenNoLeafCanBeEvicted(t *testing.T) {
	g := New(1)
	if !g.OnSpawn(Node{PID: 1, Comm: "one"}) {
		t.Fatal("initial process node rejected")
	}
	// Defensive regression for a stale/corrupt child index: never let the
	// graph exceed its hard bound when safe eviction cannot make room.
	key := g.active[1]
	g.nodes[key].Children[ProcessIdentity{PID: 999}] = struct{}{}
	if g.OnSpawn(Node{PID: 2, Comm: "two"}) {
		t.Fatal("process admitted when no evictable leaf was available")
	}
	stats := g.Stats()
	if stats.NodeCount != 1 || stats.Capacity != 1 || !stats.AtCapacity || stats.AdmissionDrops != 1 {
		t.Fatalf("failed admission was not reflected in graph stats: %+v", stats)
	}
}

func TestGraphSharedBudgetBoundsStateAndReleasesOnExit(t *testing.T) {
	inventory := budget.NewInventory(8)
	byteLimit := graphBaseEstimatedBytes + graphNodeEstimatedBytes
	if err := inventory.Register(budget.EngineEstimatedBytesResource, "bytes", byteLimit); err != nil {
		t.Fatal(err)
	}
	g, err := NewWithInventory(5, inventory)
	if err != nil {
		t.Fatal(err)
	}
	id := generation("01234567-89ab-cdef-0123-456789abcdef", 41, 100, 7)
	argv := []string{"/usr/bin/worker", "--mode=serve"}
	workload := &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "app"}
	if !g.OnSpawn(Node{PID: 41, Identity: id, CGroupID: 9, Comm: "worker", Argv: argv, Workload: workload}) {
		t.Fatal("first node should fit shared budget")
	}
	argv[0] = "mutated"
	workload.Application = "mutated"
	ancestors := g.Ancestors(41, 1)
	if len(ancestors) != 1 || ancestors[0].Argv[0] != "/usr/bin/worker" {
		t.Fatalf("graph retained caller-mutable argv: %+v", ancestors)
	}
	ancestors[0].Argv[0] = "mutated-return"
	if got := g.Ancestors(41, 1); len(got) != 1 || got[0].Argv[0] != "/usr/bin/worker" {
		t.Fatalf("ancestor query exposed mutable graph argv: %+v", got)
	}
	boundWorkload, ok := g.WorkloadOfProcess(id, 9)
	if !ok || boundWorkload.Application != "app" {
		t.Fatalf("graph retained caller-mutable workload context: %+v, %v", boundWorkload, ok)
	}
	if g.OnSpawn(Node{PID: 42, Comm: "second"}) {
		t.Fatal("node admitted beyond shared estimated-byte budget")
	}
	stats := g.Stats()
	if stats.NodeCount != 1 || stats.AdmissionDrops != 1 || stats.AccountingFaults != 0 {
		t.Fatalf("budget rejection stats = %+v", stats)
	}
	if !g.OnExitProcess(id, 9) {
		t.Fatal("process exit failed to release graph reservation")
	}
	for _, resource := range inventory.Snapshot() {
		switch resource.Name {
		case budget.EngineEstimatedBytesResource:
			if resource.Used != graphBaseEstimatedBytes {
				t.Fatalf("process node bytes leaked after exit: %+v", resource)
			}
		case graphNodeResource:
			if resource.Used != 0 {
				t.Fatalf("process node entry leaked after exit: %+v", resource)
			}
		}
	}
}

func TestGraphSharedBudgetReleasesOnEviction(t *testing.T) {
	inventory := budget.NewInventory(8)
	g, err := NewWithInventory(1, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if !g.OnSpawn(Node{PID: 1, Comm: "first"}) || !g.OnSpawn(Node{PID: 2, Comm: "second"}) {
		t.Fatal("graph failed to evict within its node cap")
	}
	if stats := g.Stats(); stats.NodeCount != 1 || stats.EvictionCount != 1 {
		t.Fatalf("unexpected graph stats after eviction: %+v", stats)
	}
	for _, resource := range inventory.Snapshot() {
		if resource.Name == graphNodeResource && resource.Used != 1 {
			t.Fatalf("eviction did not release prior node entry: %+v", resource)
		}
		if resource.Name == budget.EngineEstimatedBytesResource && resource.Used != graphBaseEstimatedBytes+graphNodeEstimatedBytes {
			t.Fatalf("eviction did not replace prior node byte charge: %+v", resource)
		}
	}
	g.OnExit(2)
	for _, resource := range inventory.Snapshot() {
		if resource.Name == graphNodeResource && resource.Used != 0 {
			t.Fatalf("exit leaked node entry after eviction test: %+v", resource)
		}
	}
}

func TestGraphRejectsUnboundedRetainedFields(t *testing.T) {
	g := New(2)
	if g.OnSpawn(Node{PID: 1, Comm: string(make([]byte, maxGraphCommBytes+1))}) {
		t.Fatal("oversized process comm admitted")
	}
	if stats := g.Stats(); stats.NodeCount != 0 || stats.AdmissionDrops != 1 {
		t.Fatalf("oversized field rejection not surfaced: %+v", stats)
	}
	argv := make([]string, maxGraphArgvCount+1)
	if !g.OnSpawn(Node{PID: 2, Comm: "worker", Argv: argv}) {
		t.Fatal("oversized argv should drop argument metadata without losing process ancestry")
	}
	if stats := g.Stats(); stats.NodeCount != 1 || stats.FieldTruncations != 1 {
		t.Fatalf("argv omission not surfaced: %+v", stats)
	}
	if ancestors := g.Ancestors(2, 1); len(ancestors) != 1 || len(ancestors[0].Argv) != 0 {
		t.Fatalf("oversized argv was retained: %+v", ancestors)
	}
}
