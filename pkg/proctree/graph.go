// Package proctree maintains an in-memory process-tree graph keyed
// by pid, used to materialise the `tree` variable in CEL rules.
//
// The graph receives a stream of process-spawn and process-exit
// events. On overflow it evicts oldest leaf nodes by LastEvent.
// Internal nodes are never evicted while they have live children.
package proctree

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/source"
)

// Node is a single process record.
//
// Source attribution fields (PrimarySource, CausalSet) are populated by
// the pipeline as identity events mint anchors. A spawned process
// inherits its parent's PrimarySource + CausalSet (see Graph.OnSpawn);
// injection (ptrace, process_vm_writev, memfd execve) merges the
// attacker's source into the target's CausalSet so PrimarySource
// becomes Ambiguous.
type Node struct {
	PID              uint32
	PPID             uint32
	Identity         ProcessIdentity
	Comm             string
	Image            string
	UID              uint32
	StartNs          uint64
	Argv             []string
	CGroupID         uint64
	Container        string
	Children         map[ProcessIdentity]struct{}
	Parent           ProcessIdentity
	HasParent        bool
	LineageUncertain bool
	Workload         *model.WorkloadContext // direct authenticated scope only; never inherited
	FirstSeen        time.Time
	LastEvent        time.Time

	// PrimarySource is the authoritative anchor for this process when
	// CausalSet has exactly one member. When CausalSet.Ambiguous() is
	// true, PrimarySource is the *most-recent* contributing anchor;
	// callers that need certainty must consult CausalSet.Ambiguous()
	// before treating PrimarySource as authoritative.
	PrimarySource lineage.LineageID

	// CausalSet is the bounded, deduplicated set of anchors that have
	// contributed to this process's provenance. T02 / Phase A2.
	CausalSet source.CausalSet
}

// ProcessIdentity prevents PID reuse and namespace changes from aliasing a
// prior graph node. PIDNamespaceID is optional until the sensor reports it;
// a zero namespace means that namespace equivalence is unknown.
type ProcessIdentity struct {
	BootID         string
	PID            uint32
	StartBootNS    uint64
	PIDNamespaceID uint64
}

func (id ProcessIdentity) Valid() bool {
	return id.PID != 0 && id.BootID != "" && id.StartBootNS != 0
}

// IdentityFromEvent returns only identity established at the kernel sensor
// boundary. PID/comm/tag values never create a process generation.
func IdentityFromEvent(ev model.Event) (ProcessIdentity, bool) {
	k := ev.KernelIdentity
	if ev.PID == 0 || k == nil || !k.Observed || k.BootID == "" || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS {
		return ProcessIdentity{}, false
	}
	return ProcessIdentity{BootID: k.BootID, PID: ev.PID, StartBootNS: k.StartBootNS, PIDNamespaceID: k.PIDNamespaceID}, true
}

// Graph is the live view of all known pids.
type Graph struct {
	mu               sync.RWMutex
	nodes            map[ProcessIdentity]*Node
	active           map[uint32]ProcessIdentity
	cap              int
	inventory        *budget.Inventory
	evictionCount    uint64
	admissionDrops   uint64
	accountingFaults uint64
	fieldTruncations uint64
}

const (
	graphNodeResource       = "proctree.nodes"
	graphBaseEstimatedBytes = uint64(128 << 10)
	graphNodeEstimatedBytes = uint64(20 << 10)
	maxGraphCommBytes       = 256
	maxGraphImageBytes      = 4096
	maxGraphContainerBytes  = 256
	maxGraphArgvCount       = 64
	maxGraphArgvBytes       = 8 << 10
)

// New returns a Graph with the given hard cap. cap <= 0 selects
// 50 000 (Phase 2 default).
func New(cap int) *Graph {
	g, _ := NewWithInventory(cap, nil)
	return g
}

// NewWithInventory creates a graph charged to the shared daemon resource
// inventory. Byte reservations are conservative estimates, not measured RSS.
func NewWithInventory(cap int, inventory *budget.Inventory) (*Graph, error) {
	if cap <= 0 {
		cap = 50_000
	}
	g := &Graph{nodes: make(map[ProcessIdentity]*Node, 1024), active: make(map[uint32]ProcessIdentity, 1024), cap: cap, inventory: inventory}
	if inventory == nil {
		return g, nil
	}
	if err := inventory.RegisterCeiling(budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return nil, err
	}
	if err := inventory.RegisterCeiling(graphNodeResource, "entries", uint64(cap)); err != nil {
		return nil, err
	}
	if err := inventory.Acquire(map[string]uint64{budget.EngineEstimatedBytesResource: graphBaseEstimatedBytes}); err != nil {
		return nil, err
	}
	return g, nil
}

// OnSpawn records a new process.
//
// Source-attribution propagation (T02): if the spawn event did not
// pre-populate PrimarySource/CausalSet on n AND the parent has a
// PrimarySource, the child inherits both. This is the single-line
// implementation of "spawn inherits parent's source" from the v2
// source lineage spec. Identity events that DO carry an explicit
// SourceAnchorID (e.g. the sshd login that spawns the shell) override
// inheritance by populating n.PrimarySource before calling OnSpawn.
func (g *Graph) OnSpawn(n Node) bool {
	if n.PID == 0 {
		g.mu.Lock()
		g.admissionDrops++
		g.mu.Unlock()
		return false
	}
	if n.Identity.PID == 0 {
		n.Identity.PID = n.PID
	}
	if n.Identity.PID != n.PID {
		g.mu.Lock()
		g.admissionDrops++
		g.mu.Unlock()
		return false
	}
	validFields, truncatedFields := boundNodeFields(&n)
	if !validFields {
		g.mu.Lock()
		g.admissionDrops++
		g.mu.Unlock()
		return false
	}
	key := n.Identity
	n.Parent, n.HasParent = ProcessIdentity{}, false
	n.Children = make(map[ProcessIdentity]struct{})
	now := time.Now()
	preserveExistingFirstSeen := n.FirstSeen.IsZero()
	if n.FirstSeen.IsZero() {
		n.FirstSeen = now
	}
	n.LastEvent = now
	g.mu.Lock()
	defer g.mu.Unlock()

	if previous, ok := g.active[n.PID]; ok && previous != key {
		if !key.Valid() && previous.Valid() {
			g.admissionDrops++
			return false // incomplete telemetry cannot replace a trusted generation
		}
		if !g.retireLocked(previous, true) {
			g.admissionDrops++
			return false
		}
	}
	if g.nodes[key] == nil && len(g.nodes) >= g.cap {
		g.evictToLocked(g.cap - 1)
		if len(g.nodes) >= g.cap {
			g.admissionDrops++
			return false
		}
	}
	if g.nodes[key] == nil && g.inventory != nil {
		if err := g.inventory.Acquire(map[string]uint64{
			budget.EngineEstimatedBytesResource: graphNodeEstimatedBytes,
			graphNodeResource:                   1,
		}); err != nil {
			g.admissionDrops++
			return false
		}
	}
	if old := g.nodes[key]; old != nil {
		// Duplicate bootstrap/exec records for one exact lifetime refresh the
		// node without discarding accumulated causal state or children.
		if preserveExistingFirstSeen {
			n.FirstSeen = old.FirstSeen
		}
		if n.PrimarySource == 0 {
			n.PrimarySource = old.PrimarySource
		}
		if n.CausalSet.IsEmpty() {
			n.CausalSet = old.CausalSet
		}
		for childKey := range old.Children {
			if child := g.nodes[childKey]; child != nil && child.HasParent && child.Parent == key {
				n.Children[childKey] = struct{}{}
			}
		}
		if n.Workload == nil {
			n.Workload = old.Workload
		}
	}
	parentKey, hasParent := g.active[n.PPID]
	parent, parentExists := g.nodes[parentKey]
	compatible := processScopeCompatible(parent, &n, hasParent) && n.PPID != n.PID
	if old := g.nodes[key]; old != nil && old.HasParent && (!compatible || old.Parent != parentKey) {
		if previousParent := g.nodes[old.Parent]; previousParent != nil {
			delete(previousParent.Children, key)
		}
	}
	if parentExists && compatible {
		// Inherit only if the spawn event didn't already attribute the
		// child explicitly, and the event identities do not contradict the
		// parent relation. Workload identity is deliberately never inherited:
		// signed manifests bind exact process references.
		if !g.wouldCreateCycleLocked(key, parentKey) {
			n.Parent, n.HasParent = parentKey, true
			parent.Children[key] = struct{}{}
			if n.PrimarySource == 0 && parent.PrimarySource != 0 {
				n.PrimarySource = parent.PrimarySource
			}
			if n.CausalSet.IsEmpty() && !parent.CausalSet.IsEmpty() {
				n.CausalSet.Merge(parent.CausalSet)
			}
		} else {
			n.LineageUncertain = true
		}
	} else if hasParent && parentExists && n.PPID != n.PID {
		// An observed but incompatible parent contradicts the claimed edge;
		// source lineage must not be inferred across it.
		n.LineageUncertain = true
	}
	// Invariant: if PrimarySource is set, CausalSet must contain it.
	// This holds whether PrimarySource came from inheritance or from
	// an explicit spawn-time stamp.
	if n.PrimarySource != 0 {
		n.CausalSet.Add(n.PrimarySource)
	}
	n.CausalSet = source.NewCausalSet(n.CausalSet.Slice()...)
	if truncatedFields {
		g.fieldTruncations++
	}
	g.nodes[key] = &n
	g.active[n.PID] = key

	if len(g.nodes) > g.cap {
		g.evictLocked()
	}
	return true
}

// AttributeSource records that the given anchor contributed to pid's
// provenance. If pid currently has no PrimarySource, it becomes id;
// otherwise id is added to the CausalSet, which may flip the actor to
// Ambiguous. Used by:
//
//   - identity events that mint a fresh anchor (sshd login, sudo, …):
//     the post-mint event is dispatched against the originating pid.
//   - file-mediated taint inheritance (T02 commit 3): reader absorbs
//     the file's last_writer_primary_source.
//   - injection events (T02 commit 4): ptrace target absorbs attacker
//     source, causing Ambiguous.
//
// No-op if id is 0 or pid is not in the graph.
func (g *Graph) AttributeSource(pid uint32, id lineage.LineageID) {
	if id == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := g.active[pid]
	n := g.nodes[key]
	if !ok || n == nil || n.Identity.Valid() {
		return
	}
	if n.PrimarySource == 0 {
		n.PrimarySource = id
	} else {
		// The "most recent contributing anchor" rule from the spec.
		// PrimarySource follows the latest attribution while CausalSet
		// preserves history.
		n.PrimarySource = id
	}
	n.CausalSet.Add(id)
	n.LastEvent = time.Now()
}

// AttributeSourceProcess mutates provenance only when the event's observed
// process generation and cgroup still match the active graph node.
func (g *Graph) AttributeSourceProcess(id ProcessIdentity, cgroupID uint64, anchor lineage.LineageID) bool {
	if anchor == 0 || !id.Valid() {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || cgroupID == 0 || n.CGroupID != cgroupID {
		return false
	}
	if n.LineageUncertain {
		n.CausalSet = source.CausalSet{}
		n.LineageUncertain = false
	}
	n.PrimarySource = anchor
	n.CausalSet.Add(anchor)
	n.LastEvent = time.Now()
	return true
}

// MergeCausalSet absorbs all anchors in cs into pid's CausalSet. Used
// for file-read taint inheritance (reader absorbs writer's full set).
// Returns true if any new id was added. No-op if pid not in graph.
func (g *Graph) MergeCausalSet(pid uint32, cs source.CausalSet) bool {
	if cs.IsEmpty() {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := g.active[pid]
	n := g.nodes[key]
	if !ok || n == nil || n.Identity.Valid() {
		return false
	}
	return n.CausalSet.Merge(cs)
}

func (g *Graph) MergeCausalSetProcess(id ProcessIdentity, cgroupID uint64, cs source.CausalSet) bool {
	if cs.IsEmpty() || !id.Valid() {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || cgroupID == 0 || n.CGroupID != cgroupID {
		return false
	}
	return n.CausalSet.Merge(cs)
}

// SourceOf returns the (PrimarySource, CausalSet copy) for pid. The
// CausalSet copy is safe to publish — modifying it does not affect the
// graph. Returns (0, empty) if pid is not in the graph.
func (g *Graph) SourceOf(pid uint32) (lineage.LineageID, source.CausalSet) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	key, ok := g.active[pid]
	n := g.nodes[key]
	if !ok || n == nil || n.Identity.Valid() || n.LineageUncertain {
		return 0, source.CausalSet{}
	}
	return n.PrimarySource, source.NewCausalSet(n.CausalSet.Slice()...)
}

func (g *Graph) SourceOfProcess(id ProcessIdentity, cgroupID uint64) (lineage.LineageID, source.CausalSet) {
	if !id.Valid() {
		return 0, source.CausalSet{}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || cgroupID == 0 || n.CGroupID != cgroupID || n.LineageUncertain {
		return 0, source.CausalSet{}
	}
	return n.PrimarySource, source.NewCausalSet(n.CausalSet.Slice()...)
}

// BindWorkload stores a direct authenticated binding on its exact process
// generation. It does not propagate the signed scope to children.
func (g *Graph) BindWorkload(id ProcessIdentity, cgroupID uint64, workload *model.WorkloadContext) bool {
	if !id.Valid() || cgroupID == 0 || workload == nil || !workload.Authenticated || !validGraphWorkload(workload) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || n.CGroupID != cgroupID {
		return false
	}
	copyWorkload := *workload
	n.Workload = &copyWorkload
	return true
}

func (g *Graph) WorkloadOfProcess(id ProcessIdentity, cgroupID uint64) (*model.WorkloadContext, bool) {
	if !id.Valid() || cgroupID == 0 {
		return nil, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || n.CGroupID != cgroupID || n.Workload == nil || !n.Workload.Authenticated {
		return nil, false
	}
	copyWorkload := *n.Workload
	return &copyWorkload, true
}

// OnExit removes a pid; its children are reparented to PID 1 (true
// Linux semantics for an orphaned process).
func (g *Graph) OnExit(pid uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key, ok := g.active[pid]
	if !ok {
		return
	}
	if n := g.nodes[key]; n == nil || n.Identity.Valid() {
		return
	}
	g.retireLocked(key, false)
}

func (g *Graph) OnExitProcess(id ProcessIdentity, cgroupID uint64) bool {
	if !id.Valid() || cgroupID == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || n.CGroupID != cgroupID {
		return false
	}
	return g.retireLocked(id, false)
}

// Touch updates LastEvent for pid (called on every event for that
// pid). Cheap; the lock is held only briefly.
func (g *Graph) Touch(pid uint32) {
	now := time.Now()
	g.mu.Lock()
	if key, ok := g.active[pid]; ok {
		n := g.nodes[key]
		if n != nil && !n.Identity.Valid() {
			n.LastEvent = now
		}
	}
	g.mu.Unlock()
}

func (g *Graph) TouchProcess(id ProcessIdentity, cgroupID uint64) bool {
	if !id.Valid() || cgroupID == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || n.Identity != id || n.CGroupID != cgroupID {
		return false
	}
	n.LastEvent = time.Now()
	return true
}

// Ancestors returns the chain from pid upward to PID 1, inclusive.
// depth caps the walk; <=0 means unlimited (capped internally at 16).
func (g *Graph) Ancestors(pid uint32, depth int) []model.ProcNode {
	if depth <= 0 || depth > 16 {
		depth = 16
	}
	g.mu.RLock()
	defer g.mu.RUnlock()

	out := make([]model.ProcNode, 0, 4)
	cur, ok := g.active[pid]
	if !ok {
		return out
	}
	for i := 0; i < depth; i++ {
		n, ok := g.nodes[cur]
		if !ok {
			break
		}
		out = append(out, model.ProcNode{
			PID:         n.PID,
			Comm:        n.Comm,
			Argv:        append([]string(nil), n.Argv...),
			UID:         n.UID,
			StartNs:     n.StartNs,
			Image:       n.Image,
			FirstAction: n.FirstSeen,
		})
		if !n.HasParent || n.Parent == cur {
			break
		}
		cur = n.Parent
	}
	return out
}

// Stats returns a small status snapshot for the TUI.
type Stats struct {
	NodeCount        int
	MaxDepthSeen     int
	EvictionCount    uint64
	AdmissionDrops   uint64
	Capacity         int
	AtCapacity       bool
	AccountingFaults uint64
	FieldTruncations uint64
}

// Stats returns bounded graph size and the evidence-loss counters caused by
// leaf eviction or rejected admission at capacity.
func (g *Graph) Stats() Stats {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return Stats{
		NodeCount:        len(g.nodes),
		EvictionCount:    g.evictionCount,
		AdmissionDrops:   g.admissionDrops,
		Capacity:         g.cap,
		AtCapacity:       len(g.nodes) >= g.cap,
		AccountingFaults: g.accountingFaults,
		FieldTruncations: g.fieldTruncations,
	}
}

// Count returns the live node count.
func (g *Graph) Count() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.nodes)
}

// evictLocked removes leaf nodes by oldest LastEvent until we're
// 10% under cap. Caller must hold g.mu (writable).
func (g *Graph) evictLocked() {
	target := g.cap - g.cap/10
	g.evictToLocked(target)
}

func (g *Graph) evictToLocked(target int) {
	if len(g.nodes) <= target {
		return
	}
	type leaf struct {
		id ProcessIdentity
		ts time.Time
	}
	leaves := make([]leaf, 0, len(g.nodes)/4)
	for id, n := range g.nodes {
		if len(n.Children) == 0 {
			leaves = append(leaves, leaf{id: id, ts: n.LastEvent})
		}
	}
	sort.Slice(leaves, func(i, j int) bool { return leaves[i].ts.Before(leaves[j].ts) })

	for _, l := range leaves {
		n := g.nodes[l.id]
		if n == nil {
			continue
		}
		if !g.releaseNodeBudgetLocked(l.id) {
			continue
		}
		if n.HasParent {
			if parent := g.nodes[n.Parent]; parent != nil {
				delete(parent.Children, l.id)
			}
		}
		delete(g.nodes, l.id)
		g.evictionCount++
		if g.active[l.id.PID] == l.id {
			delete(g.active, l.id.PID)
		}
		if len(g.nodes) <= target {
			return
		}
	}
}

func (g *Graph) wouldCreateCycleLocked(child, parent ProcessIdentity) bool {
	cur := parent
	for steps := 0; steps <= len(g.nodes); steps++ {
		if cur == child {
			return true
		}
		n := g.nodes[cur]
		if n == nil || !n.HasParent {
			return false
		}
		cur = n.Parent
	}
	// Treat an already-cyclic chain as unsafe rather than traversing forever.
	return true
}

func processScopeCompatible(parent, child *Node, hasParent bool) bool {
	if !hasParent || parent == nil || child == nil {
		return false
	}
	parentKnown, childKnown := parent.Identity.Valid(), child.Identity.Valid()
	if !parentKnown && !childKnown {
		return true
	}
	if !parentKnown || !childKnown {
		return false
	}
	if parent.Identity.BootID != child.Identity.BootID || parent.Identity.StartBootNS > child.Identity.StartBootNS || parent.CGroupID == 0 || child.CGroupID == 0 || parent.CGroupID != child.CGroupID {
		return false
	}
	if parent.Identity.PIDNamespaceID == 0 || child.Identity.PIDNamespaceID == 0 || parent.Identity.PIDNamespaceID != child.Identity.PIDNamespaceID {
		return false
	}
	return true
}

func (g *Graph) retireLocked(id ProcessIdentity, reused bool) bool {
	n := g.nodes[id]
	if n == nil {
		return false
	}
	if !g.releaseNodeBudgetLocked(id) {
		return false
	}
	if n.HasParent {
		if parent := g.nodes[n.Parent]; parent != nil {
			delete(parent.Children, id)
		}
	}
	var initKey ProcessIdentity
	initExists := false
	if initKey, initExists = g.active[1]; initExists && initKey == id {
		initExists = false
	}
	for childKey := range n.Children {
		child := g.nodes[childKey]
		if child == nil || child.Parent != id {
			continue
		}
		child.LineageUncertain = true
		if initExists && childKey != initKey {
			child.Parent, child.HasParent = initKey, true
			if init := g.nodes[initKey]; init != nil {
				init.Children[childKey] = struct{}{}
			}
		} else {
			child.Parent, child.HasParent = ProcessIdentity{}, false
		}
	}
	delete(g.nodes, id)
	if g.active[id.PID] == id {
		delete(g.active, id.PID)
	}
	if reused {
		// Descendants learned provenance through this parent edge. Retiring a
		// reused PID invalidates that chain until fresh direct evidence arrives.
		g.markDescendantsUncertainLocked(n.Children)
	}
	return true
}

func (g *Graph) releaseNodeBudgetLocked(id ProcessIdentity) bool {
	if g.inventory == nil {
		return true
	}
	if err := g.inventory.Adjust(map[string]uint64{
		budget.EngineEstimatedBytesResource: graphNodeEstimatedBytes,
		graphNodeResource:                   1,
	}, nil); err != nil {
		g.accountingFaults++
		return false
	}
	return true
}

func boundNodeFields(n *Node) (bool, bool) {
	if n == nil || len(n.Identity.BootID) > 64 || len(n.Comm) > maxGraphCommBytes || len(n.Image) > maxGraphImageBytes || len(n.Container) > maxGraphContainerBytes || !validGraphWorkload(n.Workload) {
		return false, false
	}
	argvBytes := 0
	truncated := len(n.Argv) > maxGraphArgvCount
	if !truncated {
		for _, arg := range n.Argv {
			if len(arg) > maxGraphArgvBytes-argvBytes {
				truncated = true
				break
			}
			argvBytes += len(arg)
		}
	}
	if truncated {
		n.Argv = nil
	} else {
		n.Argv = append([]string(nil), n.Argv...)
	}
	if n.Workload != nil {
		copyWorkload := *n.Workload
		n.Workload = &copyWorkload
	}
	n.CausalSet = source.NewCausalSet(n.CausalSet.Slice()...)
	return true, truncated
}

func validGraphWorkload(w *model.WorkloadContext) bool {
	if w == nil {
		return true
	}
	return len(w.Organization) <= 256 && len(w.Tenant) <= 256 && len(w.Application) <= 256 && len(w.DeploymentDigest) <= 71 && len(w.Role) <= 128 && len(w.BindingRole) <= 128 && len(w.ManifestHash) <= 64 && len(w.Signer) <= 128 && !strings.ContainsAny(w.Organization+w.Tenant+w.Application+w.Role+w.BindingRole, "\x00\r\n")
}

func (g *Graph) markDescendantsUncertainLocked(children map[ProcessIdentity]struct{}) {
	seen := map[ProcessIdentity]struct{}{}
	queue := make([]ProcessIdentity, 0, len(children))
	for key := range children {
		queue = append(queue, key)
	}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		n := g.nodes[key]
		if n == nil {
			continue
		}
		n.LineageUncertain = true
		for child := range n.Children {
			queue = append(queue, child)
		}
	}
}
