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
	PID       uint32
	PPID      uint32
	Identity  ProcessIdentity
	Comm      string
	Image     string
	// ExecImage is the executable path of the kernel exec record that created
	// or refreshed this node (empty for fork-only nodes and bootstrap nodes).
	// Used to verify that a log line's pid really is the daemon it names.
	ExecImage string
	UID       uint32
	StartNs   uint64
	Argv      []string
	CGroupID  uint64
	Container string
	Children  map[ProcessIdentity]struct{}
	Parent    ProcessIdentity
	HasParent bool
	// ClaimedParent is the parent generation reported by the SAME kernel
	// record as the child (real_parent's leader start time + PID namespace).
	// Zero StartBootNS means unknown. It never creates an edge by itself: it
	// only rejects a PPID that now names a different (reused) generation, and
	// lets a fork record upgrade a legacy pid-only parent node.
	ClaimedParent ProcessIdentity
	// ClaimedParentCGroupID is the parent's cgroup from the same kernel record
	// (fork records only). Required to upgrade a legacy parent node.
	ClaimedParentCGroupID uint64
	// ClaimedParentComm is the forking task's comm from the same fork record
	// (empty for exec records, whose comm is the child's). When set it must
	// equal a legacy parent's Comm before that parent is upgraded.
	ClaimedParentComm string
	// BootstrapStartBootNS is the process start time BootstrapFromProc read
	// from /proc/<pid>/stat (CLOCK_BOOTTIME, truncated to one clock tick =
	// BootstrapStartTickNS). Zero means unknown: a legacy node without it is
	// never upgraded to a kernel generation.
	BootstrapStartBootNS uint64
	BootstrapStartTickNS uint64
	LineageUncertain     bool
	// PrevParent/PrevProvenance record the parent edge a reconciler repair (or
	// a parent's retirement) replaced, so kernel-observed evidence is not
	// silently lost. Empty PrevProvenance means no edge was replaced.
	PrevParent     ProcessIdentity `json:"prev_parent,omitempty"`
	PrevProvenance EdgeProvenance  `json:"prev_provenance,omitempty"`
	// ForkerIdentity is set for a clone(CLONE_PARENT) child: the forking task
	// (NOT the edge parent). Its causal set is merged into the child in
	// OnSpawn so taint cannot be shed by forking via CLONE_PARENT.
	ForkerIdentity ProcessIdentity `json:"forker_identity,omitempty"`
	// Provenance says how the parent edge was established (observed /
	// repaired / legacy). Empty when HasParent is false (edge unknown).
	Provenance EdgeProvenance
	// Reparented marks an edge to an adopter (init, pid-namespace init or
	// subreaper) rather than the creator. Such an edge is never claimed to
	// be the creator and never carries source inheritance.
	Reparented bool
	// Synthetic nodes (bootstrap / reconcile) are not kernel spawn events and
	// are excluded from the attach-ratio event counters.
	Synthetic bool
	// DeferParent skips the pid-based parent lookup in OnSpawn; the caller
	// (the reconciler) attaches a verified edge itself.
	DeferParent bool
	// AuditLoginUID/AuditSessionID are the kernel audit login session of this
	// process (task->loginuid / task->sessionid) as reported by the sensor
	// (P2b-D). AuditKnown is false when the record carried none (old object,
	// unset session): never inferred, never inherited from the parent.
	AuditLoginUID  uint32
	AuditSessionID uint32
	AuditKnown     bool
	// CGroupMoves counts cgroup changes of THIS process observed by the
	// kernel (PAM/logind/systemd-run moves) that were tolerated without
	// dropping its edge; see relaxCGroupMoveLocked.
	CGroupMoves uint32
	// eventClass remembers how the spawn event that created/refreshed this
	// node was counted, so a later repair can move the count (never double).
	eventClass uint8
	// edgeVerified: the reconciler checked this edge against /proc. Cleared
	// whenever the edge changes elsewhere (parent retired).
	edgeVerified bool
	Workload     *model.WorkloadContext // direct authenticated scope only; never inherited
	FirstSeen    time.Time
	LastEvent    time.Time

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

// SameGeneration reports whether two identities name the same process
// lifetime. Boot, PID and start time must match exactly; the PID namespace
// must match when both sides report one. A zero namespace means "not
// reported" (older eBPF objects, non-eBPF producers such as native launch
// admission), and is tolerated so those producers keep resolving nodes the
// v3 sensor keyed with a namespace. Two different non-zero namespaces never
// match.
func (id ProcessIdentity) SameGeneration(other ProcessIdentity) bool {
	if id.BootID != other.BootID || id.PID != other.PID || id.StartBootNS != other.StartBootNS {
		return false
	}
	return id.PIDNamespaceID == other.PIDNamespaceID || id.PIDNamespaceID == 0 || other.PIDNamespaceID == 0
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
	identityUpgrades uint64

	ctr  lineageCounters
	proc ProcSource // /proc view for the reconciler; nil disables it
	// reconcile cursors: rotate through candidates so bounded runs make
	// progress over the whole tree.
	reapCursor, repairCursor uint32
	// deadSeen remembers pids whose /proc entry was a zombie/vanished when
	// last read, so a pile of unreaped zombies cannot consume every bounded
	// reconcile pass. Entries expire (deadCacheTTL) because pids are reused.
	deadSeen map[uint32]time.Time
	// rejects is the bounded negative cache of reconciler rejections, keyed by
	// child; see reconcile.go.
	rejects map[ProcessIdentity]rejectEntry
	// loss reports evidence-loss counters for Stats (set by the daemon).
	loss func() LossCounters
}

const (
	deadCacheTTL = 30 * time.Second
	deadCacheMax = 1 << 16
)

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
	g := &Graph{nodes: make(map[ProcessIdentity]*Node, 1024), active: make(map[uint32]ProcessIdentity, 1024), cap: cap, inventory: inventory, proc: newOSProcSource()}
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
	n.Provenance, n.Reparented, n.eventClass = "", false, 0
	n.Children = make(map[ProcessIdentity]struct{})
	now := time.Now()
	preserveExistingFirstSeen := n.FirstSeen.IsZero()
	if n.FirstSeen.IsZero() {
		n.FirstSeen = now
	}
	n.LastEvent = now
	g.mu.Lock()
	defer g.mu.Unlock()

	if previous, ok := g.active[n.PID]; ok && previous != key && !g.upgradeLegacySelfLocked(previous, key, &n) {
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
		if !n.AuditKnown {
			n.AuditLoginUID, n.AuditSessionID, n.AuditKnown = old.AuditLoginUID, old.AuditSessionID, old.AuditKnown
		}
		if n.ExecImage == "" {
			n.ExecImage = old.ExecImage
		}
		n.CGroupMoves = old.CGroupMoves
	}
	parentKey, hasParent := g.active[n.PPID]
	if n.DeferParent {
		hasParent = false
	}
	parent, parentExists := g.nodes[parentKey]
	if hasParent && parentExists && n.PPID != n.PID {
		if upgraded, ok := g.upgradeLegacyParentLocked(parentKey, parent, &n); ok {
			parentKey = upgraded
		}
	}
	verdict := scopeVerdictOf(parent, &n, hasParent)
	if verdict == verdictScope && parentExists && n.PPID != n.PID {
		verdict = g.relaxCGroupMoveLocked(parent, parentKey, key, &n, verdict)
	}
	compatible := verdict == verdictOK && n.PPID != n.PID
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
			n.Provenance = ProvLegacy
			if n.Identity.Valid() && n.ClaimedParent.StartBootNS != 0 {
				// Both generations are kernel-reported and the child's own
				// record named exactly this parent generation.
				n.Provenance = ProvObserved
			}
			parent.Children[key] = struct{}{}
			parent.LastEvent = now // a parent still spawning is not idle: keeps it out of the liveness reaper
			if n.PrimarySource == 0 && parent.PrimarySource != 0 {
				n.PrimarySource = parent.PrimarySource
			}
			if n.CausalSet.IsEmpty() && !parent.CausalSet.IsEmpty() {
				n.CausalSet.Merge(parent.CausalSet)
			}
		} else {
			n.LineageUncertain = true
			verdict = verdictConflict
		}
	} else if hasParent && parentExists && n.PPID != n.PID {
		// An observed but incompatible parent contradicts the claimed edge;
		// source lineage must not be inferred across it.
		n.LineageUncertain = true
	}
	if old := g.nodes[key]; old != nil && old.HasParent {
		switch {
		case n.HasParent && (old.Parent != n.Parent || old.Reparented):
			// The kernel's current real_parent changed between records: the
			// new edge is an adopter, not the creator.
			n.Reparented = true
		case !n.HasParent:
			// The new record names a parent we do not hold. The earlier
			// creator edge is still the better evidence; keep it but flag that
			// the kernel's current parent is someone else.
			if prev := g.nodes[old.Parent]; prev != nil && !g.wouldCreateCycleLocked(key, old.Parent) {
				n.Parent, n.HasParent, n.Provenance, n.Reparented = old.Parent, true, old.Provenance, true
				prev.Children[key] = struct{}{}
			}
		}
	}
	if n.ForkerIdentity.Valid() {
		// clone(CLONE_PARENT): the edge parent is the forker's parent, but the
		// forker created this process. Merge the forker's provenance so a
		// tainted forker cannot shed its causal set; PrimarySource stays the
		// real parent's unless that is empty. An uncertain forker makes the
		// child uncertain.
		if fk, ok := g.active[n.ForkerIdentity.PID]; ok && fk != key {
			if f := g.nodes[fk]; f != nil && f.Identity.SameGeneration(n.ForkerIdentity) {
				n.CausalSet.Merge(f.CausalSet)
				if n.PrimarySource == 0 {
					n.PrimarySource = f.PrimarySource
				}
				if f.LineageUncertain {
					n.LineageUncertain = true
				}
			}
		}
	}
	g.countSpawnEventLocked(&n, verdict)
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
	if !ok || n == nil || !n.Identity.SameGeneration(id) || cgroupID == 0 || n.CGroupID != cgroupID {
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
	if !ok || n == nil || !n.Identity.SameGeneration(id) || cgroupID == 0 || n.CGroupID != cgroupID {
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
	if !ok || n == nil || !n.Identity.SameGeneration(id) || cgroupID == 0 || n.CGroupID != cgroupID || n.LineageUncertain {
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
	if !ok || n == nil || !n.Identity.SameGeneration(id) || n.CGroupID != cgroupID {
		return false
	}
	n.Workload = model.CloneWorkloadContext(workload)
	return true
}

func (g *Graph) WorkloadOfProcess(id ProcessIdentity, cgroupID uint64) (*model.WorkloadContext, bool) {
	if !id.Valid() || cgroupID == 0 {
		return nil, false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[g.active[id.PID]]
	if !ok || n == nil || !n.Identity.SameGeneration(id) || n.CGroupID != cgroupID || n.Workload == nil || !n.Workload.Authenticated {
		return nil, false
	}
	return model.CloneWorkloadContext(n.Workload), true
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
	if !ok || n == nil || !n.Identity.SameGeneration(id) || n.CGroupID != cgroupID {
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
	if !ok || n == nil || !n.Identity.SameGeneration(id) || n.CGroupID != cgroupID {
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
			ParentEdge:  n.edgeLabel(),
			Reparented:  n.HasParent && n.Reparented,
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
	// IdentityUpgrades counts legacy pid-only nodes re-keyed with a kernel
	// generation observed in a fork record.
	IdentityUpgrades uint64
	// Lineage is the parent-edge accuracy report (see LineageStats).
	Lineage LineageStats `json:"lineage"`
	// Loss are the evidence-loss counters, shown beside the ratios.
	Loss LossCounters `json:"loss"`
}

// SetLossReporter installs the evidence-loss source printed with the ratios.
func (g *Graph) SetLossReporter(f func() LossCounters) {
	g.mu.Lock()
	g.loss = f
	g.mu.Unlock()
}

// Stats returns bounded graph size and the evidence-loss counters caused by
// leaf eviction or rejected admission at capacity.
func (g *Graph) Stats() Stats {
	g.mu.RLock()
	lossFn := g.loss
	st := g.statsLocked()
	g.mu.RUnlock()
	if lossFn != nil {
		st.Loss = lossFn()
	}
	return st
}

func (g *Graph) statsLocked() Stats {
	return Stats{
		NodeCount:        len(g.nodes),
		EvictionCount:    g.evictionCount,
		AdmissionDrops:   g.admissionDrops,
		Capacity:         g.cap,
		AtCapacity:       len(g.nodes) >= g.cap,
		AccountingFaults: g.accountingFaults,
		FieldTruncations: g.fieldTruncations,
		IdentityUpgrades: g.identityUpgrades,
		Lineage:          g.lineageStatsLocked(),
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

// scopeVerdict classifies why a (parent, child) pair may or may not be linked.
type scopeVerdict uint8

const (
	verdictOK scopeVerdict = iota
	// verdictNoParent: no parent node held, or identity evidence is missing on
	// one side (pid-only vs kernel generation): nothing to contradict, nothing
	// to link.
	verdictNoParent
	// verdictConflict: the evidence names a DIFFERENT parent generation (reused
	// PID, stale parent, child older than parent): a wrong edge was refused.
	verdictConflict
	// verdictScope: parent and child are in different pid namespaces / cgroups,
	// so the pid-keyed lookup must not be trusted across the boundary.
	verdictScope
)

func processScopeCompatible(parent, child *Node, hasParent bool) bool {
	return scopeVerdictOf(parent, child, hasParent) == verdictOK
}

func scopeVerdictOf(parent, child *Node, hasParent bool) scopeVerdict {
	if !hasParent || parent == nil || child == nil {
		return verdictNoParent
	}
	parentKnown, childKnown := parent.Identity.Valid(), child.Identity.Valid()
	if !parentKnown && !childKnown {
		return verdictOK
	}
	if !parentKnown || !childKnown {
		return verdictNoParent
	}
	if parent.Identity.BootID != child.Identity.BootID || parent.Identity.StartBootNS > child.Identity.StartBootNS {
		return verdictConflict
	}
	if parent.CGroupID == 0 || child.CGroupID == 0 || parent.CGroupID != child.CGroupID {
		return verdictScope
	}
	if parent.Identity.PIDNamespaceID == 0 || child.Identity.PIDNamespaceID == 0 || parent.Identity.PIDNamespaceID != child.Identity.PIDNamespaceID {
		return verdictScope
	}
	// When the child's own kernel record names its parent generation, the
	// active node for PPID must be that generation (PID-reuse guard).
	if claimed := child.ClaimedParent; claimed.StartBootNS != 0 {
		if claimed.StartBootNS != parent.Identity.StartBootNS {
			return verdictConflict
		}
		if claimed.PIDNamespaceID != 0 && claimed.PIDNamespaceID != parent.Identity.PIDNamespaceID {
			return verdictConflict
		}
	}
	return verdictOK
}

// upgradeLegacyParentLocked re-keys a legacy pid-only parent node (seeded by
// BootstrapFromProc or a pre-v2 record, so it has no kernel generation) with
// the parent generation a fork record observed in the same kernel event.
// Without this, children of daemons that started before xhelix (nginx master,
// php-fpm master, cron, sshd) could never link: a valid child is never
// scope-compatible with an identity-less parent. Requires the fork record's
// parent cgroup and namespace; never overwrites a node that already has a
// kernel generation. Returns the new key when the upgrade happened.
//
// PID-reuse guard: a pid-only node may be stale (its exit was missed and the
// PID reused), and upgrading it would hand the new process the old one's
// Image/Comm/PrimarySource/CausalSet. So the claimed generation's start time
// must match the start time bootstrap read from /proc for THIS node (within
// one clock tick plus slack), and the fork record's comm, when present, must
// match. A legacy node with no recorded start time is never upgraded.
func (g *Graph) upgradeLegacyParentLocked(key ProcessIdentity, parent *Node, child *Node) (ProcessIdentity, bool) {
	claimed := child.ClaimedParent
	if parent == nil || parent.Identity.Valid() || !child.Identity.Valid() ||
		claimed.StartBootNS == 0 || claimed.PIDNamespaceID == 0 || child.ClaimedParentCGroupID == 0 ||
		parent.PID != child.PPID || claimed.StartBootNS > child.Identity.StartBootNS {
		return key, false
	}
	if !bootstrapStartMatches(parent, claimed.StartBootNS) {
		return key, false
	}
	if child.ClaimedParentComm != "" && child.ClaimedParentComm != parent.Comm {
		return key, false
	}
	newKey := ProcessIdentity{BootID: child.Identity.BootID, PID: parent.PID, StartBootNS: claimed.StartBootNS, PIDNamespaceID: claimed.PIDNamespaceID}
	if _, exists := g.nodes[newKey]; exists {
		return key, false
	}
	parent.CGroupID = child.ClaimedParentCGroupID
	g.rekeyLocked(key, newKey)
	return newKey, true
}

// rekeyLocked moves the node stored under oldKey to newKey (a legacy pid-only
// node gaining its kernel generation), repointing its parent's and children's
// edges. The caller has already verified the two keys name one process
// lifetime.
func (g *Graph) rekeyLocked(oldKey, newKey ProcessIdentity) {
	node := g.nodes[oldKey]
	delete(g.nodes, oldKey)
	node.Identity = newKey
	g.nodes[newKey] = node
	g.active[node.PID] = newKey
	if node.HasParent {
		if grand := g.nodes[node.Parent]; grand != nil {
			delete(grand.Children, oldKey)
			grand.Children[newKey] = struct{}{}
		}
	}
	for childKey := range node.Children {
		if c := g.nodes[childKey]; c != nil && c.HasParent && c.Parent == oldKey {
			c.Parent = newKey
		}
	}
	g.identityUpgrades++
}

// upgradeLegacySelfLocked handles an exec/fork record for a pid that the graph
// holds as a legacy pid-only node (bootstrap or reconcile seeded) whose /proc
// start time matches the record's generation: same lifetime, so the node is
// re-keyed in place instead of being retired as a reused PID (which would
// orphan its children and discard its source).
func (g *Graph) upgradeLegacySelfLocked(previous, key ProcessIdentity, n *Node) bool {
	old := g.nodes[previous]
	if old == nil || previous.Valid() || !key.Valid() || g.nodes[key] != nil || !bootstrapStartMatches(old, key.StartBootNS) {
		return false
	}
	old.CGroupID = n.CGroupID
	g.rekeyLocked(previous, key)
	return true
}

// bootstrapStartSlackNS absorbs clock rounding between the /proc tick value
// and the eBPF nanosecond value beyond the one-tick truncation.
const bootstrapStartSlackNS = uint64(time.Millisecond)

// bootstrapStartMatches reports whether claimedNS (eBPF start_boottime, ns)
// is the start time recorded for legacy node n. /proc truncates to ticks, so
// the kernel value is in [start, start+tick); slack is allowed both ways.
func bootstrapStartMatches(n *Node, claimedNS uint64) bool {
	start, tick := n.BootstrapStartBootNS, n.BootstrapStartTickNS
	if start == 0 || tick == 0 {
		return false
	}
	lo := uint64(0)
	if start > bootstrapStartSlackNS {
		lo = start - bootstrapStartSlackNS
	}
	return claimedNS >= lo && claimedNS <= start+tick+bootstrapStartSlackNS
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
		child.Reparented = true
		child.PrevParent, child.PrevProvenance = id, child.Provenance
		child.edgeVerified = false
		if initExists && childKey != initKey {
			// Linux orphan semantics; a subreaper may really have adopted it,
			// so this is an adopter edge, never a creator claim. The reconciler
			// re-verifies it against /proc.
			child.Parent, child.HasParent, child.Provenance = initKey, true, ProvRepaired
			if init := g.nodes[initKey]; init != nil {
				init.Children[childKey] = struct{}{}
			}
		} else {
			child.Parent, child.HasParent, child.Provenance = ProcessIdentity{}, false, ""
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
	if n == nil || len(n.Identity.BootID) > 64 || len(n.Comm) > maxGraphCommBytes || len(n.Image) > maxGraphImageBytes || len(n.ExecImage) > maxGraphImageBytes || len(n.Container) > maxGraphContainerBytes || !validGraphWorkload(n.Workload) {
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
