package pipeline

import (
	"strconv"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/secrettaint"
	"github.com/xhelix/xhelix/pkg/source"
)

// secretTaintLineageID prefers the process-tree's generation-checked source
// anchor when the event itself did not carry one. This keeps file/database
// touches and later network events on the same taint key. The fallback only
// uses cgroup identity or a kernel-observed process generation; raw PID alone
// is never a taint identity.
func secretTaintLineageID(p *Pipeline, e model.Event) uint64 {
	if id := sourceAnchorIDFromEvent(e); id != 0 {
		return id
	}
	if p != nil && p.ProcTree != nil {
		if id, ok := processIdentity(e); ok && e.CGroupID != 0 {
			primary, _ := p.ProcTree.SourceOfProcess(id, e.CGroupID)
			if primary != 0 {
				return uint64(primary)
			}
		}
	}
	return lineageIDFromEvent(e)
}

func sourceAnchorIDFromEvent(e model.Event) uint64 {
	if e.Tags == nil || e.Tags["source_anchor_id"] == "" || e.Tags["source_anchor_id"] == "0" {
		return 0
	}
	id, err := strconv.ParseUint(e.Tags["source_anchor_id"], 10, 64)
	if err != nil {
		return 0
	}
	return id
}

func processIdentity(e model.Event) (proctree.ProcessIdentity, bool) {
	return proctree.IdentityFromEvent(e)
}

// claimedParentFromEvent returns the parent generation the kernel record
// reported alongside the child's own generation (v3 lineage header). The
// parent cgroup is only known for fork records, where the header described
// the forking parent itself. Zero values mean unknown.
func claimedParentFromEvent(e model.Event, child proctree.ProcessIdentity) (proctree.ProcessIdentity, uint64) {
	k := e.KernelIdentity
	if k == nil || !k.Observed || k.ParentStartBootNS == 0 || e.ParentPID == 0 {
		return proctree.ProcessIdentity{}, 0
	}
	return proctree.ProcessIdentity{BootID: child.BootID, PID: e.ParentPID, StartBootNS: k.ParentStartBootNS, PIDNamespaceID: k.ParentPIDNamespaceID}, k.ParentCGroupID
}

// forkerIdentityFromEvent returns the forking task of a clone(CLONE_PARENT)
// record (decoder tags). Zero when absent or malformed.
func forkerIdentityFromEvent(e model.Event, child proctree.ProcessIdentity) proctree.ProcessIdentity {
	pid, e1 := strconv.ParseUint(e.Tags["fork_forker_pid"], 10, 32)
	start, e2 := strconv.ParseUint(e.Tags["fork_forker_start_boot_ns"], 10, 64)
	ns, _ := strconv.ParseUint(e.Tags["fork_forker_pid_ns"], 10, 64)
	if e1 != nil || e2 != nil || pid == 0 || start == 0 {
		return proctree.ProcessIdentity{}
	}
	return proctree.ProcessIdentity{BootID: child.BootID, PID: uint32(pid), StartBootNS: start, PIDNamespaceID: ns}
}

func secretProcessGeneration(e model.Event) (secrettaint.ProcessGeneration, bool) {
	k := e.KernelIdentity
	if e.PID == 0 || e.CGroupID == 0 || k == nil || !k.Observed || k.BootID == "" || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS {
		return secrettaint.ProcessGeneration{}, false
	}
	return secrettaint.ProcessGeneration{
		BootID: k.BootID, PID: e.PID, StartBootNS: k.StartBootNS,
		PIDNamespaceID: k.PIDNamespaceID, CGroupID: e.CGroupID,
	}, true
}

func secretTaintStateForEvent(store secrettaint.Store, generation secrettaint.ProcessGeneration, observed bool, lineageID uint64) (secrettaint.TaintState, []secrettaint.SecretClass) {
	if store == nil {
		return secrettaint.TaintClean, nil
	}
	if generationStore, ok := store.(secrettaint.GenerationStore); ok {
		return generationStore.StateForGeneration(generation, observed, lineageID), generationStore.ClassesForGeneration(generation, observed, lineageID)
	}
	return store.StateForLineage(lineageID), store.ClassesForLineage(lineageID)
}

func (p *Pipeline) sourceOfProcessEvent(e model.Event) (lineage.LineageID, source.CausalSet) {
	if p == nil || p.ProcTree == nil {
		return 0, source.CausalSet{}
	}
	if id, ok := processIdentity(e); ok && e.CGroupID != 0 {
		return p.ProcTree.SourceOfProcess(id, e.CGroupID)
	}
	return p.ProcTree.SourceOf(e.PID)
}

func (p *Pipeline) attributeProcessEvent(e model.Event, anchor lineage.LineageID) bool {
	if p == nil || p.ProcTree == nil {
		return false
	}
	if id, ok := processIdentity(e); ok && e.CGroupID != 0 {
		return p.ProcTree.AttributeSourceProcess(id, e.CGroupID, anchor)
	}
	p.ProcTree.AttributeSource(e.PID, anchor)
	return false
}

func (p *Pipeline) mergeProcessEvent(e model.Event, set source.CausalSet) bool {
	if p == nil || p.ProcTree == nil {
		return false
	}
	if id, ok := processIdentity(e); ok && e.CGroupID != 0 {
		return p.ProcTree.MergeCausalSetProcess(id, e.CGroupID, set)
	}
	return p.ProcTree.MergeCausalSet(e.PID, set)
}

func (p *Pipeline) bindEventWorkload(e model.Event) {
	if p == nil || p.ProcTree == nil || e.Workload == nil || !e.Workload.Authenticated || e.CGroupID == 0 {
		return
	}
	if id, ok := processIdentity(e); ok {
		p.ProcTree.BindWorkload(id, e.CGroupID, e.Workload)
	}
}

func (p *Pipeline) stampAttribution(e *model.Event) {
	if e.Tags == nil {
		e.Tags = map[string]string{}
	}
	a := model.AssessAttribution(*e)
	// Keep the assessment reason as derived metadata so an event that is
	// deliberately retained for detection still explains why it cannot
	// establish a normal baseline. This is diagnostic only: tags never grant
	// attribution or learning authority.
	e.Tags["attribution_source_integrity"] = a.SourceIntegrity
	e.Tags["attribution_fidelity"] = a.Fidelity
	e.Tags["attribution_confidence"] = a.Confidence
	delete(e.Tags, "attribution_reason")
	if a.Reason != "" {
		e.Tags["attribution_reason"] = a.Reason
	}
	e.Tags["attribution_scope_complete"] = "false"
	if a.ScopeComplete {
		e.Tags["attribution_scope_complete"] = "true"
	}
}
func (p *Pipeline) baselineFamiliarityAllowed(e model.Event) bool {
	// Legacy image keys have no tenant/version scope and cannot attenuate
	// authenticated application findings. Signed scoped envelopes are separate.
	if p.RequireAuthenticatedAttribution {
		return false
	}
	return e.Tags["learning_exclusion"] == "" && p.learningAllowed(e) == nil
}
