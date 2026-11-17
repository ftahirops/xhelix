package workloadidentity

import (
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// AuthorizeReportedProcess checks an adapter assertion against registered
// intent. It does not claim the reported operation was observed by the kernel
// or that the registered cgroup is independently remeasured at the call site.
func (r *Registry) AuthorizeReportedProcess(node, boot string, scope Scope, generation uint64, ref ProcessRef, eventBootNS uint64) (*model.WorkloadContext, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.stateErr != nil || node != r.cfg.NodeID || boot != r.cfg.BootID {
		return nil, fmt.Errorf("runtime workload registry unavailable or target mismatch")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return nil, err
	}
	owner, ok := r.owners[procKey{boot, ref.PID, ref.StartBootNS}]
	if !ok || owner != scope {
		return nil, fmt.Errorf("runtime process is not owned by declared workload")
	}
	if r.legacyReplicaFencedLocked(scope) {
		return nil, ErrLegacyReplicaModeWithdrawn
	}
	e := r.state.Entries[scope.key()]
	m := e.Signed.Manifest
	now := r.now().UTC()
	if m.Action != "bind" || m.Generation != generation || now.Before(m.IssuedAt) || !now.Before(m.ExpiresAt) || eventBootNS < e.AppliedBootNS {
		return nil, fmt.Errorf("runtime binding expired, revoked, stale or generation changed")
	}
	clock, err := r.bootNow()
	if err != nil || clock < eventBootNS || clock-eventBootNS > uint64(30*time.Second) {
		return nil, fmt.Errorf("runtime operation timestamp outside admission interval")
	}
	for _, p := range m.Processes {
		if p == ref {
			return &model.WorkloadContext{Authenticated: true, Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application, DeploymentDigest: m.DeploymentDigest, Generation: m.Generation, Role: m.Role, BindingRole: scope.Role, ManifestHash: Hash(e.Signed), Signer: e.Signed.Signer}, nil
		}
	}
	return nil, fmt.Errorf("runtime process removed or cgroup reference changed")
}

func (r *Registry) RevalidateReportedEvent(e *model.Event) error {
	c, w := e.Execution, e.Workload
	if c == nil || !c.Authenticated || w == nil || !w.Authenticated {
		return fmt.Errorf("runtime context unverified")
	}
	if w.NativeReplica != nil || w.ReplicaRuntimeReport != nil {
		return r.RevalidateReplicaRuntimeEvent(e)
	}
	verified, err := r.AuthorizeReportedProcess(r.cfg.NodeID, c.BootID, Scope{Organization: w.Organization, Tenant: w.Tenant, Application: w.Application, Role: w.BindingRole}, w.Generation, ProcessRef{PID: e.PID, StartBootNS: c.ProcessStartBootNS, CgroupID: e.CGroupID}, c.EventBootNS)
	if err != nil {
		e.Execution = nil
		e.Workload = nil
		if e.Tags == nil {
			e.Tags = map[string]string{}
		}
		e.Tags["learning_exclusion"] = err.Error()
		return err
	}
	e.Workload = verified
	applyContext(e)
	return nil
}
