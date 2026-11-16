package workloadidentity

import (
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// ObservedProcess contains no identity asserted by an application. It joins a
// recent retained kernel observation to signed current intent. It does not attest code
// integrity or an in-process module. The native caller must independently pin
// and verify the live sending process/current cgroup and supply its per-message
// UID/PID. It does not prove that no unobserved cgroup or credential change occurred.
type ObservedProcess struct {
	NodeID           string                `json:"node_id"`
	BootID           string                `json:"boot_id"`
	BindingExpiresAt time.Time             `json:"binding_expires_at"`
	RegistryRevision uint64                `json:"registry_revision"`
	Observation      Observation           `json:"observation"`
	Workload         model.WorkloadContext `json:"workload"`
}

// WithObservedProcess derives scope/role from kernel evidence, never from a
// requester label. NotBeforeBootNS must mark the caller's live-process pin;
// a strictly later kernel observation is mandatory. Missing, stale, conflicting,
// wrong-UID or pre-pin evidence denies. The read lock serializes final admission
// with binding replacement/revocation; callbacks must be bounded and must not
// re-enter this registry. This is an internal trust boundary, not an RPC API.
func (r *Registry) WithObservedProcess(boot string, pid, uid uint32, notBeforeBootNS uint64, admit func(ObservedProcess) error) error {
	if pid <= 1 || notBeforeBootNS == 0 || admit == nil {
		return fmt.Errorf("live peer boundary and admission callback required")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.stateErr != nil || r.nativeObservationLoss || boot != r.cfg.BootID {
		return fmt.Errorf("observed workload registry unavailable or boot mismatch")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return err
	}
	nowBoot, err := r.bootNow()
	if err != nil || nowBoot < notBeforeBootNS {
		return fmt.Errorf("invalid live peer observation interval")
	}
	// Native evidence has one monotonic high-water observation per owned PID.
	// General discovery-cache eviction cannot resurrect an older reference.
	latest, found := r.nativeObserved[pid]
	if !found || latest.Ambiguous || latest.UID != uid || latest.EventBootNS <= notBeforeBootNS || nowBoot < latest.EventBootNS || nowBoot-latest.EventBootNS > uint64(30*time.Second) {
		return fmt.Errorf("fresh unambiguous post-pin kernel peer evidence required")
	}
	scope, ok := r.owners[procKey{boot, pid, latest.StartBootNS}]
	if !ok {
		return fmt.Errorf("observed process lifetime is unbound")
	}
	if r.legacyReplicaFencedLocked(scope) {
		return ErrLegacyReplicaModeWithdrawn
	}
	entry, ok := r.state.Entries[scope.key()]
	if !ok || scope.Role == "" {
		return fmt.Errorf("explicit observed role binding unavailable")
	}
	m := entry.Signed.Manifest
	at := r.now().UTC()
	if m.Action != "bind" || at.Before(m.IssuedAt) || !at.Before(m.ExpiresAt) || latest.EventBootNS < entry.AppliedBootNS {
		return fmt.Errorf("observed process binding revoked, expired or not yet observed")
	}
	matched := false
	for _, p := range m.Processes {
		if p == latest.ProcessRef {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("observed process removed or cgroup changed")
	}
	return admit(ObservedProcess{BindingExpiresAt: m.ExpiresAt, NodeID: r.cfg.NodeID, BootID: boot, RegistryRevision: r.state.Revision, Observation: latest, Workload: model.WorkloadContext{Authenticated: true, Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application, DeploymentDigest: m.DeploymentDigest, Generation: m.Generation, Role: m.Role, BindingRole: scope.Role, ManifestHash: Hash(entry.Signed), Signer: entry.Signed.Signer}})
}

// observeNative runs under the registry write lock. Historic ownership already
// bounds unique admitted PIDs by maxOwners. Keep even disqualifying observations
// of their newer lifetimes/cgroups; filtering to matching intent would hide moves.
func (r *Registry) observeNative(o Observation) {
	if !r.ownedPIDs[o.PID] && (r.replicaLedger == nil || !r.replicaLedger.observesReplicaPID(o.PID)) {
		return
	}
	old, exists := r.nativeObserved[o.PID]
	if !exists {
		if len(r.nativeObserved) >= maxOwners {
			r.nativeObservationLoss = true
			return
		}
		r.nativeObserved[o.PID] = o
	} else if o.EventBootNS > old.EventBootNS {
		r.nativeObserved[o.PID] = o
	} else if o.EventBootNS == old.EventBootNS && o != old {
		old.Ambiguous = true
		r.nativeObserved[o.PID] = old
	}
}
