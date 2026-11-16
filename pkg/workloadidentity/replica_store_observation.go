package workloadidentity

import (
	"strconv"
	"strings"
)

// Available reports local intent-store custody/lifecycle only. It grants no
// native permission and says nothing about joined mode, kernel freshness,
// current role/lease authority, incidents, or runtime health warmup.
type replicaObservationState struct {
	Available bool
	Error     string
	OwnedPIDs int
}
type replicaObservationProjection struct {
	state replicaObservationState
	owned map[uint32]struct{}
}

// Caller holds the store mutex or is constructing an unpublished store. The
// ownership map is immutable after publication; readers never receive it.
func (r *ReplicaStore) publishReplicaObservation() {
	owned := make(map[uint32]struct{}, len(r.view.owners))
	state := replicaObservationState{Available: true}
	for key := range r.view.owners {
		boot, rest, ok := strings.Cut(key, "/")
		if !ok || boot != r.cfg.BootID {
			continue
		}
		pidText, _, ok := strings.Cut(rest, "/")
		pid, e := strconv.ParseUint(pidText, 10, 32)
		if !ok || e != nil || pid <= 1 {
			state.Available = false
			state.Error = "replica ownership projection invalid"
			continue
		}
		owned[uint32(pid)] = struct{}{}
	}
	switch {
	case r.failed != nil:
		state.Available = false
		state.Error = "replica intent ledger faulted"
	case r.closed:
		state.Available = false
		state.Error = "replica intent ledger closed"
	case r.stopping:
		state.Available = false
		state.Error = "replica intent ledger stopping"
	}
	state.OwnedPIDs = len(owned)
	r.observation.Store(&replicaObservationProjection{state: state, owned: owned})
}
func (r *ReplicaStore) replicaObservationSnapshot() replicaObservationState {
	if r != nil {
		if projection := r.observation.Load(); projection != nil {
			return projection.state
		}
	}
	return replicaObservationState{Error: "replica intent ledger unavailable"}
}

// Keep tracking a PID even when its binding retires, its birth changes, or the
// ledger faults. The resolver separately denies unavailable/withdrawn identity.
func (r *ReplicaStore) observesReplicaPID(pid uint32) bool {
	if r == nil {
		return false
	}
	projection := r.observation.Load()
	if projection == nil {
		return false
	}
	_, exists := projection.owned[pid]
	return exists
}
