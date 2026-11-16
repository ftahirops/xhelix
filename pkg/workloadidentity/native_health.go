package workloadidentity

import (
	"bytes"
	"encoding/json"
)

// NativeHealth is a lock-free readiness projection for trusted admission health
// checks. It conveys dependency availability, never application authorization.
// In particular it is safe while WithObservedProcess holds the registry lock.
type NativeHealth struct {
	NodeID, BootID string
	Revision       uint64
	Ready          bool
	Error          string
}

func (r *Registry) NativeHealth() NativeHealth {
	if r == nil {
		return NativeHealth{Error: "identity registry unavailable"}
	}
	p := r.nativeHealth.Load()
	if p == nil {
		return NativeHealth{Error: "identity registry not initialized"}
	}
	v := *p
	if ledger := r.replicaObservationLedger.Load(); ledger != nil {
		if state := ledger.replicaObservationSnapshot(); !state.Available {
			v.Ready = false
			v.Error = "replica identity ledger unavailable"
		}
	}
	if r.replicaCustodyLost.Load() {
		v.Ready = false
		v.Error = "replica migration custody lost"
	}
	if r.nativeStopping.Load() {
		v.Ready = false
		v.Error = "identity registry closing"
	}
	return v
}

// MatchesReplicaTrust reports whether this registry was opened with the exact
// independently provisioned replica trust policy. It grants no authority and
// never replaces or updates the configured policy.
func (r *Registry) MatchesReplicaTrust(policy ReplicaTrustPolicy) bool {
	if r == nil || r.cfg.ReplicaTrust == nil {
		return false
	}
	want, err := cloneReplicaTrustPolicy(policy)
	if err != nil {
		return false
	}
	actual, err := json.Marshal(r.cfg.ReplicaTrust)
	if err != nil {
		return false
	}
	wantRaw, err := json.Marshal(want)
	return err == nil && bytes.Equal(actual, wantRaw)
}

// Caller owns the registry write lock, or is constructing an unpublished object.
func (r *Registry) publishNativeHealthLocked() {
	v := NativeHealth{NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Revision: r.state.Revision, Ready: true}
	switch {
	case r.closed || r.nativeStopping.Load():
		v.Ready = false
		v.Error = "identity registry closing"
	case r.stateErr != nil:
		v.Ready = false
		v.Error = r.stateErr.Error()
	case r.nativeObservationLoss:
		v.Ready = false
		v.Error = "native identity observation capacity lost"
	case r.replicaCustodyLost.Load():
		v.Ready = false
		v.Error = "replica migration custody lost"
	}
	if len(v.Error) > 512 {
		v.Error = v.Error[:512]
	}
	if old := r.nativeHealth.Load(); old != nil && *old == v {
		return
	}
	copy := new(NativeHealth)
	*copy = v
	r.nativeHealth.Store(copy)
}
