package workloadidentity

import (
	"context"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// ObservedReplicaProcess joins current signed replica intent to a fresh trusted
// kernel observation. It is not an executable/module attestation or resource
// permission. Native callers must also retain/recheck the actual sending pidfd,
// confinement/origin, health, incident, ownership and final I/O boundaries.
type ObservedReplicaProcess struct {
	NodeID            string                            `json:"node_id"`
	BootID            string                            `json:"boot_id"`
	RegistryRevision  uint64                            `json:"registry_revision"`
	LedgerInstance    string                            `json:"ledger_instance"`
	LedgerRevision    uint64                            `json:"ledger_revision"`
	MigrationDigest   string                            `json:"migration_digest"`
	Observation       Observation                       `json:"observation"`
	Binding           SignedLifetimeBindingV2           `json:"binding"`
	Generation        SignedGenerationApprovalV2        `json:"generation"`
	Lease             SignedReplicaAuthorizationLeaseV3 `json:"lease"`
	RoleLeaseDigest   string                            `json:"role_lease_digest"`
	ValidatedAtBootNS uint64                            `json:"validated_at_boot_ns"`
}

func (r *Registry) replicaModeJoinedLocked(ledger *ReplicaStore, target ReplicaTarget) (string, error) {
	if r.replicaLedger != ledger || ledger == nil || target.NodeID != r.cfg.NodeID || target.BootID != r.cfg.BootID {
		return "", fmt.Errorf("actual replica ledger affinity required")
	}
	f, ok := r.state.ReplicaModes[target.Scope.key()]
	mode, found := replicaMigrationForTarget(ledger.view, target)
	if !ok || !found || f.State != "replica_committed" || f.LedgerCommitDigest != mode.Digest || f.Transition.Payload.Fence.StoreInstance != ledger.state.Instance || !replicaMigrationEqual(f.Transition, mode.Record.Transition) || !replicaMigrationEqual(f.Recovery, mode.Record.Recovery) || !replicaMigrationEqual(f.RecoveryAppliedAt, mode.Record.RecoveryAppliedAt) || f.Legacy.Hash != mode.Record.Legacy.Hash || legacyReplicaWithdrawalDigest(f) != mode.Record.WithdrawalDigest {
		return "", fmt.Errorf("replica namespace halves absent, pending or mismatched")
	}
	return mode.Digest, nil
}

// AttachReplicaLedger borrows one actual ledger for observation/resolution.
// It creates no membership or native readiness and cannot replace a closing or
// uncertain owner with another instance. Close the registry before its ledger.
func (r *Registry) AttachReplicaLedger(ctx context.Context, ledger *ReplicaStore) error {
	if r == nil || ctx == nil || ledger == nil {
		return fmt.Errorf("actual registry, ledger and context required")
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.mu.TryLock() {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
	defer r.mu.Unlock()
	if r.closed || r.nativeStopping.Load() || r.stateErr != nil || r.cfg.ReplicaTrust == nil || r.replicaCustody == nil {
		return fmt.Errorf("protected replica registry unavailable")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return err
	}
	if r.replicaLedger != nil && r.replicaLedger != ledger {
		return fmt.Errorf("another replica ledger already owns affinity")
	}
	if err := ledger.lock(ctx); err != nil {
		return err
	}
	defer ledger.mu.Unlock()
	if err := ledger.usable(); err != nil {
		return err
	}
	if ledger.cfg.NodeID != r.cfg.NodeID || ledger.cfg.BootID != r.cfg.BootID {
		return fmt.Errorf("replica ledger target differs")
	}
	r.replicaLedger = ledger
	r.replicaObservationLedger.Store(ledger)
	return nil
}

// WithObservedReplica derives the binding from independently observed PID birth
// and retained ledger ownership, never a request's BindingID/tenant assertion.
// It retains registry custody and a joined, cancelable ledger borrow throughout
// the synchronous callback. The callback must honor cancellation and must not
// re-enter/close either owner. New replica retirements can cancel it concurrently.
func (r *Registry) WithObservedReplica(ctx context.Context, boot string, pid, uid uint32, notBeforeBootNS uint64, admit func(context.Context, ObservedReplicaProcess) error) error {
	return r.withObservedReplica(ctx, boot, pid, uid, notBeforeBootNS, nil, 0, admit)
}

// WithObservedReplicaEvent resolves the exact kernel event just recorded by
// ObserveAndEnrich. Unlike WithObservedReplica, it has no external pin-time
// condition; it requires the registry's latest trusted observation to exactly
// match the event, then performs the same fresh intent/lease checks.
func (r *Registry) WithObservedReplicaEvent(ctx context.Context, e model.Event, admit func(context.Context, ObservedReplicaProcess) error) error {
	if r == nil || e.KernelIdentity == nil || !e.KernelIdentity.Observed || e.PID <= 1 || e.UID == 0 || e.CGroupID == 0 || e.Time.IsZero() {
		return fmt.Errorf("trusted kernel event identity required")
	}
	// Most host processes are not replica-owned. Use the immutable ownership
	// projection to reject them before locking or checking ledger custody on
	// the hot event path. Full authority is always revalidated below.
	r.mu.RLock()
	ledger := r.replicaLedger
	r.mu.RUnlock()
	if ledger == nil || !ledger.observesReplicaPID(e.PID) {
		return fmt.Errorf("process is not tracked as a native replica lifetime")
	}
	expected := &Observation{
		UID:        e.UID,
		ProcessRef: ProcessRef{PID: e.PID, StartBootNS: e.KernelIdentity.StartBootNS, CgroupID: e.CGroupID},
		BootID:     e.KernelIdentity.BootID, EventBootNS: e.KernelIdentity.EventBootNS,
	}
	return r.withObservedReplica(ctx, expected.BootID, e.PID, e.UID, 0, expected, expected.EventBootNS, admit)
}

// WithObservedReplicaRuntimeReport joins an authenticated adapter's process
// assertion to the registry's independently observed native process lifetime.
// The adapter's timestamp must be fresh and no earlier than the trusted kernel
// observation. The callback receives only registry and ledger derived intent.
// This establishes process/request attribution, not module integrity or proof
// that the reported operation occurred.
func (r *Registry) WithObservedReplicaRuntimeReport(ctx context.Context, boot string, pid, uid uint32, process ProcessRef, reportBootNS uint64, admit func(context.Context, ObservedReplicaProcess) error) error {
	if process.PID != pid || process.StartBootNS == 0 || process.CgroupID == 0 || reportBootNS == 0 {
		return fmt.Errorf("runtime process claim and timestamp required")
	}
	expected := &Observation{UID: uid, ProcessRef: process, BootID: boot}
	return r.withObservedReplica(ctx, boot, pid, uid, 0, expected, reportBootNS, admit)
}

func (r *Registry) withObservedReplica(ctx context.Context, boot string, pid, uid uint32, notBeforeBootNS uint64, expected *Observation, reportBootNS uint64, admit func(context.Context, ObservedReplicaProcess) error) error {
	if r == nil || ctx == nil || pid <= 1 || admit == nil || (expected == nil && notBeforeBootNS == 0) {
		return fmt.Errorf("actual replica peer observation and callback required")
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.mu.TryRLock() {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
	defer r.mu.RUnlock()
	if r.closed || r.nativeStopping.Load() || r.stateErr != nil || r.nativeObservationLoss || boot != r.cfg.BootID || r.replicaLedger == nil || r.shutdownCtx == nil {
		return fmt.Errorf("replica observation registry unavailable")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return err
	}
	now, err := r.bootNow()
	o, ok := r.nativeObserved[pid]
	if err != nil || !ok || o.Ambiguous || o.UID != uid || now < o.EventBootNS || now-o.EventBootNS > uint64(30*time.Second) ||
		(expected == nil && o.EventBootNS <= notBeforeBootNS) || (expected != nil && (o.ProcessRef != expected.ProcessRef || o.BootID != expected.BootID || o.UID != expected.UID || expected.EventBootNS != 0 && o.EventBootNS != expected.EventBootNS)) ||
		(reportBootNS != 0 && (reportBootNS < o.EventBootNS || reportBootNS > now || now-reportBootNS > uint64(30*time.Second))) {
		return fmt.Errorf("fresh unambiguous post-pin replica kernel identity required")
	}
	ledger := r.replicaLedger
	if err := ledger.lock(ctx); err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			ledger.mu.Unlock()
		}
	}()
	if err := ledger.usable(); err != nil {
		return err
	}
	id, exists := ledger.view.owners[replicaOwnerKey(ReplicaTarget{BootID: boot}, o.ProcessRef)]
	binding, known := ledger.view.bindings[id]
	p := binding.Initial.Payload
	if !exists || !known || p.Process != o.ProcessRef || p.UID != uid || p.Target.NodeID != r.cfg.NodeID || p.Target.BootID != boot {
		return fmt.Errorf("observed replica lifetime is unbound or moved")
	}
	// A legacy-owned lifetime cannot be reinterpreted as a new replica, even if
	// an unjoined ledger contains a separately signed conflicting intention.
	if _, owned := r.owners[procKey{boot, pid, o.StartBootNS}]; owned {
		return fmt.Errorf("legacy lifetime cannot be rebound as replica")
	}
	mode, err := r.replicaModeJoinedLocked(ledger, p.Target)
	if err != nil {
		return err
	}
	_, roleLease, err := replicaIntentValid(ledger.view, ledger.cfg.Policy, p.Target, id, ledger.observedAt)
	if err != nil {
		return err
	}
	// Waiting for ledger custody and validating its files must not spend the
	// observation freshness budget invisibly. Freeze a bounded callback context
	// from a fresh boot-clock sample after those operations have completed.
	now, err = r.bootNow()
	if err != nil || now < o.EventBootNS || now-o.EventBootNS >= uint64(30*time.Second) || (reportBootNS != 0 && (reportBootNS < o.EventBootNS || reportBootNS > now || now-reportBootNS > uint64(30*time.Second))) {
		return fmt.Errorf("replica kernel observation aged out while joining custody")
	}
	freshCtx, cancelFresh := context.WithTimeout(ctx, 30*time.Second-time.Duration(now-o.EventBootNS))
	defer cancelFresh()
	stopShutdown := context.AfterFunc(r.shutdownCtx, cancelFresh)
	defer stopShutdown()
	if r.shutdownCtx.Err() != nil {
		cancelFresh()
	}
	child, release, err := ledger.borrowReplicaIntentLocked(freshCtx, p.Target, id)
	if err != nil {
		return err
	}
	defer release()
	// Clone only this bounded binding/generation/lease, not the entire history.
	generation := ledger.view.generations[p.GenerationDigest]
	generation.Payload.CgroupIDs = append([]uint64(nil), generation.Payload.CgroupIDs...)
	view := ObservedReplicaProcess{NodeID: r.cfg.NodeID, BootID: boot, RegistryRevision: r.state.Revision, LedgerInstance: ledger.state.Instance, LedgerRevision: ledger.state.Revision, MigrationDigest: mode, Observation: o, Binding: binding.Initial, Generation: generation, Lease: *binding.Lease, RoleLeaseDigest: roleLease, ValidatedAtBootNS: now}
	ledger.mu.Unlock()
	locked = false
	// AfterFunc wakes Done; direct source checks keep revocation synchronous
	// even before that wakeup goroutine has been scheduled.
	joined := replicaAdmissionContext{Context: child, caller: ctx, shutdown: r.shutdownCtx}
	if err := joined.Err(); err != nil {
		return err
	}
	if err := admit(joined, view); err != nil {
		return err
	}
	return joined.Err()
}

// Done is a cooperative wakeup. Err is also an immediate authority check: source
// cancellation and the absolute freshness deadline do not wait for a scheduled
// AfterFunc/timer callback before becoming visible to the final-I/O fence.
type replicaAdmissionContext struct {
	context.Context
	caller   context.Context
	shutdown context.Context
}

func (c replicaAdmissionContext) Err() error {
	if err := c.caller.Err(); err != nil {
		return err
	}
	if err := c.shutdown.Err(); err != nil {
		return err
	}
	if err := c.Context.Err(); err != nil {
		return err
	}
	if deadline, ok := c.Context.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}
