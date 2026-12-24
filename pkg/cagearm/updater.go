package cagearm

import (
	"errors"
	"fmt"

	"github.com/xhelix/xhelix/pkg/egressguard"
)

// AllowUpdater replaces the egress allow set of an ARMED workload cage while
// the workload keeps running. The new set is staged completely in the kernel
// before it is switched in: the cage is never open, and an endpoint present in
// both the old and the new set is never denied. On ANY error the old set is
// still in force (the cage never falls back to open) and the receipt on disk
// still verifies. The workload must be armed and its receipt must verify.
//
// The set REPLACES the policy-derived egress tuples (it is not merged with
// them): the caller passes the complete list it wants allowed. A re-arm after
// a reboot starts again from the signed policy's tuples; the owner of the
// dynamic set must re-apply it after Reconcile.
type AllowUpdater interface {
	ReplaceAllows(workload string, endpoints []egressguard.Endpoint) error
}

// AllowReplacer is the optional kernel side (egressguard's guard implements it).
type AllowReplacer interface {
	ReplaceWorkloadAllows(egressguard.WorkloadPolicyReceipt, []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error)
}

// armerUpdater takes the ARMER's lock (not its own): a replacement must be
// serialised against Arm, Disarm and Reconcile, which all hold Armer.mu.
type armerUpdater struct {
	a *Armer
}

// NewAllowUpdater adapts an Armer to AllowUpdater.
func NewAllowUpdater(a *Armer) AllowUpdater { return &armerUpdater{a: a} }

func (u *armerUpdater) ReplaceAllows(workload string, endpoints []egressguard.Endpoint) error {
	a := u.a
	if a == nil || a.Guard == nil {
		return errors.New("cage enforcement is unavailable; the allow set was not changed")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	replacer, ok := a.Guard.(AllowReplacer)
	if !ok {
		return errors.New("the egress guard cannot replace an allow set; the allow set was not changed")
	}
	// Only an armed cage that matches the kernel can be updated: replacing the
	// set of a cage whose state is in doubt would hide the doubt.
	if st := a.verify(workload); st.State != StateArmed {
		return fmt.Errorf("workload %q is not armed and verified (%s %s); the allow set was not changed", workload, st.State, st.Reason)
	}
	rec, err := a.load(workload)
	if err != nil {
		return err
	}
	next, err := replacer.ReplaceWorkloadAllows(rec.Receipt, endpoints)
	if err != nil {
		return fmt.Errorf("replace allow set of %q: %w", workload, err)
	}
	rec.Receipt, rec.Entries = next, next.AllowedEntries
	// The kernel is on the new set. Record it; a transient write failure is
	// retried, because an unrecorded switch makes the receipt stale (the start
	// gate then refuses the workload: fail closed, never open).
	var saveErr error
	for i := 0; i < 3; i++ {
		if saveErr = a.save(rec); saveErr == nil {
			return nil
		}
	}
	return fmt.Errorf("the kernel now enforces the new allow set but the receipt could not be written (%v): the receipt is stale and `cage verify %s` will fail until the cage is removed and re-armed", saveErr, workload)
}
