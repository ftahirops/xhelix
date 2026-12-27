package cagearm

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"

	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// AllowUpdater replaces the egress allow set of an ARMED workload cage while
// the workload keeps running. The new set is staged completely in the kernel
// before it is switched in: the cage is never open, and an endpoint present in
// both the old and the new set is never denied. The workload must be armed and
// its receipt must verify.
//
// ReplaceAllows is the plain form: nil means the kernel enforces the new set
// AND the receipt records it (or it already did). Any error means "not applied
// cleanly": usually the old set is still in force, but after a kernel switch
// whose receipt write failed the kernel enforces the NEW set while the receipt
// names the old one (the start gate then refuses the workload: fail closed,
// never open). Callers that must tell these apart use the typed form on
// VersionedUpdater (pkg/cagedns): ApplyAllows returns Unchanged, Applied,
// Unrecorded, Unknown, NotApplied or Discarded, and Snapshot returns the token
// a resolution must be applied under.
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

// AllowReader is the optional kernel readback of the active allow tuples
// (egressguard's guard implements it).
type AllowReader interface {
	ReadWorkloadAllows(egressguard.WorkloadPolicyReceipt) ([]egressguard.Endpoint, error)
}

// AllowRawReader lists the kernel tuples of a cage WITHOUT verifying its receipt
// (egressguard's guard implements it). Diagnostic only (RawAllows).
type AllowRawReader interface {
	ReadWorkloadAllowsRaw(egressguard.WorkloadPolicyReceipt) ([]egressguard.Endpoint, error)
}

// pendingApply is a kernel switch whose receipt could not be written.
type pendingApply struct {
	receipt egressguard.WorkloadPolicyReceipt
	saveErr string
}

// armerUpdater takes the ARMER's lock (not its own): a replacement must be
// serialised against Arm, Disarm and Reconcile, which all hold Armer.mu.
type armerUpdater struct {
	a *Armer
}

// NewAllowUpdater adapts an Armer to AllowUpdater and cagedns.VersionedUpdater.
func NewAllowUpdater(a *Armer) AllowUpdater { return &armerUpdater{a: a} }

var _ cagedns.VersionedUpdater = (*armerUpdater)(nil)

func (u *armerUpdater) ReplaceAllows(workload string, endpoints []egressguard.Endpoint) error {
	res := u.a.applyAllows(workload, nil, endpoints)
	switch res.Outcome {
	case cagedns.OutcomeApplied, cagedns.OutcomeUnchanged:
		return nil
	}
	if res.Err != nil {
		return res.Err
	}
	return fmt.Errorf("allow set of %q not applied: %s", workload, res.Outcome)
}

// Snapshot reconciles an unrecorded switch (from kernel readback), verifies the
// cage and returns the token a resolution started now must be applied under.
func (u *armerUpdater) Snapshot(workload string) (cagedns.Token, error) {
	a := u.a
	if a == nil || a.Guard == nil {
		return cagedns.Token{}, errors.New("cage enforcement is unavailable")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if res, pending := a.reconcileLocked(workload); pending {
		return cagedns.Token{}, fmt.Errorf("an allow-set switch is applied in the kernel but unrecorded and could not be reconciled yet (%s)", errText(res.Err))
	}
	if st := a.verify(workload); st.State != StateArmed {
		return cagedns.Token{}, fmt.Errorf("workload %q is not armed and verified (%s %s)", workload, st.State, st.Reason)
	}
	rec, err := a.load(workload)
	if err != nil {
		return cagedns.Token{}, err
	}
	return cagedns.Token{PolicyHash: rec.PolicyHash, Binding: rec.SliceID, Generation: rec.Receipt.Generation, VerifiedAt: a.now()}, nil
}

// ApplyAllows replaces the allow set only if tok still names the current
// policy hash, binding and generation.
func (u *armerUpdater) ApplyAllows(workload string, tok cagedns.Token, endpoints []egressguard.Endpoint) cagedns.ApplyResult {
	return u.a.applyAllows(workload, &tok, endpoints)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// reconcileLocked records a pending switch: it re-reads the kernel against the
// pending receipt first, and only a verified readback is written. It reports
// pending=true when the switch is still unrecorded afterwards. The caller
// holds a.mu.
func (a *Armer) reconcileLocked(workload string) (res cagedns.ApplyResult, stillPending bool) {
	p := a.pending[workload]
	if p == nil {
		return cagedns.ApplyResult{}, false
	}
	if err := a.Guard.VerifyWorkloadPolicy(p.receipt); err != nil {
		// Neither receipt is known to match the kernel. Do not write anything.
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnknown, Err: fmt.Errorf("kernel readback of the unrecorded switch failed: %w", err)}, true
	}
	rec, err := a.load(workload)
	if err != nil {
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnknown, Err: err}, true
	}
	rec.Receipt, rec.Entries = p.receipt, p.receipt.AllowedEntries
	if err := a.saveRetry(rec); err != nil {
		p.saveErr = err.Error()
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnrecorded, Generation: p.receipt.Generation, Err: err}, true
	}
	delete(a.pending, workload)
	slog.Info("cage: unrecorded allow-set switch reconciled from kernel readback", "workload", workload, "generation", rec.Receipt.Generation)
	return cagedns.ApplyResult{Outcome: cagedns.OutcomeApplied, Generation: rec.Receipt.Generation}, false
}

func (a *Armer) saveRetry(rec Record) error {
	var err error
	for i := 0; i < 3; i++ {
		if err = a.save(rec); err == nil {
			return nil
		}
	}
	return err
}

func sortedCopy(eps []egressguard.Endpoint) []egressguard.Endpoint {
	out := append([]egressguard.Endpoint(nil), eps...)
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].IP.Compare(out[j].IP); c != 0 {
			return c < 0
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func sameEndpoints(a, b []egressguard.Endpoint) bool {
	a, b = sortedCopy(a), sortedCopy(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (a *Armer) applyAllows(workload string, tok *cagedns.Token, endpoints []egressguard.Endpoint) cagedns.ApplyResult {
	notApplied := func(format string, args ...any) cagedns.ApplyResult {
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeNotApplied, Err: fmt.Errorf(format, args...)}
	}
	if a == nil || a.Guard == nil {
		return notApplied("cage enforcement is unavailable; the allow set was not changed")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	replacer, ok := a.Guard.(AllowReplacer)
	if !ok {
		return notApplied("the egress guard cannot replace an allow set; the allow set was not changed")
	}
	// A switch whose receipt write failed is reconciled from kernel readback
	// BEFORE anything else: a retry on top of an unrecorded switch would stack
	// a second unrecorded switch on a receipt that already disagrees.
	if res, pending := a.reconcileLocked(workload); pending {
		return res
	}
	// Only an armed cage that matches the kernel can be updated: replacing the
	// set of a cage whose state is in doubt would hide the doubt.
	if st := a.verify(workload); st.State != StateArmed {
		return notApplied("workload %q is not armed and verified (%s %s); the allow set was not changed", workload, st.State, st.Reason)
	}
	rec, err := a.load(workload)
	if err != nil {
		return notApplied("%v", err)
	}
	// Revision check (review finding 13): the result was resolved under tok. A
	// changed policy, binding (slice) or generation means it describes a cage
	// that no longer exists in that form; the current receipt stays authoritative.
	if tok != nil {
		var why string
		switch {
		case tok.PolicyHash != rec.PolicyHash:
			why = fmt.Sprintf("policy changed while resolving (resolved under %.12s, current %.12s)", tok.PolicyHash, rec.PolicyHash)
		case tok.Binding != rec.SliceID:
			why = fmt.Sprintf("cage binding changed while resolving (slice %d, now %d)", tok.Binding, rec.SliceID)
		case tok.Generation != rec.Receipt.Generation:
			why = fmt.Sprintf("allow-set generation changed while resolving (%d, now %d)", tok.Generation, rec.Receipt.Generation)
		}
		if why != "" {
			a.discards++
			return cagedns.ApplyResult{Outcome: cagedns.OutcomeDiscarded, Generation: rec.Receipt.Generation, Err: errors.New(why)}
		}
	}
	// Unchanged: the kernel readback already equals the wanted set.
	if reader, ok := a.Guard.(AllowReader); ok {
		if cur, err := reader.ReadWorkloadAllows(rec.Receipt); err == nil && sameEndpoints(cur, endpoints) {
			return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnchanged, Generation: rec.Receipt.Generation}
		}
	}
	next, err := replacer.ReplaceWorkloadAllows(rec.Receipt, endpoints)
	if err != nil {
		// The kernel documents "old set stays in force"; do not take its word for
		// it: read the old receipt back.
		if verr := a.Guard.VerifyWorkloadPolicy(rec.Receipt); verr != nil {
			return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnknown, Err: fmt.Errorf("replace allow set of %q: %v; the kernel readback then failed too: %w", workload, err, verr)}
		}
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeNotApplied, Generation: rec.Receipt.Generation, Err: fmt.Errorf("replace allow set of %q: %w", workload, err)}
	}
	// The kernel is on the new set. Record it; a transient write failure is
	// retried, because an unrecorded switch makes the receipt stale (the start
	// gate then refuses the workload: fail closed, never open).
	rec.Receipt, rec.Entries = next, next.AllowedEntries
	if err := a.saveRetry(rec); err != nil {
		if a.pending == nil {
			a.pending = map[string]*pendingApply{}
		}
		a.pending[workload] = &pendingApply{receipt: next, saveErr: err.Error()}
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnrecorded, Generation: next.Generation,
			Err: fmt.Errorf("the kernel now enforces the new allow set (generation %d) but the receipt could not be written (%v): the receipt is stale and `cage verify %s` fails until it is reconciled from kernel readback (next update) or the cage is removed and re-armed", next.Generation, err, workload)}
	}
	if verr := a.Guard.VerifyWorkloadPolicy(next); verr != nil {
		return cagedns.ApplyResult{Outcome: cagedns.OutcomeUnknown, Generation: next.Generation, Err: fmt.Errorf("allow set replaced and recorded but the kernel readback failed: %w", verr)}
	}
	return cagedns.ApplyResult{Outcome: cagedns.OutcomeApplied, Generation: next.Generation}
}
