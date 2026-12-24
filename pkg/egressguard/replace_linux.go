//go:build linux

package egressguard

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/cilium/ebpf"
)

// replaceDrain is how long the superseded generation's tuples stay in the map
// after the switch. A program that read the old policy row just before the
// switch may still be looking up an old tuple; deleting it would deny a
// destination that is in both sets for that one in-flight decision. Tests set
// it to zero. The backend lock is held across it (other egress mutations wait).
var replaceDrain = 200 * time.Millisecond

// ReplaceDefaultDenyAllows swaps the exact allow set of an ARMED cage for a new
// one without a moment of allow-all and without denying a destination that is
// in both sets:
//
//  1. verify the receipt against the kernel (generation, tuples, hooks);
//  2. stage the complete new generation (distinct map keys, so nothing the
//     programs read for the current generation changes) and read every tuple
//     back;
//  3. flip the single policy row to the new generation (one map update);
//  4. re-verify hook ownership; if that fails, flip back to the old generation,
//     which is still fully present;
//  5. after a drain delay, delete the superseded tuples.
//
// Any failure before step 3 deletes the staged tuples and leaves the old set in
// force. A failure after step 3 flips back. Cleanup failure after a successful
// switch is not a failure of the switch: the leftovers are unreachable, are
// ignored by verification and are pruned by the next replace or reconcile.
// The cgroup may be populated (the workload is running).
func (e *ebpfBackend) ReplaceDefaultDenyAllows(old WorkloadPolicyReceipt, allowed []Endpoint) (DefaultDenyPolicyReceipt, error) {
	var out DefaultDenyPolicyReceipt
	if e.mode != ModeEnforce {
		return out, ErrEnforcementBackendUnavailable
	}
	if !old.Verified() {
		return out, errors.New("egressguard: valid workload policy receipt required")
	}
	if len(allowed) > egressPerPolicyLimit {
		return out, errors.New("egressguard: oversized default-deny allowlist")
	}
	cgroupID := old.CGroupID
	keys := make([][48]byte, 0, len(allowed))
	seen := make(map[[48]byte]struct{}, len(allowed))
	for _, endpoint := range allowed {
		key, err := encodeEndpointKey(cgroupID, endpoint)
		if err != nil {
			return out, err
		}
		if _, dup := seen[key]; dup {
			return out, errors.New("egressguard: duplicate endpoint in default-deny allowlist")
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return string(keys[i][:]) < string(keys[j][:]) })

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return out, err
	}
	// Step 1: the old set must really be what the receipt says.
	if err := e.verifyWorkloadReceiptLocked(old); err != nil {
		return out, fmt.Errorf("egressguard: cannot replace an allow set that does not verify: %w", err)
	}
	// Unreachable leftovers of an earlier failed replacement are removed first
	// so they cannot collide with the new generation's keys or its capacity.
	if err := e.pruneOtherGenerationsLocked(cgroupID, old.Generation); err != nil {
		return out, fmt.Errorf("egressguard: prune stale staged generation: %w", err)
	}
	if len(e.allowKeys)+len(keys) > egressAllowLimit {
		return out, errors.New("egressguard: default-deny allow map capacity exhausted")
	}
	now, err := monotonicNanos()
	if err != nil {
		return out, err
	}
	gen := now
	if gen <= old.Generation {
		gen = old.Generation + 1
	}
	if uint32(gen) == uint32(old.Generation) { // the key tail must tell the two apart
		gen++
	}
	oldState := e.policyState[cgroupID]

	// Step 2: stage. A staged tuple is unreachable until the policy row moves.
	var staged [][48]byte
	discard := func() error {
		var first error
		for _, key := range staged {
			if err := e.allows.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && first == nil {
				first = err
			}
			delete(e.allowKeys, key)
		}
		return first
	}
	fail := func(cause error) (DefaultDenyPolicyReceipt, error) {
		if derr := discard(); derr != nil {
			return DefaultDenyPolicyReceipt{}, fmt.Errorf("%w (the old allow set is still in force; staged tuples could not be removed: %v)", cause, derr)
		}
		return DefaultDenyPolicyReceipt{}, fmt.Errorf("%w (the old allow set is still in force)", cause)
	}
	for _, base := range keys {
		key := allowKeyFor(base, gen)
		if err := e.allows.Put(key, egressAllowValue{Generation: gen}); err != nil {
			return fail(fmt.Errorf("egressguard: stage allow tuple: %w", err))
		}
		staged = append(staged, key)
		e.allowKeys[key] = gen
		var observed egressAllowValue
		if err := e.allows.Lookup(key, &observed); err != nil || observed.Generation != gen {
			if err == nil {
				err = errors.New("generation mismatch")
			}
			return fail(fmt.Errorf("egressguard: verify staged allow tuple: %w", err))
		}
	}
	count, digest, err := e.activeAllowSetLocked(cgroupID, gen)
	if err != nil || count != len(keys) || digest != allowSetDigest(keys) {
		if err == nil {
			err = errors.New("staged set differs from the requested set")
		}
		return fail(fmt.Errorf("egressguard: staged generation readback: %w", err))
	}

	// Step 3: the switch.
	active := egressPolicyState{Generation: gen, State: egressPolicyActive}
	putErr := e.policies.Put(cgroupID, active)
	var after egressPolicyState
	if lerr := e.policies.Lookup(cgroupID, &after); lerr != nil {
		return fail(fmt.Errorf("egressguard: read policy row after switch: %w", lerr))
	}
	if after == oldState {
		if putErr == nil {
			putErr = errors.New("policy row unchanged")
		}
		return fail(fmt.Errorf("egressguard: switch allow generation: %w", putErr))
	}
	if after != active {
		// Neither the old nor the new row: restore the old one (the old tuples are intact).
		if rerr := e.policies.Put(cgroupID, oldState); rerr != nil {
			return DefaultDenyPolicyReceipt{}, fmt.Errorf("egressguard: policy row is in an unexpected state and could not be restored: %v", rerr)
		}
		return fail(errors.New("egressguard: policy row differs from the requested switch"))
	}
	e.policyState[cgroupID] = active

	// Step 4: hook ownership must still be exactly what the receipt records.
	expected, eerr := e.expectedProgramIDsForCgroupLocked(cgroupID)
	var observed [HookCount]uint32
	if eerr == nil {
		observed, eerr = e.observeHookProgramIDsLocked(cgroupID)
	}
	if eerr == nil && (!nonzeroProgramIDs(expected) || expected != observed || expected != old.ExpectedProgramIDs) {
		eerr = errors.New("egressguard: hook ownership changed during replacement")
	}
	if eerr != nil {
		if rerr := e.policies.Put(cgroupID, oldState); rerr != nil {
			return DefaultDenyPolicyReceipt{}, fmt.Errorf("%w; and the old generation could not be restored: %v (the new complete set is in force)", eerr, rerr)
		}
		e.policyState[cgroupID] = oldState
		return fail(eerr)
	}

	// Step 5: drain, then drop the superseded tuples. Best effort by design.
	if replaceDrain > 0 {
		time.Sleep(replaceDrain)
	}
	_ = e.pruneOtherGenerationsLocked(cgroupID, gen)

	out = DefaultDenyPolicyReceipt{CGroupID: cgroupID, Generation: gen, AllowedEntries: len(keys), AllowSetDigest: allowSetDigest(keys),
		PolicyActive: true, ExpectedProgramIDs: expected, ObservedProgramIDs: observed}
	if !out.Verified() {
		return DefaultDenyPolicyReceipt{}, errors.New("egressguard: replacement receipt failed validation (the new complete set is in force)")
	}
	return out, nil
}
