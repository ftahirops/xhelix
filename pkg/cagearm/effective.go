package cagearm

import (
	"fmt"
	"time"
)

// EffectiveEntry is one egress tuple the kernel enforces.
type EffectiveEntry struct {
	IP    string `json:"ip"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"`
}

// EffectiveView is the VERIFIED answer to "what does this cage allow right
// now" (review finding 16). Unlike EgressAllowed (allowed.go: an advisory,
// 15-second cache of the signed policy's static tuples, good enough for pivot
// warnings and nothing more), every field here comes from the receipt that was
// just verified against the kernel, and Entries from a fresh kernel readback.
// Verified is true only when the receipt, the kernel generation and the entry
// readback agree; otherwise Reason says why and Entries is empty: an operator
// explanation or an enforcement claim must not be made from an unverified view.
type EffectiveView struct {
	Workload string `json:"workload"`
	Verified bool   `json:"verified"`
	State    State  `json:"state"`
	Reason   string `json:"reason,omitempty"`

	PolicyHash     string    `json:"policy_hash,omitempty"`
	PolicyVersion  int       `json:"policy_version,omitempty"`
	Generation     uint64    `json:"generation,omitempty"`
	AllowSetDigest string    `json:"allow_set_digest,omitempty"`
	EntryCount     int       `json:"entry_count"`
	VerifiedAt     time.Time `json:"verified_at"`
	// Source is "kernel_readback" when Entries were listed from the kernel maps.
	Source  string           `json:"source,omitempty"`
	Entries []EffectiveEntry `json:"entries"`

	// PendingUnrecorded: the kernel enforces a set the receipt does not name yet
	// (a receipt write failed after a successful switch). Then Verified is false.
	PendingUnrecorded bool `json:"pending_unrecorded"`
	// DiscardedApplies counts DNS results discarded because the policy, binding
	// or generation changed while they were being resolved.
	DiscardedApplies int `json:"discarded_applies"`
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return fmt.Sprintf("proto-%d", p)
}

// EffectiveAllows returns the verified effective allow set of the workload's
// cage. It reconciles an unrecorded switch first, then verifies the cage and
// reads the entries back from the kernel.
func (a *Armer) EffectiveAllows(name string) EffectiveView {
	v := EffectiveView{Workload: name, State: StateUnarmed, Entries: []EffectiveEntry{}}
	a.mu.Lock()
	defer a.mu.Unlock()
	v.VerifiedAt = a.now()
	v.DiscardedApplies = a.discards
	if a.Guard == nil {
		v.Reason = "cage enforcement is unavailable"
		return v
	}
	if _, pending := a.reconcileLocked(name); pending {
		v.State, v.PendingUnrecorded = StateBroken, true
		v.Reason = "the kernel enforces an allow-set switch that the receipt does not record yet; it could not be reconciled"
		return v
	}
	st := a.verify(name)
	v.State, v.Reason = st.State, st.Reason
	if st.State != StateArmed {
		return v
	}
	rec, err := a.load(name)
	if err != nil {
		v.State, v.Reason = StateBroken, err.Error()
		return v
	}
	v.PolicyHash, v.PolicyVersion = rec.PolicyHash, rec.PolicyVersion
	v.Generation, v.AllowSetDigest, v.EntryCount = rec.Receipt.Generation, rec.Receipt.AllowSetDigest, rec.Receipt.AllowedEntries
	reader, ok := a.Guard.(AllowReader)
	if !ok {
		v.Reason = "the egress guard cannot list the enforced tuples: the receipt verified (generation and count) but the entries are not available"
		return v
	}
	eps, err := reader.ReadWorkloadAllows(rec.Receipt)
	if err != nil {
		v.Reason = "kernel readback of the entries failed: " + err.Error()
		return v
	}
	if len(eps) != rec.Receipt.AllowedEntries {
		v.Reason = fmt.Sprintf("kernel readback lists %d entries, the receipt records %d", len(eps), rec.Receipt.AllowedEntries)
		return v
	}
	for _, e := range sortedCopy(eps) {
		v.Entries = append(v.Entries, EffectiveEntry{IP: e.IP.String(), Port: e.Port, Proto: protoName(e.Protocol)})
	}
	v.Verified, v.Source = true, "kernel_readback"
	return v
}

// RawAllows lists the tuples the kernel holds for the workload's receipt
// generation without verifying the receipt against them. It is for naming the
// entries of a cage that does not verify (`cage verify --deep`); the result is
// never a verified view.
func (a *Armer) RawAllows(name string) ([]EffectiveEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	reader, ok := a.Guard.(AllowRawReader)
	if !ok {
		return nil, fmt.Errorf("the egress guard cannot list unverified kernel tuples")
	}
	rec, err := a.load(name)
	if err != nil {
		return nil, err
	}
	eps, err := reader.ReadWorkloadAllowsRaw(rec.Receipt)
	if err != nil {
		return nil, err
	}
	out := make([]EffectiveEntry, 0, len(eps))
	for _, e := range sortedCopy(eps) {
		out = append(out, EffectiveEntry{IP: e.IP.String(), Port: e.Port, Proto: protoName(e.Protocol)})
	}
	return out, nil
}
