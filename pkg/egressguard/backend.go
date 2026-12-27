package egressguard

import (
	"errors"
	"fmt"
	"time"
)

var ErrKernelReadbackUnavailable = errors.New("egressguard: independent kernel-state readback unavailable")

// Backend is the kernel enforcement plane abstraction.
//
// Implementations:
//
//	*nftBackend  — legacy host-wide destination set; observe/shadow only
//	*ebpfBackend — cilium/ebpf cgroup_skb hook (kernel ≥ 5.15 + CAP_BPF)
//	*observeBackend — no-op (degradation mode)
//
// Push() installs a deny rule for (cgroupID, destination) with the
// given TTL. The backend is free to ignore lineageID if it doesn't
// support per-cgroup granularity (nftables can; observe cannot).
type Backend interface {
	Name() string
	Available() error
	Push(cgroupID uint64, dest Endpoint, ttl time.Duration) error
	Remove(cgroupID uint64, dest Endpoint) error
	Mode() Mode
	SetMode(Mode)
}

// ReconcileBackend rebuilds and verifies persisted enforcement custody before
// the daemon reports an enforcing backend ready.
type ReconcileBackend interface {
	Reconcile() error
}

// ReadbackStatus describes state observed independently after backend
// submission. A successful map update or syscall is only submission evidence;
// it is never an Installed/Removed readback by itself.
type ReadbackStatus uint8

const (
	ReadbackNotPerformed ReadbackStatus = iota
	ReadbackInstalled
	ReadbackRemoved
	ReadbackUnavailable
	ReadbackFailed
)

// KernelReadback contains exact map and effective-hook observations. Program
// IDs use connect4, connect6, sendmsg4, sendmsg6, cgroup_skb/egress order.
type KernelReadback struct {
	Status                ReadbackStatus
	Key                   [48]byte
	EntryPresent          bool
	ExpectedExpiryNS      uint64
	ObservedExpiryNS      uint64
	ExpiryMatches         bool
	EntryUnexpired        bool
	HooksExpectedAttached bool
	ExpectedProgramIDs    [HookCount]uint32
	ObservedProgramIDs    [HookCount]uint32
	HookOwnershipMatches  bool
}

func (r KernelReadback) Verified() bool {
	switch r.Status {
	case ReadbackInstalled:
		return r.EntryPresent && r.ExpiryMatches && r.EntryUnexpired && r.HooksExpectedAttached &&
			r.HookOwnershipMatches && nonzeroProgramIDs(r.ExpectedProgramIDs) && r.ExpectedProgramIDs == r.ObservedProgramIDs
	case ReadbackRemoved:
		if r.EntryPresent || !r.HookOwnershipMatches {
			return false
		}
		if r.HooksExpectedAttached {
			return nonzeroProgramIDs(r.ExpectedProgramIDs) && r.ExpectedProgramIDs == r.ObservedProgramIDs
		}
		return r.ObservedProgramIDs == [HookCount]uint32{}
	default:
		return false
	}
}

// MutationReport keeps the backend write result separate from kernel
// readback. Submitted=true does not mean Verified(); callers must inspect
// Readback.Status or Readback.Verified().
type MutationReport struct {
	Submitted bool
	Readback  KernelReadback
}

// ReadbackBackend exposes independent kernel-state inspection around a
// mutation. Implementations that cannot provide it must not claim verification.
type ReadbackBackend interface {
	PushWithReadback(cgroupID uint64, dest Endpoint, ttl time.Duration) (MutationReport, error)
	RemoveWithReadback(cgroupID uint64, dest Endpoint) (MutationReport, error)
	VerifyInstalled(cgroupID uint64, dest Endpoint) (KernelReadback, error)
	VerifyRemoved(cgroupID uint64, dest Endpoint) (KernelReadback, error)
}

// DefaultDenyPolicyReceipt describes a pre-armed exact-tuple allowlist. The
// BPF hooks must be attached and the complete generation must be read back
// before this receipt can report Verified. It is intentionally distinct from
// a post-event deny mutation receipt.
type DefaultDenyPolicyReceipt struct {
	CGroupID           uint64
	Generation         uint64
	AllowedEntries     int
	AllowSetDigest     string
	PolicyActive       bool
	ExpectedProgramIDs [HookCount]uint32
	ObservedProgramIDs [HookCount]uint32
}

// WorkloadPolicyReceipt binds a kernel-verified default-deny generation to the
// signed policy, independently approved role floor, executable identity and
// exclusive cgroup reservation selected by the caller.
type WorkloadPolicyReceipt struct {
	Binary             string    `json:"binary"`
	PolicySHA256       string    `json:"policy_sha256"`
	FloorDigest        string    `json:"floor_digest"`
	CGroupID           uint64    `json:"cgroup_id"`
	Generation         uint64    `json:"generation"`
	AllowedEntries     int       `json:"allowed_entries"`
	// AllowSetDigest binds the receipt to the exact tuple set, not only its
	// size. Empty in receipts written before it existed: those verify by count.
	AllowSetDigest string `json:"allow_set_digest,omitempty"`
	// Inbound is the kernel-enforced bind() policy of the cage; nil when the
	// cage enforces none (receipts written before it existed). See inbound.go.
	Inbound *InboundReceipt `json:"inbound,omitempty"`
	ExpectedProgramIDs [HookCount]uint32 `json:"expected_program_ids"`
	ObservedProgramIDs [HookCount]uint32 `json:"observed_program_ids"`
}

// Verified requires the exact effective hook set and complete identity binding.
// The hashes are lowercase SHA-256 hex without a prefix.
func (r WorkloadPolicyReceipt) Verified() bool {
	return r.Binary != "" && len(r.Binary) <= 4096 && validLowerSHA256(r.PolicySHA256) && validLowerSHA256(r.FloorDigest) &&
		r.CGroupID != 0 && r.Generation != 0 && r.AllowedEntries >= 0 && nonzeroProgramIDs(r.ExpectedProgramIDs) &&
		r.ExpectedProgramIDs == r.ObservedProgramIDs && (r.AllowSetDigest == "" || validLowerSHA256(r.AllowSetDigest)) &&
		(r.Inbound == nil || r.Inbound.Valid())
}

func validLowerSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r DefaultDenyPolicyReceipt) Verified() bool {
	if r.CGroupID == 0 || r.Generation == 0 || !r.PolicyActive || r.AllowedEntries < 0 {
		return false
	}
	return nonzeroProgramIDs(r.ExpectedProgramIDs) && r.ExpectedProgramIDs == r.ObservedProgramIDs
}

// DefaultDenyPolicyBackend is an optional pre-start policy API implemented
// only by a backend that can scope and independently verify kernel hooks.
// Callers must keep the target cgroup reserved and must not expose the
// workload until InstallDefaultDenyPolicy returns a verified receipt.
type DefaultDenyPolicyBackend interface {
	InstallDefaultDenyPolicy(cgroupID uint64, allowed []Endpoint) (DefaultDenyPolicyReceipt, error)
	RemoveDefaultDenyPolicy(cgroupID uint64) error
}

// ReceiptAwareDefaultDenyPolicyBackend verifies the active kernel generation
// against the exact previously issued workload receipt before removal.
type ReceiptAwareDefaultDenyPolicyBackend interface {
	RemoveDefaultDenyPolicyWithReceipt(WorkloadPolicyReceipt) error
}

// WorkloadPolicyVerificationBackend performs a fresh kernel readback of a
// workload-policy receipt before an idempotent prepare can return success.
type WorkloadPolicyVerificationBackend interface {
	VerifyWorkloadPolicyReceipt(WorkloadPolicyReceipt) error
}

// AllowReadBackend reads the ACTIVE allow tuples of an armed cage back from the
// kernel maps, after verifying the receipt against them (generation, count,
// digest, hooks). It is the readback behind the operator's "what is enforced"
// view.
type AllowReadBackend interface {
	ReadWorkloadAllows(WorkloadPolicyReceipt) ([]Endpoint, error)
}

// AllowRawReadBackend lists the allow tuples the kernel holds for the receipt's
// cgroup and generation WITHOUT checking the receipt's count, digest or hooks.
// It exists only so `xhelixctl cage verify --deep` can NAME the entries of a
// cage that no longer verifies; nothing may treat its answer as verified.
type AllowRawReadBackend interface {
	ReadWorkloadAllowsRaw(WorkloadPolicyReceipt) ([]Endpoint, error)
}

// AllowReplaceBackend swaps the allow set of an armed cage atomically (see
// ebpfBackend.ReplaceDefaultDenyAllows).
type AllowReplaceBackend interface {
	ReplaceDefaultDenyAllows(WorkloadPolicyReceipt, []Endpoint) (DefaultDenyPolicyReceipt, error)
}

// InstallDefaultDenyPolicy refuses to translate policy installation into a
// reactive deny or observe-only success when the selected backend lacks the
// required scoped kernel capability.
func InstallDefaultDenyPolicy(backend Backend, cgroupID uint64, allowed []Endpoint) (DefaultDenyPolicyReceipt, error) {
	installer, ok := backend.(DefaultDenyPolicyBackend)
	if !ok || backend == nil {
		return DefaultDenyPolicyReceipt{}, ErrEnforcementBackendUnavailable
	}
	receipt, err := installer.InstallDefaultDenyPolicy(cgroupID, allowed)
	if err != nil {
		return receipt, err
	}
	if !receipt.Verified() || receipt.CGroupID != cgroupID {
		return receipt, errors.New("egressguard: default-deny install lacks matching verified receipt")
	}
	return receipt, nil
}

type mapEntryObservation struct {
	present bool
	key     [48]byte
	expires uint64
}

func verifyInstalledReadback(key [48]byte, expiry, now uint64, entry mapEntryObservation, expectedHooks, observedHooks [HookCount]uint32) KernelReadback {
	r := KernelReadback{
		Status:                ReadbackFailed,
		Key:                   key,
		EntryPresent:          entry.present && entry.key == key,
		ExpectedExpiryNS:      expiry,
		ObservedExpiryNS:      entry.expires,
		ExpiryMatches:         entry.present && entry.key == key && entry.expires == expiry,
		EntryUnexpired:        entry.present && entry.key == key && entry.expires > now,
		HooksExpectedAttached: true,
		ExpectedProgramIDs:    expectedHooks,
		ObservedProgramIDs:    observedHooks,
	}
	r.HookOwnershipMatches = nonzeroProgramIDs(expectedHooks) && expectedHooks == observedHooks
	if r.EntryPresent && r.ExpiryMatches && r.EntryUnexpired && r.HookOwnershipMatches {
		r.Status = ReadbackInstalled
	}
	return r
}

func verifyRemovedReadback(key [48]byte, entry mapEntryObservation, hooksExpectedAttached bool, expectedHooks, observedHooks [HookCount]uint32) KernelReadback {
	r := KernelReadback{
		Status:                ReadbackFailed,
		Key:                   key,
		EntryPresent:          entry.present,
		HooksExpectedAttached: hooksExpectedAttached,
		ExpectedProgramIDs:    expectedHooks,
		ObservedProgramIDs:    observedHooks,
	}
	if hooksExpectedAttached {
		r.HookOwnershipMatches = nonzeroProgramIDs(expectedHooks) && expectedHooks == observedHooks
	} else {
		r.HookOwnershipMatches = observedHooks == [HookCount]uint32{}
	}
	if !entry.present && r.HookOwnershipMatches {
		r.Status = ReadbackRemoved
	}
	return r
}

// HookCount is the number of cgroup programs a default-deny cage owns:
// connect4/6, sendmsg4/6, cgroup_skb egress and the sockops inbound marker.
// Receipts carry exactly one program ID per hook.
const HookCount = 6

func nonzeroProgramIDs(ids [HookCount]uint32) bool {
	for _, id := range ids {
		if id == 0 {
			return false
		}
	}
	return true
}

// SelectBackend picks the highest-fidelity available backend.
//
// Order:
//  1. eBPF cgroup/connect — preferred
//  2. nftables — observe/shadow only; it cannot enforce per-cgroup scope
//  3. observe-only — explicit enforcement degradation
//
// Returns the chosen backend + the chosen name for logging. Never
// returns a nil backend.
func SelectBackend(mode Mode) (Backend, string) { return SelectBackendWithDedicatedRoot(mode, "") }

// SelectBackendWithDedicatedRoot enables scoped BPF only when the operator
// explicitly supplies a cgroup subtree dedicated to Xhelix connect policy.
func SelectBackendWithDedicatedRoot(mode Mode, dedicatedRoot string) (Backend, string) {
	candidates := []Backend{
		newEBPFBackendForRoot(mode, dedicatedRoot),
		newNFTBackend(mode),
		newObserveBackend(mode),
	}
	for _, c := range candidates {
		if err := c.Available(); err == nil {
			return c, c.Name()
		}
	}
	// observeBackend never returns error from Available, so the loop
	// always picks at least it. This branch is unreachable but kept
	// for safety.
	o := newObserveBackend(mode)
	return o, o.Name()
}

// ─────────────────────────────────────────────────────────────────
// observe-only backend (no-op; never fails Available)
// ─────────────────────────────────────────────────────────────────

type observeBackend struct {
	mode Mode
}

func newObserveBackend(mode Mode) *observeBackend {
	return &observeBackend{mode: mode}
}

func (o *observeBackend) Name() string     { return "observe" }
func (o *observeBackend) Available() error { return nil }
func (o *observeBackend) Mode() Mode       { return o.mode }
func (o *observeBackend) SetMode(m Mode)   { o.mode = m }

func (o *observeBackend) Push(cgroup uint64, dest Endpoint, ttl time.Duration) error {
	if o.mode == ModeEnforce {
		return ErrEnforcementBackendUnavailable
	}
	return nil
}

func (o *observeBackend) Remove(cgroup uint64, dest Endpoint) error {
	return nil
}

// eBPF backend implementation is in ebpf_loader_linux.go.

// ErrEnforcementBackendUnavailable means no selected backend can safely
// enforce the requested application/cgroup-scoped deny. Callers must surface
// this as an unverified/failed action, never as a successful block.
var ErrEnforcementBackendUnavailable = errors.New("egressguard: scoped enforcement backend unavailable")

// ErrNFTScopedCgroupUnsupported prevents the legacy host-wide nftables set
// from being mistaken for application-scoped enforcement.
var ErrNFTScopedCgroupUnsupported = errors.New("egressguard: nftables fallback cannot enforce cgroup-scoped denies")

// ─────────────────────────────────────────────────────────────────
// legacy nftables backend (observe/shadow only)
// ─────────────────────────────────────────────────────────────────
//
// The old host-wide destination rule writer has been removed. A scoped BPF
// backend must exist before this guard can enforce in kernel.

type nftBackend struct {
	mode Mode
}

func newNFTBackend(mode Mode) *nftBackend {
	return &nftBackend{mode: mode}
}

func (n *nftBackend) Name() string   { return "nftables" }
func (n *nftBackend) Mode() Mode     { return n.mode }
func (n *nftBackend) SetMode(m Mode) { n.mode = m }

// Available allows the legacy nft backend only for observation/shadow mode.
// It refuses enforcement because its destination-only set cannot express the
// cgroup-scoped operation required by this interface.
func (n *nftBackend) Available() error {
	if n.mode == ModeEnforce {
		return ErrNFTScopedCgroupUnsupported
	}
	if !nftBinaryAvailable() {
		return errors.New("egressguard nftables: nft binary not on PATH")
	}
	return nil
}

func (n *nftBackend) Push(cgroup uint64, _ Endpoint, _ time.Duration) error {
	if n.mode == ModeObserve || n.mode == ModeShadow {
		// Don't touch kernel state in shadow mode; caller logs.
		return nil
	}
	if cgroup == 0 {
		return fmt.Errorf("egressguard nft: %w: cgroup identity is missing", ErrNFTScopedCgroupUnsupported)
	}
	return ErrNFTScopedCgroupUnsupported
}

func (n *nftBackend) Remove(_ uint64, _ Endpoint) error {
	if n.mode == ModeObserve || n.mode == ModeShadow {
		return nil
	}
	return ErrNFTScopedCgroupUnsupported
}
