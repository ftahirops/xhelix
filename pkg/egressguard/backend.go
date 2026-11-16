package egressguard

import (
	"errors"
	"fmt"
	"time"
)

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
