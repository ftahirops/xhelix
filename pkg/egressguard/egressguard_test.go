package egressguard

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestDecision_StringValues(t *testing.T) {
	cases := map[Decision]string{
		EgressAllow:  "allow",
		EgressVerify: "verify",
		EgressDeny:   "deny",
	}
	for d, want := range cases {
		if got := d.String(); got != want {
			t.Errorf("Decision(%d).String()=%q, want %q", d, got, want)
		}
	}
}

func TestMode_StringValues(t *testing.T) {
	cases := map[Mode]string{
		ModeObserve: "observe",
		ModeShadow:  "shadow",
		ModeEnforce: "enforce",
	}
	for m, want := range cases {
		if got := m.String(); got != want {
			t.Errorf("Mode(%d).String()=%q, want %q", m, got, want)
		}
	}
}

func TestDefaultDenyPolicyReceiptRequiresActiveExactHookReadback(t *testing.T) {
	var ids [5]uint32
	for i := range ids {
		ids[i] = uint32(i + 10)
	}
	receipt := DefaultDenyPolicyReceipt{CGroupID: 7, Generation: 9, AllowedEntries: 2, PolicyActive: true, ExpectedProgramIDs: ids, ObservedProgramIDs: ids}
	if !receipt.Verified() {
		t.Fatal("complete exact policy/hook readback was rejected")
	}
	for name, mutate := range map[string]func(*DefaultDenyPolicyReceipt){
		"no cgroup":        func(r *DefaultDenyPolicyReceipt) { r.CGroupID = 0 },
		"no generation":    func(r *DefaultDenyPolicyReceipt) { r.Generation = 0 },
		"closed policy":    func(r *DefaultDenyPolicyReceipt) { r.PolicyActive = false },
		"missing hook":     func(r *DefaultDenyPolicyReceipt) { r.ObservedProgramIDs[2] = 0 },
		"wrong hook owner": func(r *DefaultDenyPolicyReceipt) { r.ObservedProgramIDs[2]++ },
		"negative count":   func(r *DefaultDenyPolicyReceipt) { r.AllowedEntries = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := receipt
			mutate(&changed)
			if changed.Verified() {
				t.Fatal("invalid policy receipt was accepted")
			}
		})
	}
}

func TestDefaultDenyInstallRefusesBackendWithoutScopedPolicyAPI(t *testing.T) {
	backend := newObserveBackend(ModeObserve)
	if _, err := InstallDefaultDenyPolicy(backend, 42, nil); !errors.Is(err, ErrEnforcementBackendUnavailable) {
		t.Fatalf("observe backend must not claim a pre-armed policy: %v", err)
	}
}

type unverifiedDefaultDenyBackend struct{ *observeBackend }

func (b unverifiedDefaultDenyBackend) InstallDefaultDenyPolicy(uint64, []Endpoint) (DefaultDenyPolicyReceipt, error) {
	return DefaultDenyPolicyReceipt{CGroupID: 42, Generation: 7, PolicyActive: true, AllowedEntries: 0}, nil
}

func (unverifiedDefaultDenyBackend) RemoveDefaultDenyPolicy(uint64) error { return nil }

func TestDefaultDenyInstallRejectsBackendWithoutVerifiedReceipt(t *testing.T) {
	backend := unverifiedDefaultDenyBackend{observeBackend: newObserveBackend(ModeEnforce)}
	if _, err := InstallDefaultDenyPolicy(backend, 42, nil); err == nil {
		t.Fatal("caller accepted backend success without independent hook readback")
	}
}

// ─────────────────────────────────────────────────────────────────
// Observe backend
// ─────────────────────────────────────────────────────────────────

func TestObserveBackend_AlwaysAvailable(t *testing.T) {
	o := newObserveBackend(ModeObserve)
	if err := o.Available(); err != nil {
		t.Errorf("observe Available err = %v, want nil", err)
	}
	if o.Name() != "observe" {
		t.Errorf("observe Name = %q", o.Name())
	}
	ep := Endpoint{IP: netip.MustParseAddr("1.2.3.4"), Protocol: 6, Port: 80}
	if err := o.Push(0, ep, time.Minute); err != nil {
		t.Errorf("observe Push err = %v", err)
	}
	o.SetMode(ModeEnforce)
	if err := o.Push(10, ep, time.Minute); err == nil {
		t.Fatal("enforcing observe backend must report that no deny was applied")
	}
}

// ─────────────────────────────────────────────────────────────────
// eBPF backend (v0 scaffold)
// ─────────────────────────────────────────────────────────────────

func TestEBPFBackend_ShadowDoesNotLoadOrAttach(t *testing.T) {
	e := newEBPFBackend(ModeShadow)
	ep := Endpoint{IP: netip.MustParseAddr("1.2.3.4"), Protocol: 6, Port: 80}
	if err := e.Available(); err == nil {
		t.Error("v0 eBPF backend should report not-implemented")
	}
	if e.Name() != "ebpf-cgroup-connect" {
		t.Errorf("ebpf Name = %q", e.Name())
	}
	if err := e.Push(0, ep, time.Minute); err != nil {
		t.Errorf("shadow eBPF Push must be a no-op: %v", err)
	}
}

// ─────────────────────────────────────────────────────────────────
// nftables backend
// ─────────────────────────────────────────────────────────────────

func TestNFTBackend_AvailableTracksBinary(t *testing.T) {
	// Available depends on whether `nft` is on PATH. We don't assert
	// either branch — just that it doesn't panic.
	n := newNFTBackend(ModeShadow)
	_ = n.Available()
	if n.Name() != "nftables" {
		t.Errorf("nftables Name = %q", n.Name())
	}
}

func TestNFTBackend_ShadowModeDoesNotTouchKernel(t *testing.T) {
	// In shadow mode, Push is a no-op and must not error even if nft
	// isn't installed.
	n := newNFTBackend(ModeShadow)
	ep := Endpoint{IP: netip.MustParseAddr("192.0.2.5"), Protocol: 6, Port: 443}
	if err := n.Push(0, ep, time.Minute); err != nil {
		t.Errorf("shadow-mode Push should be no-op, got %v", err)
	}
	if err := n.Remove(0, ep); err != nil {
		t.Errorf("shadow-mode Remove should be no-op, got %v", err)
	}
}

func TestNFTBackend_RefusesHostWideEnforcement(t *testing.T) {
	n := newNFTBackend(ModeEnforce)
	if err := n.Available(); err == nil {
		t.Fatal("destination-only nft backend advertised scoped enforcement")
	}
	ep := Endpoint{IP: netip.MustParseAddr("203.0.113.5"), Protocol: 6, Port: 443}
	if err := n.Push(123, ep, time.Minute); err == nil {
		t.Fatal("destination-only nft backend installed a host-wide deny")
	}
	if err := n.Push(0, ep, time.Minute); err == nil {
		t.Fatal("nft backend accepted missing cgroup identity")
	}
	if err := n.Remove(123, ep); err == nil {
		t.Fatal("nft backend performed an unscoped remove")
	}
}

func TestNFTBackend_ObserveModeAlsoNoop(t *testing.T) {
	n := newNFTBackend(ModeObserve)
	if err := n.Push(0, Endpoint{IP: netip.MustParseAddr("192.0.2.5"), Protocol: 6, Port: 443}, time.Minute); err != nil {
		t.Errorf("observe-mode Push should be no-op, got %v", err)
	}
}

// ─────────────────────────────────────────────────────────────────
// SelectBackend — selector ordering
// ─────────────────────────────────────────────────────────────────

func TestSelectBackend_FallsThroughToObservable(t *testing.T) {
	// Without working eBPF (v0 always errors) AND without nft binary
	// (test environments may or may not have it), selection should at
	// minimum land on observe.
	b, name := SelectBackend(ModeShadow)
	if b == nil {
		t.Fatal("SelectBackend returned nil backend")
	}
	if name == "" {
		t.Fatal("SelectBackend returned empty name")
	}
	// The chosen backend MUST be one of the three known types.
	validNames := map[string]bool{
		"ebpf-cgroup-connect": true, // would never select today (v0)
		"nftables":            true, // if nft binary present
		"observe":             true, // final fallback
	}
	if !validNames[name] {
		t.Errorf("unknown backend name %q", name)
	}
}

func TestSelectBackend_OrdersEBPFFirstNftSecondObserveLast(t *testing.T) {
	// Document the selection order. v0 eBPF Available() always errors,
	// so a host with nft binary picks nftables; one without picks observe.
	b, name := SelectBackend(ModeShadow)
	// Skip eBPF — v0 never selects it.
	if name == "ebpf-cgroup-connect" {
		t.Error("v0 eBPF backend should NOT be selected (Available errors)")
	}
	// Mode is set correctly on the chosen backend.
	if b.Mode() != ModeShadow {
		t.Errorf("mode not propagated: got %s, want shadow", b.Mode())
	}
}

func TestSelectBackendEnforceDoesNotChooseGlobalNftFallback(t *testing.T) {
	backend, name := SelectBackend(ModeEnforce)
	if name != "observe" || backend.Name() != "observe" {
		t.Fatalf("enforce selected unsafe/non-scoped backend %q", name)
	}
}
