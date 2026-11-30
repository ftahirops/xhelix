package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/secrettaint"
)

type promotionProfileLookup struct{}

func (promotionProfileLookup) UpstreamHostsForRole(role string) []string {
	if role == "api-worker" {
		return []string{"api.example.test:443"}
	}
	return nil
}

type unavailablePromotionProfileLookup struct{ promotionProfileLookup }

func (unavailablePromotionProfileLookup) ScopedPeerAuthorizationAvailable() bool { return false }

func TestSecretTouchedNovelEgressPromotesAndDenies(t *testing.T) {
	store := secrettaint.NewStore(time.Hour)
	if !store.ObserveTouch(secrettaint.Touch{LineageID: 123, SecretClass: secrettaint.SecretAPIKey, At: time.Now()}) {
		t.Fatal("could not seed secret-tainted lineage")
	}
	backend, _ := egressguard.SelectBackend(egressguard.ModeShadow)
	guard := egressguard.NewGuard(backend, promotionProfileLookup{}, egressguard.ModeShadow)
	var alerts []model.Alert
	p := &Pipeline{
		EgressGuard: guard,
		SecretTaint: store,
		Emit:        func(alert model.Alert) { alerts = append(alerts, alert) },
	}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Time = time.Now().UTC()
	ev.CGroupID = 123
	ev.Tags["kind"] = "net_connect"
	ev.Tags["outbound"] = "true"
	ev.Tags["app_role"] = "api-worker"
	ev.Tags["dst_ip"] = "203.0.113.8"
	ev.Tags["dst_dns"] = "unlisted.example.test"
	ev.Tags["dst_port"] = "443"
	ev.Tags["protocol"] = "tcp"
	p.Handle(context.Background(), ev)

	if ev.Tags["secret_taint"] != "outbound_restricted" || ev.Tags["secret_taint_promotion"] != "secret_then_undeclared_peer" {
		t.Fatalf("novel tainted egress did not persist promotion on event: %v", ev.Tags)
	}
	if got := store.StateForLineage(123); got != secrettaint.TaintOutboundRestricted {
		t.Fatalf("taint store state=%s, want outbound_restricted", got)
	}
	if ev.Tags["egress_decision"] != "deny" {
		t.Fatalf("promoted egress was not denied by guard: %v", ev.Tags)
	}
	if ev.Tags["egress_enforcement_state"] != "shadow_only" {
		t.Fatalf("test unexpectedly claims active enforcement: %v", ev.Tags)
	}
	if len(alerts) != 1 || alerts[0].RuleID != "egressguard.shadow_deny" {
		t.Fatalf("expected visible shadow deny alert, got %+v", alerts)
	}
}

func TestSecretTouchedEgressWithMissingScopedAuthorizationDoesNotPromote(t *testing.T) {
	store := secrettaint.NewStore(time.Hour)
	store.ObserveTouch(secrettaint.Touch{LineageID: 124, SecretClass: secrettaint.SecretAPIKey, At: time.Now()})
	backend, _ := egressguard.SelectBackend(egressguard.ModeShadow)
	guard := egressguard.NewGuard(backend, unavailablePromotionProfileLookup{}, egressguard.ModeShadow)
	p := &Pipeline{EgressGuard: guard, SecretTaint: store}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Time = time.Now().UTC()
	ev.CGroupID = 124
	ev.Tags["kind"] = "net_connect"
	ev.Tags["app_role"] = "api-worker"
	ev.Tags["dst_ip"] = "203.0.113.8"
	ev.Tags["dst_dns"] = "unlisted.example.test"
	ev.Tags["dst_port"] = "443"
	ev.Tags["protocol"] = "tcp"
	p.Handle(context.Background(), ev)

	if ev.Tags["egress_decision"] != "verify" {
		t.Fatalf("missing scoped authorization should remain verify: %v", ev.Tags)
	}
	if ev.Tags["secret_taint_promotion"] != "" || store.StateForLineage(124) != secrettaint.TaintSecretTouched {
		t.Fatalf("uncertainty was incorrectly promoted as proven novel egress: tags=%v state=%s", ev.Tags, store.StateForLineage(124))
	}
}

type readbackTestBackend struct {
	mode egressguard.Mode
	bad  bool
}

func (b *readbackTestBackend) Name() string                                           { return "test-readback" }
func (b *readbackTestBackend) Available() error                                       { return nil }
func (b *readbackTestBackend) Mode() egressguard.Mode                                 { return b.mode }
func (b *readbackTestBackend) SetMode(m egressguard.Mode)                             { b.mode = m }
func (b *readbackTestBackend) Push(uint64, egressguard.Endpoint, time.Duration) error { return nil }
func (b *readbackTestBackend) Remove(uint64, egressguard.Endpoint) error              { return nil }
func (b *readbackTestBackend) pushReport() egressguard.MutationReport {
	if b.bad {
		return egressguard.MutationReport{Submitted: true, Readback: egressguard.KernelReadback{Status: egressguard.ReadbackInstalled}}
	}
	ids := [egressguard.HookCount]uint32{1, 2, 3, 4, 5, 6}
	return egressguard.MutationReport{Submitted: true, Readback: egressguard.KernelReadback{
		Status: egressguard.ReadbackInstalled, EntryPresent: true, ExpiryMatches: true, EntryUnexpired: true,
		HooksExpectedAttached: true, ExpectedProgramIDs: ids, ObservedProgramIDs: ids, HookOwnershipMatches: true,
	}}
}
func (b *readbackTestBackend) PushWithReadback(uint64, egressguard.Endpoint, time.Duration) (egressguard.MutationReport, error) {
	return b.pushReport(), nil
}
func (b *readbackTestBackend) RemoveWithReadback(uint64, egressguard.Endpoint) (egressguard.MutationReport, error) {
	return egressguard.MutationReport{Submitted: true, Readback: egressguard.KernelReadback{Status: egressguard.ReadbackRemoved, HookOwnershipMatches: true}}, nil
}
func (b *readbackTestBackend) VerifyInstalled(uint64, egressguard.Endpoint) (egressguard.KernelReadback, error) {
	return b.pushReport().Readback, nil
}
func (b *readbackTestBackend) VerifyRemoved(uint64, egressguard.Endpoint) (egressguard.KernelReadback, error) {
	return egressguard.KernelReadback{Status: egressguard.ReadbackRemoved, HookOwnershipMatches: true}, nil
}

func TestUnavailableScopedEgressBackendIsReportedAsFailed(t *testing.T) {
	backend, _ := egressguard.SelectBackend(egressguard.ModeEnforce)
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	var alerts []model.Alert
	p := &Pipeline{EgressGuard: guard, Emit: func(alert model.Alert) { alerts = append(alerts, alert) }}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Time = time.Now().UTC()
	ev.CGroupID = 123
	ev.Tags["kind"] = "net_connect"
	ev.Tags["app_role"] = "nginx-reverse-proxy"
	ev.Tags["dst_ip"] = "203.0.113.5"
	ev.Tags["dst_port"] = "443"
	p.Handle(context.Background(), ev)

	if ev.Tags["egress_decision"] != "deny" {
		t.Fatalf("expected policy decision to remain visible: %v", ev.Tags)
	}
	if ev.Tags["egress_enforcement_state"] != "failed" || ev.Tags["egress_enforcement_error"] == "" {
		t.Fatalf("unavailable enforcement was represented as success: %v", ev.Tags)
	}
	if len(alerts) != 1 || alerts[0].RuleID != "egressguard.enforcement_failed" {
		t.Fatalf("missing honest enforcement-failure alert: %+v", alerts)
	}
}

func TestScopedEgressReadbackIsSurfacedAsKernelStateVerified(t *testing.T) {
	backend := &readbackTestBackend{mode: egressguard.ModeEnforce}
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	var alerts []model.Alert
	p := &Pipeline{EgressGuard: guard, Emit: func(alert model.Alert) { alerts = append(alerts, alert) }}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Time = time.Now().UTC()
	ev.CGroupID = 123
	ev.Tags["kind"] = "net_connect"
	ev.Tags["app_role"] = "nginx-reverse-proxy"
	ev.Tags["dst_ip"] = "203.0.113.5"
	ev.Tags["dst_port"] = "443"
	ev.Tags["protocol"] = "tcp"
	p.Handle(context.Background(), ev)

	if ev.Tags["egress_enforcement_state"] != "kernel_state_verified" ||
		ev.Tags["egress_enforcement_evidence"] != "exact_map_expiry_and_effective_hook_readback" ||
		ev.Tags["egress_enforcement_applies_to"] != "subsequent_matching_connect_sendmsg_calls" ||
		ev.Tags["egress_hook_ownership_verified"] != "true" || ev.Tags["egress_deny_entry_unexpired"] != "true" {
		t.Fatalf("exact kernel readback was not surfaced on the event: %v", ev.Tags)
	}
	if len(alerts) != 1 || alerts[0].RuleID != "egressguard.deny_kernel_state_verified" {
		t.Fatalf("verified-state alert missing or mislabeled: %+v", alerts)
	}
}

func TestMalformedScopedEgressReadbackCannotBeReportedVerified(t *testing.T) {
	backend := &readbackTestBackend{mode: egressguard.ModeEnforce, bad: true}
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	var alerts []model.Alert
	p := &Pipeline{EgressGuard: guard, Emit: func(alert model.Alert) { alerts = append(alerts, alert) }}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Time = time.Now().UTC()
	ev.CGroupID = 123
	ev.Tags["kind"] = "net_connect"
	ev.Tags["app_role"] = "nginx-reverse-proxy"
	ev.Tags["dst_ip"] = "203.0.113.5"
	ev.Tags["dst_port"] = "443"
	ev.Tags["protocol"] = "tcp"
	p.Handle(context.Background(), ev)

	if ev.Tags["egress_enforcement_state"] != "failed" || ev.Tags["egress_enforcement_state"] == "kernel_state_verified" {
		t.Fatalf("malformed readback was treated as verified: %v", ev.Tags)
	}
	if len(alerts) != 1 || alerts[0].RuleID != "egressguard.enforcement_failed" {
		t.Fatalf("malformed readback did not fail closed: %+v", alerts)
	}
}
