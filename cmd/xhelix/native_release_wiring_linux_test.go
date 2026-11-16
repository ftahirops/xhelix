//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func nativeBridgeFixture(t *testing.T) (*baseline.Scorer, baseline.ScorerConfig, *nativecontrol.Store, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	baselineKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, 32))
	nativeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, 32))
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, 32))
	cfg := baseline.ScorerConfig{BaselineDir: t.TempDir(), ApprovalTarget: "node", ApprovalKeys: map[string]ed25519.PublicKey{"baseline": baselineKey.Public().(ed25519.PublicKey)}}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	authority, err := nativecontrol.Open(nativecontrol.Config{Directory: directory, Target: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: owner.Public().(ed25519.PublicKey), Resources: []string{"db"}, Controllers: []string{"xhelix"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"native": nativeKey.Public().(ed25519.PublicKey)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authority.Close(context.Background()) })
	return baseline.NewScorer(cfg), cfg, authority, baselineKey, nativeKey
}

func nativeBridgeRecover(t *testing.T, authority *nativecontrol.Store, key ed25519.PrivateKey, hold string) {
	t.Helper()
	state, err := authority.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a, err := nativecontrol.SignRecovery(nativecontrol.Recovery{Target: "node", HoldID: hold, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, Reason: "independent exact native review", IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "native"}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.Recover(a); err != nil {
		t.Fatal(err)
	}
}

func TestNativeBridgeNewCoalescedEvidenceRequiresFreshRecovery(t *testing.T) {
	control, _, authority, baselineKey, nativeKey := nativeBridgeFixture(t)
	subject := &baseline.Subject{Organization: "org", Tenant: "tenant", Application: "app", AuthenticatedIntent: true, Version: "sha256:" + strings.Repeat("a", 64), Generation: 1, Role: "web", IdentitySource: "signed_intent", Fidelity: "adapter_reported", AttributionConfidence: "reported_context", Module: "orders", Workflow: "job"}
	first, err := control.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", "runtime-report:"+strings.Repeat("1", 64), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := syncNativeLearningRestrictions(control, authority); err != nil {
		t.Fatal(err)
	}
	state, _ := authority.Snapshot()
	if len(state.Holds) != 1 || state.Holds[0].Scope.Subject.Tenant != "tenant" {
		t.Fatalf("missing scoped hold: %+v", state.Holds)
	}
	nativeBridgeRecover(t, authority, nativeKey, state.Holds[0].ID)
	// Native recovery alone cannot bypass the retained baseline restriction.
	observed := workloadidentity.ObservedProcess{Workload: model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "app"}}
	if err := nativeBehaviorAdmission(control, func() *nativecontrol.Store { return authority })(context.Background(), observed, secretrelease.Grant{}, func(context.Context) error {
		t.Fatal("native recovery bypassed active behavior incident")
		return nil
	}); err == nil {
		t.Fatal("active behavior restriction was ignored")
	}
	if err := syncNativeLearningRestrictions(control, authority); err != nil {
		t.Fatal(err)
	}
	state, _ = authority.Snapshot()
	if len(state.Holds) != 1 {
		t.Fatal("unchanged evidence replay reopened recovered hold")
	}
	second, err := control.RestrictDetectedBehavior(subject, "runtime.module_sensitive_access", "runtime-report:"+strings.Repeat("2", 64), time.Now().UTC())
	if err != nil || second.ID != first.ID {
		t.Fatalf("fixture did not coalesce detector evidence: %v", err)
	}
	if err := syncNativeLearningRestrictions(control, authority); err != nil {
		t.Fatal(err)
	}
	state, _ = authority.Snapshot()
	if len(state.Holds) != 2 || state.Holds[1].Recovery != nil {
		t.Fatalf("later evidence reused prior native recovery: %+v", state.Holds)
	}
	baselineState, err := control.IncidentState()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	release, err := baseline.SignIncidentRelease(baseline.IncidentRelease{Target: "node", IncidentID: first.ID, Revision: baselineState.Revision, Signer: "baseline", Reason: "reviewed latest baseline evidence", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, baselineKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := control.ReleaseLearningIncident(release); err != nil {
		t.Fatal(err)
	}
	if err := syncNativeLearningRestrictions(control, authority); err != nil {
		t.Fatal(err)
	}
	state, _ = authority.Snapshot()
	if len(state.Holds) != 2 || state.Holds[1].Recovery != nil {
		t.Fatal("baseline recovery erased or reidentified native evidence")
	}
}

func TestNativeBridgeImportsRecoveredBaselineHistoryWithoutAutoNativeRecovery(t *testing.T) {
	control, cfg, authority, key, _ := nativeBridgeFixture(t)
	incident, err := control.OpenLearningIncident(baseline.IncidentScope{Kind: "application", Organization: "org", Tenant: "tenant", Application: "app"}, "root", "confirmed deviation", "case")
	if err != nil {
		t.Fatal(err)
	}
	state, _ := control.IncidentState()
	now := time.Now().UTC()
	recovery, err := baseline.SignIncidentRelease(baseline.IncidentRelease{Target: "node", IncidentID: incident.ID, Revision: state.Revision, Signer: "baseline", Reason: "baseline review only", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := control.ReleaseLearningIncident(recovery); err != nil {
		t.Fatal(err)
	}
	// Simulate native enable/restart after an earlier baseline recovery.
	if err := syncNativeLearningRestrictions(baseline.NewScorer(cfg), authority); err != nil {
		t.Fatal(err)
	}
	native, _ := authority.Snapshot()
	if len(native.Holds) != 1 || native.Holds[0].Recovery != nil {
		t.Fatal("baseline signature silently granted native recovery")
	}
}

func TestNativeAdmissionImportsRecoveredCrossWriterEvidenceBeforeDelivery(t *testing.T) {
	control, cfg, authority, baselineKey, nativeKey := nativeBridgeFixture(t)
	if _, err := control.IncidentState(); err != nil {
		t.Fatal(err)
	}
	other := baseline.NewScorer(cfg)
	incident, err := other.OpenLearningIncident(baseline.IncidentScope{Kind: "application", Organization: "org", Tenant: "tenant", Application: "app"}, "root", "outside daemon", "external-case")
	if err != nil {
		t.Fatal(err)
	}
	state, _ := other.IncidentState()
	now := time.Now().UTC()
	release, err := baseline.SignIncidentRelease(baseline.IncidentRelease{Target: "node", IncidentID: incident.ID, Revision: state.Revision, Signer: "baseline", Reason: "reviewed baseline only", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, baselineKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.ReleaseLearningIncident(release); err != nil {
		t.Fatal(err)
	}
	nativeState, _ := authority.Snapshot()
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, 32))
	lease, err := nativecontrol.SignLease(nativecontrol.Lease{Target: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Resource: "db", ObjectHash: strings.Repeat("a", 64), Controller: "xhelix", Instance: strings.Repeat("b", 32), Generation: 1, Epoch: nativeState.Epoch, ExpectedRevision: nativeState.Revision, ExpectedHash: nativeState.Hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "owner"}, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.ApplyOwnership(lease); err != nil {
		t.Fatal(err)
	}
	subject := nativecontrol.Subject{Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}
	want := nativecontrol.Expectation{Resource: "db", ObjectHash: lease.ObjectHash, Controller: lease.Controller, Instance: lease.Instance}
	observed := workloadidentity.ObservedProcess{Workload: model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "app", Role: "web"}}
	delivered := false
	admit := func(ctx context.Context) error {
		return nativeBehaviorAdmission(control, func() *nativecontrol.Store { return authority })(ctx, observed, secretrelease.Grant{}, func(context.Context) error { delivered = true; return nil })
	}
	if err := authority.WithAuthority(context.Background(), subject, want, admit); err == nil || delivered {
		t.Fatal("cross-writer baseline recovery skipped independent native review")
	}
	nativeState, _ = authority.Snapshot()
	if len(nativeState.Holds) != 1 {
		t.Fatal("fresh retained evidence was not durably imported during admission")
	}
	nativeBridgeRecover(t, authority, nativeKey, nativeState.Holds[0].ID)
	if err := authority.WithAuthority(context.Background(), subject, want, admit); err != nil || !delivered {
		t.Fatalf("separately reviewed recovery did not restore admission: %v", err)
	}
}

func TestNativeBridgeUnknownScopeAndDamagedSourceFailClosed(t *testing.T) {
	control, cfg, authority, _, _ := nativeBridgeFixture(t)
	_, err := control.OpenLearningIncident(baseline.IncidentScope{Kind: "application", Application: "app"}, "root", "unknown tenant", "unknown")
	if err != nil {
		t.Fatal(err)
	}
	if err := syncNativeLearningRestrictions(control, authority); err != nil {
		t.Fatal(err)
	}
	state, _ := authority.Snapshot()
	if len(state.Holds) != 1 || state.Holds[0].Scope.Kind != "host" {
		t.Fatal("unknown tenant was narrowed to invented scope")
	}
	if err := os.Chmod(filepath.Join(cfg.BaselineDir, "learning-incidents.json"), 0666); err != nil {
		t.Fatal(err)
	}
	if err := syncNativeLearningRestrictions(baseline.NewScorer(cfg), authority); err == nil {
		t.Fatal("unsafe source evidence accepted")
	}
	state, _ = authority.Snapshot()
	if len(state.Holds) != 2 || state.Holds[1].Scope.Kind != "host" {
		t.Fatal("source failure did not persist independent host hold")
	}
}

func TestNativeReleaseDisabledAPIAndMissingPolicyDoNotCreateAuthority(t *testing.T) {
	var cfg config.Config
	if p, err := loadConfiguredNativeRelease(cfg); err != nil || p != nil {
		t.Fatalf("disabled preflight: %v %v", p, err)
	}
	path := filepath.Join(t.TempDir(), "missing", "bootstrap.json")
	cfg.NativeRelease = config.NativeReleaseConfig{Enabled: true, PolicyPath: path}
	if _, err := loadConfiguredNativeRelease(cfg); err == nil {
		t.Fatal("missing protected policy was invented")
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("preflight created authority directories")
	}
	socket := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(socket)
	registerNativeReleaseAPI(server, nil)
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var status map[string]bool
	if err := client.Call("native.release.status", struct{}{}, &status); err != nil || status["enabled"] {
		t.Fatalf("disabled status: %+v %v", status, err)
	}
	var result any
	if err := client.Call("native.authority.ownership", nativecontrol.Lease{}, &result); err == nil {
		t.Fatal("disabled native mutation succeeded")
	}
}

func TestNativeManagementRequiresExactSignedOwnershipAndRecovery(t *testing.T) {
	_, _, authority, _, recoveryKey := nativeBridgeFixture(t)
	socket := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(socket)
	// This fixture exercises only the management boundary; it does not activate
	// a native listener or pretend its synthetic runtime verifies confinement.
	registerNativeReleaseAPI(server, &nativeReleaseRuntime{authority: authority})
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var state nativecontrol.State
	if err := client.Call("native.authority.inspect", struct{}{}, &state); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lease := nativecontrol.Lease{Target: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Resource: "db", ObjectHash: strings.Repeat("a", 64), Controller: "xhelix", Instance: strings.Repeat("b", 32), Generation: 1, Epoch: state.Epoch, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "owner"}
	if err := client.Call("native.authority.ownership", lease, &state); err == nil {
		t.Fatal("unsigned ownership accepted")
	}
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, 32))
	signed, err := nativecontrol.SignLease(lease, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call("native.authority.ownership", signed, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Owners) != 1 {
		t.Fatal("signed ownership not persisted")
	}
	if err := client.Call("native.authority.ownership", signed, &state); err == nil {
		t.Fatal("stale signed revision replay accepted")
	}
	hold, err := authority.OpenHold(nativecontrol.Scope{Kind: "host"}, "detector", "confirmed incident", "case")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call("native.authority.inspect", struct{}{}, &state); err != nil {
		t.Fatal(err)
	}
	recovery := nativecontrol.Recovery{Target: "node", HoldID: hold.ID, ExpectedRevision: state.Revision, ExpectedHash: state.Hash, Reason: "reviewed separate native recovery", IssuedAt: now, ExpiresAt: now.Add(time.Minute), Signer: "native"}
	if err := client.Call("native.authority.recover", recovery, &state); err == nil {
		t.Fatal("unsigned recovery accepted")
	}
	approval, err := nativecontrol.SignRecovery(recovery, recoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call("native.authority.recover", approval, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Holds) != 1 || state.Holds[0].Recovery == nil {
		t.Fatal("signed recovery not retained")
	}
}
