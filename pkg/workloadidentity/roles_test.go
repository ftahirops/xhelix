//go:build linux

package workloadidentity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func roleFixture(t *testing.T) (*Registry, Config, ed25519.PrivateKey, *uint64) {
	t.Helper()
	old, cfg, key, _ := fixture(t)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	grant := cfg.Policy.Signers["deployer"]
	base := grant.Floors[0]
	web, worker := base, base
	web.Scope.Role = "web"
	worker.Scope.Role = "db-worker"
	grant.Floors = []Floor{base, web, worker}
	cfg.Policy.Signers["deployer"] = grant
	r, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	boot := uint64(100 * time.Second)
	r.bootNow = func() (uint64, error) { return boot, nil }
	return r, cfg, key, &boot
}
func applyRole(t *testing.T, r *Registry, key ed25519.PrivateKey, role string, pid uint32, boot uint64) SignedManifest {
	t.Helper()
	e := event(pid, 10, 99, boot)
	e.UID = 1000
	r.ObserveAndEnrich(&e)
	scope := Scope{Organization: "org", Tenant: "tenant-a", Application: "app", Role: role}
	s := signed(t, key, Manifest{Scope: scope, Role: role, Processes: []ProcessRef{{PID: pid, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(s); err != nil {
		t.Fatal(err)
	}
	return s
}
func TestConcurrentRoleBindingsPersistAndRevokeSeparately(t *testing.T) {
	r, cfg, key, boot := roleFixture(t)
	web := applyRole(t, r, key, "web", 1234, *boot)
	worker := applyRole(t, r, key, "db-worker", 1235, *boot)
	if len(r.Status().Entries) != 2 {
		t.Fatal("role binding replaced another role")
	}
	*boot++
	for _, s := range []SignedManifest{web, worker} {
		p := s.Manifest.Processes[0]
		e := event(p.PID, p.StartBootNS, p.CgroupID, *boot)
		r.ObserveAndEnrich(&e)
		if e.Workload == nil || e.Workload.Role != s.Manifest.Role || e.Workload.BindingRole != s.Manifest.Scope.Role {
			t.Fatal("wrong role attribution")
		}
		reported, err := r.AuthorizeReportedProcess("node", testBoot, s.Manifest.Scope, 1, p, *boot)
		if err != nil || reported.BindingRole != s.Manifest.Scope.Role {
			t.Fatal("role report denied", err)
		}
		e.Execution = &model.ExecutionContext{Authenticated: true, BootID: testBoot, ProcessStartBootNS: p.StartBootNS, EventBootNS: *boot}
		if err := r.RevalidateReportedEvent(&e); err != nil {
			t.Fatal("lost role partition on dispatch", err)
		}
	}
	revoke := web.Manifest
	revoke.Action = "revoke"
	revoke.Processes = nil
	revoke.Sequence = 2
	revoke.PreviousHash = Hash(web)
	if _, err := r.Apply(signed(t, key, revoke)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.AuthorizeReportedProcess("node", testBoot, web.Manifest.Scope, 1, web.Manifest.Processes[0], *boot); err == nil {
		t.Fatal("revoked role admitted")
	}
	if _, err := r.AuthorizeReportedProcess("node", testBoot, worker.Manifest.Scope, 1, worker.Manifest.Processes[0], *boot); err != nil {
		t.Fatal("other role revoked", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.bootNow = func() (uint64, error) { return *boot, nil }
	if len(reopened.Status().Entries) != 2 {
		t.Fatal("role bindings lost on restart")
	}
	if _, err := reopened.AuthorizeReportedProcess("node", testBoot, worker.Manifest.Scope, 1, worker.Manifest.Processes[0], *boot); err != nil {
		t.Fatal("role authority lost on restart", err)
	}
}
func TestRolePartitionCannotBroadenLegacyFloorOrStealProcess(t *testing.T) {
	r, _, key, boot := fixture(t)
	e := event(1234, 10, 99, *boot)
	r.ObserveAndEnrich(&e)
	scoped := signed(t, key, Manifest{Scope: Scope{Organization: "org", Tenant: "tenant-a", Application: "app", Role: "web"}, Role: "web", Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(scoped); err == nil {
		t.Fatal("legacy floor authorized new role partition")
	}
	r2, _, key2, clock := roleFixture(t)
	web := applyRole(t, r2, key2, "web", 1234, *clock)
	worker := web.Manifest
	worker.Scope.Role = "db-worker"
	worker.Role = "db-worker"
	if _, err := r2.Apply(signed(t, key2, worker)); err == nil {
		t.Fatal("same process lifetime assigned two roles")
	}
	mismatch := web.Manifest
	mismatch.Role = "db-worker"
	if _, err := Sign(mismatch, "deployer", key2); err == nil {
		t.Fatal("contradictory role metadata signed")
	}
	otherScope := web.Manifest.Scope
	otherScope.Role = "db-worker"
	if _, err := r2.AuthorizeReportedProcess("node", testBoot, otherScope, 1, web.Manifest.Processes[0], *clock); err == nil {
		t.Fatal("role spoofing admitted")
	}
	legacy, err := json.Marshal(Scope{Organization: "org", Tenant: "tenant-a", Application: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(legacy), "role") {
		t.Fatal("legacy signed scope encoding changed")
	}
}
func TestObservedProcessAdmissionUsesFreshKernelIdentity(t *testing.T) {
	r, _, key, boot := roleFixture(t)
	web := applyRole(t, r, key, "web", 1234, *boot)
	pin := *boot
	*boot += 2
	calls := 0
	admit := func(g ObservedProcess) error {
		calls++
		if !g.Workload.Authenticated || g.Workload.BindingRole != "web" || g.Observation.UID != 1000 || g.RegistryRevision != r.state.Revision {
			t.Fatal("incomplete derived identity")
		}
		g.Workload.Role = "mutated" // caller owns a value copy
		return nil
	}
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
		t.Fatal("pre-pin cached observation admitted")
	}
	e := event(1234, 10, 99, *boot)
	e.UID = 1000
	r.ObserveAndEnrich(&e)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("receipt failed")
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, func(ObservedProcess) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal("admission error discarded")
	}
	for _, bad := range []struct {
		boot     string
		pid, uid uint32
		pin      uint64
	}{{"wrong", 1234, 1000, pin}, {testBoot, 1234, 1001, pin}, {testBoot, 1235, 1000, pin}, {testBoot, 1234, 1000, 0}, {testBoot, 1234, 1000, *boot + 1}} {
		if err := r.WithObservedProcess(bad.boot, bad.pid, bad.uid, bad.pin, admit); err == nil {
			t.Fatal("invalid live peer admitted")
		}
	}
	// A later cgroup movement cannot be hidden by selecting the older allowed ref.
	*boot++
	moved := event(1234, 10, 100, *boot)
	moved.UID = 1000
	r.ObserveAndEnrich(&moved)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
		t.Fatal("cgroup movement hidden")
	}
	*boot++
	e.KernelIdentity.EventBootNS = *boot
	r.ObserveAndEnrich(&e)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err != nil {
		t.Fatal("new matching kernel observation denied", err)
	}
	*boot += uint64(31 * time.Second)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
		t.Fatal("stale evidence admitted")
	}
	*boot++
	e.KernelIdentity.EventBootNS = *boot
	r.ObserveAndEnrich(&e)
	revoke := web.Manifest
	revoke.Action = "revoke"
	revoke.Processes = nil
	revoke.Sequence = 2
	revoke.PreviousHash = Hash(web)
	if _, err := r.Apply(signed(t, key, revoke)); err != nil {
		t.Fatal(err)
	}
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
		t.Fatal("revoked native identity admitted")
	}
	if calls != 2 {
		t.Fatal("denied cases invoked callback", calls)
	}
}

func TestObservedAdmissionRejectsAmbiguityAndSurvivesDiscoveryChurn(t *testing.T) {
	r, _, key, boot := roleFixture(t)
	applyRole(t, r, key, "web", 1234, *boot)
	pin := *boot
	*boot++
	good := event(1234, 10, 99, *boot)
	good.UID = 1000
	r.ObserveAndEnrich(&good)
	admit := func(ObservedProcess) error { return nil }
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err != nil {
		t.Fatal(err)
	}
	conflict := good
	conflict.UID = 1001
	r.ObserveAndEnrich(&conflict)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
		t.Fatal("same-timestamp UID conflict ignored")
	}
	*boot++
	good.KernelIdentity.EventBootNS = *boot
	r.ObserveAndEnrich(&good)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err != nil {
		t.Fatal("later unambiguous evidence denied", err)
	}
	// Contradictory same-timestamp cgroups must not depend on Go map order.
	moved := event(1234, 10, 100, *boot)
	moved.UID = 1000
	r.ObserveAndEnrich(&moved)
	for i := 0; i < 10; i++ {
		if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
			t.Fatal("cgroup tie admitted")
		}
	}
	*boot++
	good.KernelIdentity.EventBootNS = *boot
	r.ObserveAndEnrich(&good)
	// Exhaust the discovery cache. Bound native evidence has separate retention
	// and must neither disappear nor resurrect an older allowed cgroup.
	for i := 0; i < maxObserved; i++ {
		e := event(uint32(i+10000), 10, 99, *boot)
		r.ObserveAndEnrich(&e)
	}
	*boot++
	good.KernelIdentity.EventBootNS = *boot
	r.ObserveAndEnrich(&good)
	if r.Status().NativeObservationLoss || r.Status().NativeObserved != 1 {
		t.Fatal("unrelated discovery churn changed native evidence")
	}
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err != nil {
		t.Fatal("discovery churn evicted owned identity", err)
	}
	// A late older allowed event must not hide a newer unauthorized movement.
	*boot++
	moved = event(1234, 10, 100, *boot)
	moved.UID = 1000
	r.ObserveAndEnrich(&moved)
	r.ObserveAndEnrich(&good)
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, admit); err == nil {
		t.Fatal("older allowed reference resurrected after move")
	}

}

func TestLegacyBindingIsNotImplicitNativeRoleAuthority(t *testing.T) {
	r, _, key, boot := fixture(t)
	initial := event(1234, 10, 99, *boot)
	r.ObserveAndEnrich(&initial)
	if _, err := r.Apply(signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})); err != nil {
		t.Fatal(err)
	}
	pin := *boot
	*boot++
	initial.KernelIdentity.EventBootNS = *boot
	r.ObserveAndEnrich(&initial)
	if err := r.WithObservedProcess(testBoot, 1234, 0, pin, func(ObservedProcess) error { return nil }); err == nil {
		t.Fatal("legacy role label treated as native partition")
	}
}

func TestObservedAdmissionSerializesBindingRevocation(t *testing.T) {
	r, _, key, boot := roleFixture(t)
	web := applyRole(t, r, key, "web", 1234, *boot)
	pin := *boot
	*boot++
	e := event(1234, 10, 99, *boot)
	e.UID = 1000
	r.ObserveAndEnrich(&e)
	revoke := web.Manifest
	revoke.Action = "revoke"
	revoke.Processes = nil
	revoke.Sequence = 2
	revoke.PreviousHash = Hash(web)
	signedRevoke := signed(t, key, revoke)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	admitted := make(chan error, 1)
	revoked := make(chan error, 1)
	go func() {
		admitted <- r.WithObservedProcess(testBoot, 1234, 1000, pin, func(ObservedProcess) error { close(entered); <-release; return nil })
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("admission callback did not enter")
	}
	go func() { _, err := r.Apply(signedRevoke); revoked <- err }()
	// No writer may finish while final admission holds the binding read lock.
	select {
	case err := <-revoked:
		unblock()
		t.Fatal("revocation crossed final admission", err)
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-admitted:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("admission blocked")
	}
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revocation blocked")
	}
	if err := r.WithObservedProcess(testBoot, 1234, 1000, pin, func(ObservedProcess) error { return nil }); err == nil {
		t.Fatal("post-revocation admission allowed")
	}
}
