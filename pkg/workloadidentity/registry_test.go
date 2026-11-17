//go:build linux

package workloadidentity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const testBoot = "01234567-89ab-cdef-0123-456789abcdef"

func fixture(t *testing.T) (*Registry, Config, ed25519.PrivateKey, *uint64) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := Scope{Organization: "org", Tenant: "tenant-a", Application: "app"}
	cfg := Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: "node", BootID: testBoot, Policy: Policy{Version: 1, Signers: map[string]TrustGrant{"deployer": {PublicKey: pub, Floors: []Floor{{Scope: scope, BootID: testBoot, CgroupIDs: []uint64{99}}}}}}}
	r, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	boot := uint64(100 * time.Second)
	r.bootNow = func() (uint64, error) { return boot, nil }
	return r, cfg, key, &boot
}
func event(pid uint32, start, cg, at uint64) model.Event {
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.PID = pid
	e.CGroupID = cg
	e.Image = "/usr/bin/php"
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: testBoot, StartBootNS: start, EventBootNS: at}
	return e
}
func signed(t *testing.T, key ed25519.PrivateKey, m Manifest) SignedManifest {
	t.Helper()
	if m.NodeID == "" {
		m.NodeID = "node"
	}
	if m.BootID == "" {
		m.BootID = testBoot
	}
	if m.Scope.Application == "" {
		m.Scope = Scope{Organization: "org", Tenant: "tenant-a", Application: "app"}
	}
	if m.Generation == 0 {
		m.Generation = 1
	}
	if m.DeploymentDigest == "" {
		m.DeploymentDigest = "sha256:" + strings.Repeat("a", 64)
	}
	if m.Role == "" {
		m.Role = "web"
	}
	if m.Action == "" {
		m.Action = "bind"
	}
	if m.Sequence == 0 {
		m.Sequence = 1
	}
	if m.IssuedAt.IsZero() {
		m.IssuedAt = time.Now().UTC().Add(-time.Second)
		m.ExpiresAt = time.Now().UTC().Add(time.Hour)
	}
	s, err := Sign(m, "deployer", key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKernelBoundIntentAndRestart(t *testing.T) {
	r, cfg, key, boot := fixture(t)
	initial := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&initial)
	if initial.Workload != nil || initial.Tags["learning_exclusion"] == "" {
		t.Fatal("unbound process became trusted")
	}
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(s); err != nil {
		t.Fatal(err)
	}
	*boot++
	e := event(1234, 10, 99, *boot)
	e.Tags["request_context_verified"] = "true"
	r.ObserveAndEnrich(&e)
	if e.Workload == nil || !e.Workload.Authenticated || e.Tags["app_id"] != "app" || e.Tags["workload_generation"] != "1" {
		t.Fatalf("missing authenticated context: %+v", e)
	}
	if e.Tags["request_context_verified"] != "" {
		t.Fatal("intent promoted request precision")
	}
	status := r.Status()
	status.Entries[0].Signed.Manifest.Processes[0].PID = 999
	if r.Status().Entries[0].Signed.Manifest.Processes[0].PID != 1234 {
		t.Fatal("status aliases active manifest")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	loaded, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	loaded.bootNow = func() (uint64, error) { return *boot, nil }
	e = event(1234, 10, 99, *boot)
	loaded.ObserveAndEnrich(&e)
	if e.Workload == nil {
		t.Fatal("restart lost authenticated binding")
	}
	if _, err := loaded.Apply(s); err != nil {
		t.Fatal("exact retry not idempotent", err)
	}
}

func TestNativeAdmissionRemainsHiddenAcrossRestartUntilCommit(t *testing.T) {
	r, cfg, key, boot := fixture(t)
	e := event(2345, 12, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 2345, StartBootNS: 12, CgroupID: 99}}})
	digest := strings.Repeat("b", 64)
	pending, err := r.PrepareNativeAdmission(s, digest)
	if err != nil {
		t.Fatal(err)
	}
	if pending.TransactionID != NativeAdmissionTransactionID(Hash(s), digest) {
		t.Fatal("wrong admission transaction")
	}
	if status := r.Status(); len(status.Entries) != 0 {
		t.Fatalf("pending intent became visible: %+v", status.Entries)
	}
	probe := event(2345, 12, 99, *boot)
	r.ObserveAndEnrich(&probe)
	if probe.Workload != nil {
		t.Fatal("pending intent attributed a process")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	loaded, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	loaded.bootNow = func() (uint64, error) { return *boot, nil }
	if status := loaded.Status(); len(status.Entries) != 0 {
		t.Fatalf("recovered pending intent became visible: %+v", status.Entries)
	}
	if loaded.NativeAdmissionCommitted(pending.TransactionID) {
		t.Fatal("pending transaction reported committed")
	}
	observed := event(2345, 12, 99, *boot)
	loaded.ObserveAndEnrich(&observed)
	if _, err := loaded.CommitNativeAdmission(s, pending.TransactionID, digest); err != nil {
		t.Fatal(err)
	}
	if !loaded.NativeAdmissionCommitted(pending.TransactionID) {
		t.Fatal("committed transaction not published")
	}
	probe = event(2345, 12, 99, *boot)
	loaded.ObserveAndEnrich(&probe)
	if probe.Workload == nil || !probe.Workload.Authenticated {
		t.Fatal("committed native admission not attributed")
	}
}

func TestNativeAdmissionCanPairAnAlreadyActiveGenericIdentity(t *testing.T) {
	r, _, key, boot := fixture(t)
	e := event(2456, 13, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 2456, StartBootNS: 13, CgroupID: 99}}})
	if _, err := r.Apply(s); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("d", 64)
	pending, err := r.PrepareNativeAdmission(s, digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Status().Entries) != 1 || r.NativeAdmissionCommitted(pending.TransactionID) {
		t.Fatal("pairing changed active identity before native commit")
	}
	entry, err := r.CommitNativeAdmission(s, pending.TransactionID, digest)
	if err != nil {
		t.Fatal(err)
	}
	if entry.NativeAdmissionTransaction != pending.TransactionID || entry.NativeAdmissionBindingDigest != digest || !r.NativeAdmissionCommitted(pending.TransactionID) {
		t.Fatal("existing identity did not receive the native admission transaction")
	}
}

func TestWorkloadManifestSignatureBindsEgressPolicyDigest(t *testing.T) {
	r, cfg, key, boot := fixture(t)
	digest := strings.Repeat("e", 64)
	s := signed(t, key, Manifest{EgressPolicySHA256: digest, Processes: []ProcessRef{{PID: 2556, StartBootNS: 14, CgroupID: 99}}})
	if err := verify(s, cfg.Policy, cfg.NodeID, time.Now()); err != nil {
		t.Fatal(err)
	}
	changed := cloneSigned(s)
	changed.Manifest.EgressPolicySHA256 = strings.Repeat("f", 64)
	if Hash(changed) == Hash(s) || verify(changed, cfg.Policy, cfg.NodeID, time.Now()) == nil {
		t.Fatal("egress policy digest was not signed into manifest identity")
	}
	e := event(2556, 14, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	if _, err := r.Apply(s); err == nil {
		t.Fatal("generic identity apply activated an egress-bound manifest without native admission")
	}
}

func TestNativeAdmissionPrepareWriteFailuresRemainHidden(t *testing.T) {
	for _, ambiguous := range []bool{false, true} {
		name := "write-failed"
		if ambiguous {
			name = "write-committed-but-error-reported"
		}
		t.Run(name, func(t *testing.T) {
			r, cfg, key, boot := fixture(t)
			e := event(3456, 15, 99, *boot-1)
			r.ObserveAndEnrich(&e)
			s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 3456, StartBootNS: 15, CgroupID: 99}}})
			r.saveNativeAdmission = func(next diskState) error {
				if ambiguous {
					if err := r.save(next); err != nil {
						return err
					}
				}
				return errors.New("injected native admission persistence failure")
			}
			if _, err := r.PrepareNativeAdmission(s, strings.Repeat("c", 64)); err == nil {
				t.Fatal("injected persistence failure succeeded")
			}
			if len(r.Status().Entries) != 0 {
				t.Fatal("failed prepare exposed identity")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			loaded, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer loaded.Close()
			if len(loaded.Status().Entries) != 0 {
				t.Fatal("restart exposed pending identity")
			}
			if ambiguous && len(loaded.state.PendingAdmissions) != 1 {
				t.Fatal("ambiguous durable prepare was not recovered as pending")
			}
			if !ambiguous && len(loaded.state.PendingAdmissions) != 0 {
				t.Fatal("failed prepare unexpectedly persisted")
			}
		})
	}
}

func TestPIDReuseCgroupChangesRawTagsAndUntrustedJSONCannotImpersonate(t *testing.T) {
	r, _, key, boot := fixture(t)
	e := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	if _, err := r.Apply(signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})); err != nil {
		t.Fatal(err)
	}
	*boot++
	for _, tc := range []struct {
		name string
		e    model.Event
	}{
		{"pid reused", event(1234, 11, 99, *boot)},
		{"cgroup changed", event(1234, 10, 100, *boot)},
		{"legacy", model.NewEvent("ebpf.net", model.SeverityInfo)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.e
			e.Tags["workload_identity_verified"] = "true"
			e.Tags["request_context_verified"] = "true"
			r.ObserveAndEnrich(&e)
			if e.Workload != nil || e.Tags["workload_identity_verified"] != "" || e.Tags["learning_exclusion"] == "" {
				t.Fatal("uncertain process inherited trusted identity")
			}
		})
	}
	forged := event(1234, 10, 99, *boot)
	raw, _ := json.Marshal(forged)
	var decoded model.Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	r.ObserveAndEnrich(&decoded)
	if decoded.Workload != nil || decoded.KernelIdentity.Observed {
		t.Fatal("JSON supplied trusted kernel provenance")
	}
}

func TestSignatureScopeFloorReplayAndGenerationGuards(t *testing.T) {
	r, _, key, boot := fixture(t)
	for _, cg := range []uint64{99, 100} {
		e := event(1234, 10, cg, *boot-1)
		r.ObserveAndEnrich(&e)
	}
	for _, m := range []Manifest{
		{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 100}}},
		{Scope: Scope{Organization: "org", Tenant: "other", Application: "app"}, Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}},
		{NodeID: "other-node", Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}},
	} {
		if _, err := r.Apply(signed(t, key, m)); err == nil {
			t.Fatal("signed manifest exceeded independent local floor")
		}
	}
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	bad := s
	bad.Manifest.Role = "changed"
	if _, err := r.Apply(bad); err == nil {
		t.Fatal("signature tampering accepted")
	}
	if _, err := r.Apply(s); err != nil {
		t.Fatal(err)
	}
	m := s.Manifest
	m.Sequence = 2
	m.PreviousHash = Hash(s)
	m.DeploymentDigest = "sha256:" + strings.Repeat("b", 64)
	if _, err := r.Apply(signed(t, key, m)); err == nil {
		t.Fatal("same generation changed digest")
	}
	m.Generation = 2
	newer := signed(t, key, m)
	if _, err := r.Apply(newer); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(s); err == nil {
		t.Fatal("old manifest replayed")
	}
	m.Sequence = 3
	m.PreviousHash = Hash(newer)
	m.Generation = 1
	if _, err := r.Apply(signed(t, key, m)); err == nil {
		t.Fatal("generation rolled back")
	}
}

func TestRevocationPersistsAndDoesNotAllowReactivation(t *testing.T) {
	r, cfg, key, boot := fixture(t)
	e := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(s); err != nil {
		t.Fatal(err)
	}
	m := s.Manifest
	m.Action = "revoke"
	m.Processes = nil
	m.Sequence = 2
	m.PreviousHash = Hash(s)
	revoke := signed(t, key, m)
	if _, err := r.Apply(revoke); err != nil {
		t.Fatal(err)
	}
	r.Close()
	loaded, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	loaded.bootNow = func() (uint64, error) { return *boot + 1, nil }
	e = event(1234, 10, 99, *boot+1)
	loaded.ObserveAndEnrich(&e)
	if e.Workload != nil || e.Tags["workload_identity_status"] != "revoked" {
		t.Fatal("restart cleared revocation")
	}
	m.Action = "bind"
	m.Processes = s.Manifest.Processes
	m.Sequence = 3
	m.PreviousHash = Hash(revoke)
	if _, err := loaded.Apply(signed(t, key, m)); err == nil {
		t.Fatal("revoked generation reactivated")
	}
}

func TestStoreOwnershipCorruptionAndFailedPersistence(t *testing.T) {
	r, cfg, key, boot := fixture(t)
	if other, err := Open(cfg); err == nil {
		other.Close()
		t.Fatal("two writers own identity store")
	}
	e := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	if err := os.Mkdir(cfg.Path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})); err == nil {
		t.Fatal("failed checkpoint reported applied")
	}
	e = event(1234, 10, 99, *boot)
	r.ObserveAndEnrich(&e)
	if e.Workload != nil || e.Tags["workload_identity_status"] != "registry_unavailable" {
		t.Fatal("failed checkpoint remained permissive")
	}
	r.Close()
	if err := os.Remove(cfg.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Path, []byte(`{"version":1,"revision":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := Open(cfg); err == nil {
		loaded.Close()
		t.Fatal("corrupt checkpoint opened")
	}
}

func TestUnobservedAndExpiredClaimsAreNotTrusted(t *testing.T) {
	r, _, key, boot := fixture(t)
	s := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(s); err == nil {
		t.Fatal("control plane invented kernel evidence")
	}
	e := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	if _, err := r.Apply(s); err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return s.Manifest.ExpiresAt }
	*boot++
	e = event(1234, 10, 99, *boot)
	r.ObserveAndEnrich(&e)
	if e.Workload != nil || e.Tags["workload_identity_status"] != "expired" {
		t.Fatal("expired intent stayed trusted")
	}
}

func TestEvenAnAuthorizedSignerCannotReassignOneProcessAcrossTenants(t *testing.T) {
	r, _, key, boot := fixture(t)
	scopeB := Scope{Organization: "org", Tenant: "tenant-b", Application: "other"}
	grant := r.cfg.Policy.Signers["deployer"]
	grant.Floors = append(grant.Floors, Floor{Scope: scopeB, BootID: testBoot, CgroupIDs: []uint64{99}})
	r.cfg.Policy.Signers["deployer"] = grant
	e := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	first := signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})
	if _, err := r.Apply(first); err != nil {
		t.Fatal(err)
	}
	other := signed(t, key, Manifest{Scope: scopeB, Processes: first.Manifest.Processes})
	if _, err := r.Apply(other); err == nil {
		t.Fatal("valid signature reassigned process to another tenant")
	}
}

func TestQueuedEventsBeforeBindingStayUntrustedAndCacheIsBounded(t *testing.T) {
	r, _, key, boot := fixture(t)
	old := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&old)
	if _, err := r.Apply(signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})); err != nil {
		t.Fatal(err)
	}
	r.ObserveAndEnrich(&old)
	if old.Workload != nil || old.Tags["workload_identity_status"] != "event_precedes_binding" {
		t.Fatal("queued event received a later deployment identity")
	}
	for i := 0; i < maxObserved+100; i++ {
		e := event(uint32(5000+i), 10, 99, *boot)
		r.ObserveAndEnrich(&e)
	}
	if len(r.Status().Observed) > maxObserved || r.lru.Len() > maxObserved {
		t.Fatal("process observation cache unbounded")
	}
}

func TestPolicyInputCannotBeMutatedAfterRegistryConstruction(t *testing.T) {
	r, cfg, key, boot := fixture(t)
	grant := cfg.Policy.Signers["deployer"]
	grant.Floors[0].CgroupIDs[0] = 100
	grant.PublicKey[0] ^= 0xff
	cfg.Policy.Signers["deployer"] = grant
	e := event(1234, 10, 99, *boot-1)
	r.ObserveAndEnrich(&e)
	if _, err := r.Apply(signed(t, key, Manifest{Processes: []ProcessRef{{PID: 1234, StartBootNS: 10, CgroupID: 99}}})); err != nil {
		t.Fatal("caller mutation changed active trust policy", err)
	}
}

func TestLocalPolicyRefusesWritableOrSymlinkInputs(t *testing.T) {
	r, _, _, _ := fixture(t)
	path := filepath.Join(t.TempDir(), "trust.json")
	raw, err := json.Marshal(r.cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err != nil {
		t.Fatal("protected policy rejected", err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err == nil {
		t.Fatal("writable trust policy accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(link); err == nil {
		t.Fatal("symlink trust policy accepted")
	}
}
