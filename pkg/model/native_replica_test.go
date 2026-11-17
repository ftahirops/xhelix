package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func nativeReplicaModelFixture() Event {
	e := NewEvent("ebpf.net", SeverityInfo)
	e.PID = 42
	e.UID = 10001
	e.CGroupID = 99
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	e.KernelIdentity = &KernelIdentity{Observed: true, BootID: boot, StartBootNS: 10, EventBootNS: 20}
	w := &WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "shop", DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Generation: 9007199254740993, Role: "web", BindingRole: "web", Signer: "independent-workload"}
	w.NativeReplica = &NativeReplicaIdentity{Version: 2, NodeID: "node", BootID: boot, Organization: w.Organization, Tenant: w.Tenant, Application: w.Application, Role: w.Role, DeploymentDigest: w.DeploymentDigest, Generation: w.Generation, RoleEpoch: 1, BindingID: strings.Repeat("b", 64), GenerationApprovalDigest: strings.Repeat("c", 64), LifetimeAdmissionDigest: strings.Repeat("d", 64), LeaseDigest: strings.Repeat("e", 64), MigrationDigest: strings.Repeat("f", 64), RoleLeaseDigest: strings.Repeat("1", 64), LedgerInstance: strings.Repeat("2", 64), LedgerRevision: 9007199254740995, RegistryRevision: 9007199254740997, PID: e.PID, UID: e.UID, CGroupID: e.CGroupID, ProcessStartBootNS: 10, EventBootNS: 20, ValidatedAtBootNS: 30}
	e.Workload = w
	return e
}

func TestNativeReplicaModelQualifiesOnlyExactObservedProcess(t *testing.T) {
	e := nativeReplicaModelFixture()
	e.Tags["request_id"] = "forged-request"
	e.Tags["module_id"] = "forged-module"
	e.Tags["route_template"] = "forged-workflow"
	e.Tags["request_context_verified"] = "true"
	a := AssessAttribution(e)
	if !a.Learnable || !a.ScopeComplete || a.CheckLearning() != nil || a.Fidelity != "process_observed" || a.Confidence != "process_bound" || a.SourceIntegrity != "authenticated_deployment" {
		t.Fatal("exact native process did not qualify", a)
	}
	if e.Execution != nil {
		t.Fatal("request/module context inferred from raw labels")
	}
	// Same-role siblings retain process-specific proofs; the model does not use
	// a role/PID lookup or merge their execution identities.
	sibling := nativeReplicaModelFixture()
	sibling.PID++
	sibling.Workload.NativeReplica.PID++
	sibling.CGroupID++
	sibling.Workload.NativeReplica.CGroupID++
	sibling.Workload.NativeReplica.BindingID = strings.Repeat("3", 64)
	if AssessAttribution(sibling).CheckLearning() != nil {
		t.Fatal("independent exact sibling proof rejected")
	}
}

func TestNativeReplicaModelMissingMalformedOrMixedScopeStaysUnknown(t *testing.T) {
	mutations := map[string]func(*Event){
		"missing-proof":     func(e *Event) { e.Workload.NativeReplica = nil },
		"unauthenticated":   func(e *Event) { e.Workload.Authenticated = false },
		"legacy-mixed":      func(e *Event) { e.Workload.ManifestHash = strings.Repeat("a", 64) },
		"wrong-version":     func(e *Event) { e.Workload.NativeReplica.Version = 3 },
		"node":              func(e *Event) { e.Workload.NativeReplica.NodeID = "" },
		"bad-boot":          func(e *Event) { e.Workload.NativeReplica.BootID = "not-boot" },
		"tenant":            func(e *Event) { e.Workload.NativeReplica.Tenant = "victim" },
		"organization":      func(e *Event) { e.Workload.NativeReplica.Organization = "other" },
		"application":       func(e *Event) { e.Workload.NativeReplica.Application = "other" },
		"role":              func(e *Event) { e.Workload.NativeReplica.Role = "other" },
		"binding-role":      func(e *Event) { e.Workload.BindingRole = "other" },
		"deployment":        func(e *Event) { e.Workload.NativeReplica.DeploymentDigest = "sha256:" + strings.Repeat("0", 64) },
		"generation":        func(e *Event) { e.Workload.NativeReplica.Generation++ },
		"epoch":             func(e *Event) { e.Workload.NativeReplica.RoleEpoch = 0 },
		"binding-id":        func(e *Event) { e.Workload.NativeReplica.BindingID = strings.Repeat("B", 64) },
		"generation-digest": func(e *Event) { e.Workload.NativeReplica.GenerationApprovalDigest = "" },
		"lifetime-digest":   func(e *Event) { e.Workload.NativeReplica.LifetimeAdmissionDigest = "wrong" },
		"lease-digest":      func(e *Event) { e.Workload.NativeReplica.LeaseDigest = "" },
		"migration-digest":  func(e *Event) { e.Workload.NativeReplica.MigrationDigest = "" },
		"role-lease-digest": func(e *Event) { e.Workload.NativeReplica.RoleLeaseDigest = "" },
		"ledger-instance":   func(e *Event) { e.Workload.NativeReplica.LedgerInstance = "" },
		"ledger-revision":   func(e *Event) { e.Workload.NativeReplica.LedgerRevision = 0 },
		"registry-revision": func(e *Event) { e.Workload.NativeReplica.RegistryRevision = 0 },
		"pid":               func(e *Event) { e.Workload.NativeReplica.PID++ },
		"uid":               func(e *Event) { e.Workload.NativeReplica.UID++ },
		"cgroup":            func(e *Event) { e.Workload.NativeReplica.CGroupID++ },
		"birth":             func(e *Event) { e.Workload.NativeReplica.ProcessStartBootNS++ },
		"event-clock":       func(e *Event) { e.Workload.NativeReplica.EventBootNS++ },
		"prebirth":          func(e *Event) { e.Workload.NativeReplica.ProcessStartBootNS = 21 },
		"future-event":      func(e *Event) { e.Workload.NativeReplica.ValidatedAtBootNS = 19 },
		"stale-event":       func(e *Event) { e.Workload.NativeReplica.ValidatedAtBootNS = 21 + uint64(30*time.Second) },
		"unobserved":        func(e *Event) { e.KernelIdentity.Observed = false },
		"missing-kernel":    func(e *Event) { e.KernelIdentity = nil },
		"kernel-boot":       func(e *Event) { e.KernelIdentity.BootID = "11111111-1111-1111-1111-111111111111" },
		"bad-text":          func(e *Event) { e.Workload.NativeReplica.Application = "shop\n" },
		"bad-signer":        func(e *Event) { e.Workload.Signer = " key " },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			e := nativeReplicaModelFixture()
			mutate(&e)
			e.Tags["workload_identity_verified"] = "true"
			e.Tags["baseline_known"] = "true"
			a := AssessAttribution(e)
			if a.Learnable || a.ScopeComplete || a.CheckLearning() == nil {
				t.Fatal("unqualified native identity became known/learnable", a)
			}
		})
	}
}

func TestNativeReplicaModelDoesNotAcceptRuntimeContextWithoutSeparateBridge(t *testing.T) {
	e := nativeReplicaModelFixture()
	e.Execution = &ExecutionContext{Authenticated: true, LearningAllowed: true, Kind: "request", Stage: "operation", Module: "orders", Workflow: "GET /orders", BootID: e.KernelIdentity.BootID, ProcessStartBootNS: 10, EventBootNS: 20, StartedAt: e.Time, Key: "request", Adapter: "go", Session: "session", ReportHash: strings.Repeat("a", 64)}
	a := AssessAttribution(e)
	if a.Learnable || a.CheckLearning() == nil || !a.ScopeComplete || a.Fidelity != "process_observed" || a.Confidence != "process_bound" || a.Reason != "native_replica_runtime_context_unsupported" {
		t.Fatal("process proof promoted to request/module fidelity", a)
	}
}

func TestNativeReplicaRuntimeContextRequiresReceiverReceiptAndExactLifetime(t *testing.T) {
	e := nativeReplicaModelFixture()
	e.KernelIdentity = nil // runtime adapter events do not fabricate kernel events
	e.Execution = &ExecutionContext{Authenticated: true, LearningAllowed: true, Kind: "request", Stage: "operation", Module: "orders", Workflow: "GET /orders", BootID: e.Workload.NativeReplica.BootID, ProcessStartBootNS: 10, EventBootNS: 21, StartedAt: e.Time, Key: "request", Adapter: "go", Session: strings.Repeat("a", 32), ExecutionID: strings.Repeat("b", 32), BeginSequence: 1, Sequence: 2, ReportHash: strings.Repeat("c", 64)}
	e.Workload.ReplicaRuntimeReport = &ReplicaRuntimeReportIdentity{Version: 2, BindingID: e.Workload.NativeReplica.BindingID, RoleEpoch: e.Workload.NativeReplica.RoleEpoch, Generation: e.Workload.NativeReplica.Generation, GenerationApprovalDigest: e.Workload.NativeReplica.GenerationApprovalDigest, LifetimeAdmissionDigest: e.Workload.NativeReplica.LifetimeAdmissionDigest, Session: e.Execution.Session, ExecutionID: e.Execution.ExecutionID, BeginSequence: e.Execution.BeginSequence, Sequence: e.Execution.Sequence, ReportEventBootNS: e.Execution.EventBootNS, ReportHash: e.Execution.ReportHash}
	a := AssessAttribution(e)
	if !a.Learnable || a.CheckLearning() != nil || a.SourceIntegrity != "authenticated_adapter" || a.Fidelity != "adapter_reported" || a.Confidence != "reported_context" {
		t.Fatal("receiver-joined native runtime context did not qualify", a)
	}
	for name, mutate := range map[string]func(*Event){
		"missing receipt":   func(e *Event) { e.Workload.ReplicaRuntimeReport = nil },
		"wrong binding":     func(e *Event) { e.Workload.ReplicaRuntimeReport.BindingID = strings.Repeat("d", 64) },
		"wrong role epoch":  func(e *Event) { e.Workload.ReplicaRuntimeReport.RoleEpoch++ },
		"wrong sequence":    func(e *Event) { e.Workload.ReplicaRuntimeReport.Sequence++ },
		"wrong report hash": func(e *Event) { e.Workload.ReplicaRuntimeReport.ReportHash = strings.Repeat("d", 64) },
		"future report": func(e *Event) {
			e.Execution.EventBootNS = e.Workload.NativeReplica.ValidatedAtBootNS + 1
			e.Workload.ReplicaRuntimeReport.ReportEventBootNS++
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy, err := e.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			mutate(&copy)
			if got := AssessAttribution(copy); got.Learnable || got.CheckLearning() == nil {
				t.Fatal("modified runtime identity qualified", got)
			}
		})
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded.Workload.Authenticated = true
	decoded.Execution.Authenticated = true
	decoded.Execution.LearningAllowed = true
	if AssessAttribution(decoded).Learnable {
		t.Fatal("JSON restored replica runtime receipt")
	}
}

func TestNativeReplicaModelSerializationCannotRestoreAuthority(t *testing.T) {
	e := nativeReplicaModelFixture()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Workload.NativeReplica.Generation != 9007199254740993 || decoded.Workload.NativeReplica.LedgerRevision != 9007199254740995 || decoded.Workload.NativeReplica.RegistryRevision != 9007199254740997 {
		t.Fatal("replica revision precision lost")
	}
	if AssessAttribution(decoded).Learnable {
		t.Fatal("serialized proof recreated trusted authentication")
	}
	decoded.Workload.Authenticated = true
	if AssessAttribution(decoded).Learnable {
		t.Fatal("serialized kernel metadata recreated observed authority")
	}
}
