package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func attributionFixture() Event {
	e := NewEvent("ebpf.net", SeverityInfo)
	e.PID = 42
	e.CGroupID = 99
	e.Workload = &WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "shop", DeploymentDigest: "release", Generation: 1, Role: "web", Signer: "deployer", ManifestHash: strings.Repeat("a", 64)}
	e.KernelIdentity = &KernelIdentity{Observed: true, BootID: "boot", StartBootNS: 10, EventBootNS: 20}
	return e
}
func TestAttributionSeparatesObservedProcessAndReportedModule(t *testing.T) {
	e := attributionFixture()
	e.Tags["module_id"] = "forged-module"
	e.Tags["request_context_verified"] = "true"
	a := AssessAttribution(e)
	if !a.Learnable || a.Confidence != "process_bound" || a.Fidelity != "process_observed" {
		t.Fatal(a)
	}
	e.KernelIdentity = nil
	e.Execution = &ExecutionContext{Authenticated: true, LearningAllowed: true, Stage: "operation", BootID: "boot", ProcessStartBootNS: 10, EventBootNS: 20, StartedAt: e.Time, Key: "request", Module: "orders", Workflow: "GET /orders", Kind: "request", Adapter: "go", Session: "session", ReportHash: strings.Repeat("b", 64)}
	a = AssessAttribution(e)
	if !a.Learnable || a.Confidence != "reported_context" || a.Fidelity != "adapter_reported" {
		t.Fatal(a)
	}
	e.Execution.Module = ""
	if AssessAttribution(e).Learnable {
		t.Fatal("incomplete module context learned")
	}
}
func TestUnknownAttributionCannotBeClaimedByLabelsOrSerialization(t *testing.T) {
	for _, mode := range []string{"raw", "tenant", "version", "role", "generation", "signer", "hash", "process", "clock", "unobserved"} {
		t.Run(mode, func(t *testing.T) {
			e := attributionFixture()
			e.Tags["workload_identity_verified"] = "true"
			e.Tags["attribution_confidence"] = "process_bound"
			switch mode {
			case "raw":
				e.Workload = nil
			case "tenant":
				e.Workload.Tenant = ""
			case "version":
				e.Workload.DeploymentDigest = ""
			case "role":
				e.Workload.Role = ""
			case "generation":
				e.Workload.Generation = 0
			case "signer":
				e.Workload.Signer = ""
			case "hash":
				e.Workload.ManifestHash = "invalid"
			case "process":
				e.KernelIdentity = nil
			case "clock":
				e.KernelIdentity.EventBootNS = 9
			case "unobserved":
				e.KernelIdentity.Observed = false
			}
			a := AssessAttribution(e)
			if a.Learnable || a.ScopeComplete || a.Confidence != "unknown" || a.CheckLearning() == nil {
				t.Fatal("unknown evidence became permission", a)
			}
		})
	}
	e := attributionFixture()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if AssessAttribution(decoded).Learnable {
		t.Fatal("JSON restored in-memory authority flags")
	}
}

func TestRuntimeLearningPolicyAndStageRemainIndependentOfKnownScope(t *testing.T) {
	for _, mode := range []string{"unsupported", "source-disabled", "failed-end"} {
		t.Run(mode, func(t *testing.T) {
			e := attributionFixture()
			e.KernelIdentity = nil
			e.Execution = &ExecutionContext{Authenticated: true, LearningAllowed: true, Stage: "operation", BootID: "boot", ProcessStartBootNS: 10, EventBootNS: 20, StartedAt: e.Time, Key: "request", Module: "orders", Workflow: "GET /orders", Kind: "request", Adapter: "go", Session: "session", ReportHash: strings.Repeat("b", 64)}
			switch mode {
			case "unsupported":
				e.Execution.Stage = "heartbeat"
			case "source-disabled":
				e.Execution.LearningAllowed = false
			case "failed-end":
				e.Execution.Stage = "end"
				e.Execution.EndOutcome = "error"
			}
			a := AssessAttribution(e)
			if a.Learnable || a.CheckLearning() == nil {
				t.Fatal("runtime learning restriction ignored", mode, a)
			}
			if mode != "unsupported" && (!a.ScopeComplete || a.Confidence != "reported_context") {
				t.Fatal("known reported scope erased by separate policy restriction", a)
			}
		})
	}
}
func TestAssessmentSerializationCannotRestoreQualification(t *testing.T) {
	a := AssessAttribution(attributionFixture())
	if err := a.CheckLearning(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AttributionAssessment
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.CheckLearning() == nil {
		t.Fatal("JSON assessment restored authority")
	}
	if (AttributionAssessment{Learnable: true, ScopeComplete: true}).CheckLearning() == nil {
		t.Fatal("public status flag minted authority")
	}
}
