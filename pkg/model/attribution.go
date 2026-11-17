package model

import (
	"encoding/hex"
	"fmt"
	"time"
)

// AttributionAssessment describes only the scope established by trusted receiver
// context. It does not attest executable content, module honesty, sensor coverage,
// or the safety of the operation. Tags never establish authentication.
type AttributionAssessment struct {
	qualified       bool   // only AssessAttribution can create an authority-bearing result
	SourceIntegrity string `json:"source_integrity"`
	Fidelity        string `json:"fidelity"`
	Confidence      string `json:"confidence"`
	ScopeComplete   bool   `json:"scope_complete"`
	Learnable       bool   `json:"learnable"`
	Reason          string `json:"reason,omitempty"`
}

func attributionHash(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func AssessAttribution(e Event) AttributionAssessment {
	out := AttributionAssessment{SourceIntegrity: "unknown", Fidelity: "unknown", Confidence: "unknown", Reason: "authenticated_workload_required"}
	w := e.Workload
	if w == nil || !w.Authenticated {
		return out
	}
	out.SourceIntegrity = "authenticated_deployment"
	if w.Organization == "" || w.Tenant == "" || w.Application == "" || w.DeploymentDigest == "" || w.Generation == 0 || w.Role == "" || w.Signer == "" || w.NativeReplica == nil && !attributionHash(w.ManifestHash) {
		out.Reason = "incomplete_workload_scope"
		return out
	}
	if e.PID <= 1 || e.CGroupID == 0 || e.Time.IsZero() {
		out.Reason = "process_binding_unavailable"
		return out
	}
	if w.NativeReplica != nil {
		if e.Execution != nil && e.Execution.Authenticated {
			out.Fidelity = "process_observed"
			out.Confidence = "process_bound"
			out.ScopeComplete = true
			if !nativeReplicaRuntimeMatchesEvent(w.NativeReplica, w, e) {
				out.Reason = "native_replica_runtime_context_unsupported"
				return out
			}
			if !validAuthenticatedExecution(e.Execution, e.Time) {
				out.Reason = "incomplete_reported_context"
				return out
			}
			out.SourceIntegrity = "authenticated_adapter"
			out.Fidelity = "adapter_reported"
			out.Confidence = "reported_context"
			out.ScopeComplete = true
			if !e.Execution.LearningAllowed {
				out.Reason = "runtime_source_learning_disabled"
				return out
			}
			if e.Execution.Stage == "end" && e.Execution.EndOutcome != "success" {
				out.Reason = "runtime_execution_not_clean"
				return out
			}
			out.qualified, out.Learnable = true, true
			out.Reason = ""
			return out
		}
		if !nativeReplicaMatchesEvent(w.NativeReplica, w, e) {
			out.Reason = "native_replica_identity_mismatch"
			return out
		}
		out.Fidelity = "process_observed"
		out.Confidence = "process_bound"
		out.ScopeComplete = true
		out.qualified = true
		out.Learnable = true
		out.Reason = ""
		return out
	}
	if x := e.Execution; x != nil && x.Authenticated {
		out.SourceIntegrity = "authenticated_adapter"
		out.Fidelity = "adapter_reported"
		if !validAuthenticatedExecution(x, e.Time) {
			out.Reason = "incomplete_reported_context"
			return out
		}
		if x.Stage != "begin" && x.Stage != "operation" && x.Stage != "end" {
			out.Reason = "unsupported_reported_stage"
			return out
		}
		out.Confidence = "reported_context"
		out.ScopeComplete = true
		if !x.LearningAllowed {
			out.Reason = "runtime_source_learning_disabled"
			return out
		}
		if x.Stage == "end" && x.EndOutcome != "success" {
			out.Reason = "runtime_execution_not_clean"
			return out
		}
	} else {
		k := e.KernelIdentity
		if k == nil || !k.Observed || k.BootID == "" || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS {
			out.Reason = "independent_process_observation_required"
			return out
		}
		out.Fidelity = "process_observed"
		out.Confidence = "process_bound"
	}
	out.ScopeComplete = true
	out.qualified = true
	out.Learnable = true
	out.Reason = ""
	return out
}

func validAuthenticatedExecution(x *ExecutionContext, eventTime time.Time) bool {
	if x == nil || x.BootID == "" || x.ProcessStartBootNS == 0 || x.EventBootNS < x.ProcessStartBootNS || x.StartedAt.IsZero() || x.StartedAt.After(eventTime) || x.Key == "" || x.Module == "" || x.Workflow == "" || x.Adapter == "" || x.Session == "" || !attributionHash(x.ReportHash) || (x.Kind != "request" && x.Kind != "job") {
		return false
	}
	if x.Stage != "begin" && x.Stage != "operation" && x.Stage != "end" {
		return false
	}
	return x.Stage != "end" || x.EndOutcome == "success" || x.EndOutcome == "error" || x.EndOutcome == "canceled" || x.EndOutcome == "unknown"
}
func (a AttributionAssessment) CheckLearning() error {
	if !a.qualified || !a.Learnable {
		if a.Reason == "" {
			return fmt.Errorf("workload attribution assessment is not qualified")
		}
		if a.ScopeComplete {
			return fmt.Errorf("runtime learning ineligible: %s", a.Reason)
		}
		return fmt.Errorf("workload attribution unavailable: %s", a.Reason)
	}
	return nil
}
