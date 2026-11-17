package baseline

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

// Subject describes the context actually supplied by attribution. Empty
// version/tenant/workflow fields mean unknown, not a wildcard. Request IDs
// are intentionally excluded: profiles describe workflow classes, not tokens.
type Subject struct {
	AttributionConfidence string `json:"attribution_confidence,omitempty"`
	Module                string `json:"module,omitempty"`
	Fidelity              string `json:"fidelity,omitempty"`
	AuthenticatedIntent   bool   `json:"authenticated_intent,omitempty"`
	Organization          string `json:"organization,omitempty"`
	Generation            uint64 `json:"generation,omitempty"`
	Role                  string `json:"role,omitempty"`
	BindingRole           string `json:"binding_role,omitempty"`
	Application           string `json:"application"`
	Tenant                string `json:"tenant,omitempty"`
	Version               string `json:"version,omitempty"`
	Phase                 string `json:"phase,omitempty"`
	Workflow              string `json:"workflow,omitempty"`
	IdentitySource        string `json:"identity_source,omitempty"`
}

func SubjectFromEvent(e model.Event) *Subject {
	assessment := model.AssessAttribution(e)
	if w := e.Workload; w != nil && w.Authenticated {
		identitySource := "signed_intent"
		if w.NativeReplica != nil {
			identitySource = "native_replica_lifetime"
		}
		subject := &Subject{AuthenticatedIntent: true, Organization: w.Organization, Tenant: w.Tenant, Application: w.Application, Version: w.DeploymentDigest, Generation: w.Generation, Role: w.Role, BindingRole: w.BindingRole, IdentitySource: identitySource, Fidelity: assessment.Fidelity, AttributionConfidence: assessment.Confidence}
		// A kernel observation establishes process scope, not request/script labels.
		if x := e.Execution; x != nil && x.Authenticated {
			subject.Module = x.Module
			subject.Workflow = x.Workflow
			subject.Fidelity = "adapter_reported"
		}
		return subject
	}
	app := e.Tags["app_id"]
	if app == "" {
		return nil
	}
	return &Subject{Application: app, Tenant: e.Tags["tenant_id"], Version: tagOr(e, "deployment_digest", "image_digest", "exe_sha256"), Phase: e.Tags["phase"], Workflow: tagOr(e, "route_template", "job_type"), IdentitySource: e.Tags["app_identity_source"], Fidelity: "unknown", AttributionConfidence: "unknown"}
}

// AuthenticatedSubject accepts the scope recorded by the trusted collector. It
// does not turn adapter-reported module identity into independent attestation.
func AuthenticatedSubject(s *Subject) bool {
	if s == nil || !s.AuthenticatedIntent || s.Organization == "" || s.Tenant == "" || s.Application == "" || s.Version == "" || s.Generation == 0 || s.Role == "" || (s.IdentitySource != "signed_intent" && s.IdentitySource != "native_replica_lifetime") {
		return false
	}
	switch s.Fidelity {
	case "process_observed":
		return s.AttributionConfidence == "process_bound" && s.Module == "" && s.Workflow == "" && s.Phase == ""
	case "adapter_reported":
		return s.AttributionConfidence == "reported_context" && s.Module != "" && s.Workflow != ""
	}
	return false
}
func (s *Scorer) subjectLearningAllowed(subject *Subject) bool {
	return !s.cfg.RequireAuthenticatedIdentity || AuthenticatedSubject(subject)
}

// ProfileKey is the canonical identity used by scoring and persistence.
// Binary is retained separately for readable alerts. Unattributed legacy
// windows never match an attributed application's profile.
func ProfileKey(w *Window) string {
	if w.Subject == nil {
		if strings.HasPrefix(w.Binary, "subject-v1:") || strings.HasPrefix(w.Binary, "legacy-v1:") {
			return "legacy-v1:" + base64.RawURLEncoding.EncodeToString([]byte(w.Binary))
		}
		return w.Binary
	}
	raw, _ := json.Marshal(struct {
		Subject Subject `json:"subject"`
		Binary  string  `json:"binary"`
	}{*w.Subject, w.Binary})
	return "subject-v1:" + base64.RawURLEncoding.EncodeToString(raw)
}

func cloneSubject(s *Subject) *Subject {
	if s == nil {
		return nil
	}
	copy := *s
	return &copy
}
