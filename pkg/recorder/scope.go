package recorder

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/xhelix/xhelix/pkg/model"
)

// recordingApp keeps durable row identity consistent with authenticated scope.
// Raw labels remain a legacy diagnostic fallback only.
func recordingApp(e model.Event) string {
	if e.Workload != nil && e.Workload.Authenticated {
		return e.Workload.Application
	}
	return e.Tags["app_id"]
}

func scopeFromEvent(e model.Event) string {
	if assessment := model.AssessAttribution(e); assessment.Learnable && assessment.Confidence == "process_bound" {
		w := e.Workload
		raw, _ := json.Marshal(struct {
			Version                                             int
			Organization, Tenant, Application, DeploymentDigest string
			Generation                                          uint64
			Role, BindingRole, Fidelity                         string
		}{2, w.Organization, w.Tenant, w.Application, w.DeploymentDigest, w.Generation, w.Role, w.BindingRole, "process_observed"})
		return string(raw)
	}
	if e.Execution == nil || !e.Execution.Authenticated || e.Workload == nil || !e.Workload.Authenticated {
		return ""
	}
	w, c := e.Workload, e.Execution
	raw, _ := json.Marshal(struct {
		Organization, Tenant, Application, DeploymentDigest string
		Generation                                          uint64
		Role, Module, Workflow, Kind, Adapter, Fidelity     string
		BindingRole                                         string `json:"BindingRole,omitempty"`
	}{w.Organization, w.Tenant, w.Application, w.DeploymentDigest, w.Generation, w.Role, c.Module, c.Workflow, c.Kind, c.Adapter, "adapter_reported", w.BindingRole})
	return string(raw)
}
func chainShapeHash(c Chain) string {
	if c.ScopeJSON == "" {
		return ShapeHash(c.Edges)
	}
	ids := map[string]bool{}
	for _, e := range c.Edges {
		ids[edgeID(e)] = true
	}
	keys := []string{}
	for id := range ids {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	raw, _ := json.Marshal(struct {
		Scope string
		Edges []string
	}{c.ScopeJSON, keys})
	h := sha256.Sum256(append([]byte("xhelix.recorder.scoped-shape.v1\x00"), raw...))
	return "scope-v1:" + hex.EncodeToString(h[:])
}
