package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// Provenance fields are additive: absent for roots/older producers, so existing
// consumers of ProcNode JSON see no change.
func TestProcNodeProvenanceJSONBackwardCompatible(t *testing.T) {
	b, _ := json.Marshal(ProcNode{PID: 1, Comm: "init"})
	if strings.Contains(string(b), "parent_edge") || strings.Contains(string(b), "reparented") {
		t.Fatalf("empty provenance leaked into JSON: %s", b)
	}
	b, _ = json.Marshal(ProcNode{PID: 2, ParentEdge: "repaired", Reparented: true})
	if !strings.Contains(string(b), `"parent_edge":"repaired"`) || !strings.Contains(string(b), `"reparented":true`) {
		t.Fatalf("provenance missing: %s", b)
	}
	var old ProcNode
	if err := json.Unmarshal([]byte(`{"pid":5,"comm":"x","uid":0}`), &old); err != nil || old.ParentEdge != "" {
		t.Fatalf("old payload: %v %+v", err, old)
	}
}
