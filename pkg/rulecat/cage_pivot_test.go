package rulecat

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// The cage-pivot alerts are raised from Go with no YAML rule. An unclassified
// id resolves to weak_signal, which visibility mode never shows: the shipped
// runtime map must classify them.
func TestCagePivotAlertsAreClassified(t *testing.T) {
	r := NewResolver()
	if err := r.AddRuntimeFile("../../ruleset/runtime_categories.yaml"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"cage.loopback_relay", "cage.dns_tunnel"} {
		if !r.Known(id) || r.Category(id) != model.CategoryHardDeny {
			t.Errorf("%s: known=%v category=%v, want hard_deny", id, r.Known(id), r.Category(id))
		}
	}
}
