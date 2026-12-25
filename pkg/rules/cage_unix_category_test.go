package rules

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// In the default visibility mode a non-hard_deny rule only adds to a chain
// score and raises no alert: a caged workload connecting to an unlisted or
// host-authority unix socket is a definitive fact and must be emitted directly.
func TestUnixConnectRulesAreEmittedDirectly(t *testing.T) {
	core, err := LoadDir("../../ruleset/core")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range core {
		if r.ID == "workload_unix_connect_unlisted" || r.ID == "workload_unix_connect_high_risk" {
			seen++
			if r.Category != model.CategoryHardDeny {
				t.Errorf("%s category = %v, want hard_deny", r.ID, r.Category)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("found %d of the 2 unix connect rules", seen)
	}
}
