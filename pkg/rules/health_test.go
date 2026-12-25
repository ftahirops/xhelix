package rules

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestCheckHealthFlagsBareIntOfStringTag(t *testing.T) {
	bad := model.Rule{ID: "dead", Match: `int(event.tags["score"]) > 3`}
	good := model.Rule{ID: "alive", Match: `int(string(event.tags["score"])) > 3`}
	guarded := model.Rule{ID: "guarded", Match: `event.sensor == "fim" && event.tags["kind"] == "x" && int(string(event.tags["n"])) > 1`}
	issues, err := CheckHealth([]model.Rule{bad, good, guarded})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 || issues[0].RuleID != "dead" {
		t.Fatalf("want exactly the dead rule flagged, got %+v", issues)
	}
}

// A dead sub-expression behind a guard must still be found: the synthetic
// event takes the literal the guard compares against.
func TestCheckHealthReachesGuardedDeadExpression(t *testing.T) {
	r := model.Rule{ID: "guarded-dead", Match: `event.sensor == "fim" && event.tags["kind"] == "x" && int(event.tags["n"]) > 1`}
	issues, err := CheckHealth([]model.Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 1 {
		t.Fatalf("guarded dead rule not found: %+v", issues)
	}
}

func TestCheckHealthReportsCompileError(t *testing.T) {
	issues, _ := CheckHealth([]model.Rule{{ID: "syntax", Match: `event.sensor ==`}})
	if len(issues) != 1 {
		t.Fatalf("compile error not reported: %+v", issues)
	}
}

// Every shipped rule must be able to fire: none may error at match time.
func TestShippedRulesAreAllEvaluable(t *testing.T) {
	for _, dir := range []string{"../../ruleset/core"} {
		rs, err := LoadDir(dir)
		if err != nil {
			t.Logf("skip %s: %v", dir, err)
			continue
		}
		issues, err := CheckHealth(rs)
		if err != nil {
			t.Fatal(err)
		}
		for _, is := range issues {
			t.Errorf("%s: dead rule %s: %s", dir, is.RuleID, is.Err)
		}
	}
}
