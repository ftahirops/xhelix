package rules

import (
	"sort"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// shippedRuleDirs are the ruleset dirs holding CEL event rules.
var shippedRuleDirs = []string{"../../ruleset/core", "../../ruleset/dlcf", "../../ruleset/iocs"}

func loadShipped(t *testing.T) *Engine {
	t.Helper()
	var all []model.Rule
	for _, d := range shippedRuleDirs {
		rs, err := LoadDir(d)
		if err != nil {
			t.Fatalf("load %s: %v", d, err)
		}
		all = append(all, rs...)
	}
	eng, err := NewEngine(func(model.Alert) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(all); err != nil {
		t.Fatal(err)
	}
	return eng
}

// evalRaw evaluates one rule without rate limiting.
func evalRaw(t *testing.T, eng *Engine, id string, ev model.Event) (bool, error) {
	t.Helper()
	for _, c := range eng.compiled {
		if c.rule.ID != id {
			continue
		}
		out, _, err := c.program.Eval(buildVars(ev, nil))
		if err != nil {
			return false, err
		}
		return out.Value() == true, nil
	}
	t.Fatalf("rule %s not loaded", id)
	return false, nil
}

// A rule that indexes an absent tag errors ("no such key") and silently never
// fires. Every shipped rule must evaluate WITHOUT error on events with no tags.
func TestShippedRulesDoNotErrorOnMissingTags(t *testing.T) {
	eng := loadShipped(t)
	var bad []string
	for _, sensor := range []string{"", "ebpf.net", "fim", "ebpf.proc"} {
		ev := model.NewEvent(sensor, model.SeverityWarn)
		for _, c := range eng.compiled {
			if _, _, err := c.program.Eval(buildVars(ev, nil)); err != nil {
				bad = append(bad, c.rule.ID+" ["+sensor+"]: "+err.Error())
			}
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Errorf("%d rule evaluations error on missing tags:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}
