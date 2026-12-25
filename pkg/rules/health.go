package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/google/cel-go/common/types"

	"github.com/xhelix/xhelix/pkg/model"
)

// HealthIssue is one rule whose match expression ERRORS at evaluation time
// (as opposed to evaluating to false). Such a rule can never fire. Eval
// swallows these errors, so without this check a dead rule is invisible.
type HealthIssue struct {
	RuleID string
	Err    string
}

var (
	tagIndexRe  = regexp.MustCompile(`tags\[\s*"([A-Za-z0-9_.\-]+)"\s*\]`)
	tagDotRe    = regexp.MustCompile(`tags\.([A-Za-z_][A-Za-z0-9_]*)`)
	tagEqLitRe  = regexp.MustCompile(`tags\[\s*"([A-Za-z0-9_.\-]+)"\s*\]\s*==\s*"([^"]*)"`)
	sensorLitRe = regexp.MustCompile(`event\.sensor\s*(?:==\s*"([^"]*)"|\.startsWith\(\s*"([^"]*)"\s*\))`)
	sensorInRe  = regexp.MustCompile(`event\.sensor\s+in\s+\[([^\]]*)\]`)
	strLitRe    = regexp.MustCompile(`"([^"]*)"`)
)

// referencedTags lists every tag name a match expression reads.
func referencedTags(expr string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, m := range tagIndexRe.FindAllStringSubmatch(expr, -1) {
		add(m[1])
	}
	for _, m := range tagDotRe.FindAllStringSubmatch(expr, -1) {
		add(m[1])
	}
	sort.Strings(out)
	return out
}

func referencedSensors(expr string) []string {
	var out []string
	for _, m := range sensorLitRe.FindAllStringSubmatch(expr, -1) {
		if m[1] != "" {
			out = append(out, m[1])
		} else if m[2] != "" {
			out = append(out, m[2])
		}
	}
	for _, m := range sensorInRe.FindAllStringSubmatch(expr, -1) {
		for _, l := range strLitRe.FindAllStringSubmatch(m[1], -1) {
			out = append(out, l[1])
		}
	}
	return out
}

// syntheticEvents builds events "of the rule's kind": every tag the rule
// reads is present (so a missing-key error is not mistaken for a dead
// rule), the sensor takes each literal the rule compares it to, and each
// tag is tried both as a numeric string and as the literal the rule
// compares it to, so guards like `tags["kind"] == "x" && int(...)` are
// actually passed and the guarded sub-expression is reached.
func syntheticEvents(expr string) []model.Event {
	tags := referencedTags(expr)
	sensors := referencedSensors(expr)
	if len(sensors) == 0 {
		sensors = []string{"synthetic"}
	}
	lits := map[string]string{}
	for _, m := range tagEqLitRe.FindAllStringSubmatch(expr, -1) {
		if _, ok := lits[m[1]]; !ok {
			lits[m[1]] = m[2]
		}
	}
	var evs []model.Event
	for _, s := range sensors {
		for _, mode := range []string{"num", "lit"} {
			ev := model.NewEvent(s, model.SeverityWarn)
			ev.Host = "h"
			ev.Comm = "c"
			ev.Image = "/usr/bin/c"
			ev.PID = 1000
			ev.ParentPID = 1
			ev.ProcTree = []model.ProcNode{
				{PID: 1000, Comm: "c", Image: "/usr/bin/c"},
				{PID: 1, Comm: "p", Image: "/usr/bin/p"},
			}
			for _, tg := range tags {
				switch {
				case mode == "lit" && lits[tg] != "":
					ev.Tags[tg] = lits[tg]
				default:
					ev.Tags[tg] = "1"
				}
			}
			// literal-compared tags always take their literal in "num" mode
			// too, so guards pass while the other tags stay numeric.
			if mode == "num" {
				for tg, l := range lits {
					ev.Tags[tg] = l
				}
			}
			ev.Tags["path"] = "/tmp/x"
			ev.Rule = mode // smuggled to CheckHealth, not read by rules
			evs = append(evs, ev)
		}
	}
	return evs
}

func isMissingKey(err error) bool {
	m := err.Error()
	return strings.Contains(m, "no such key") || strings.Contains(m, "no such attribute")
}

// CheckHealth evaluates every rule against synthetic events of its kind and
// reports rules whose expression errors (cannot ever fire). A missing-key
// error is ignored because the synthetic events carry every referenced tag.
func CheckHealth(rs []model.Rule) ([]HealthIssue, error) {
	eng, err := NewEngine(func(model.Alert) {})
	if err != nil {
		return nil, err
	}
	var issues []HealthIssue
	for i := range rs {
		r := rs[i]
		if err := eng.Load([]model.Rule{r}); err != nil {
			issues = append(issues, HealthIssue{RuleID: r.ID, Err: "compile: " + err.Error()})
			continue
		}
		eng.mu.RLock()
		prg := eng.compiled[0].program
		eng.mu.RUnlock()
		var firstErr error
		for _, ev := range syntheticEvents(r.Match) {
			out, _, err := prg.Eval(buildVars(ev, nil))
			if err != nil {
				// "num" events carry numeric values for every non-literal
				// tag, so ANY error there is a real defect. In "lit" mode a
				// tag may hold a non-numeric literal, so only structural
				// errors (no such overload / undeclared) count.
				structural := strings.Contains(err.Error(), "overload") || strings.Contains(err.Error(), "undeclared")
				if !isMissingKey(err) && (ev.Rule == "num" || structural) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			if _, ok := out.(types.Bool); !ok && firstErr == nil {
				firstErr = fmt.Errorf("non-bool result %T", out)
			}
		}
		if firstErr != nil {
			issues = append(issues, HealthIssue{RuleID: r.ID, Err: firstErr.Error()})
		}
	}
	return issues, nil
}
