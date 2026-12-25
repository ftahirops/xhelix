package main

import (
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/rules"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
)

// ruleEngineState is the running rule engine, read by the telemetry health
// reply and the loss monitor. A rule that errors while matching (missing map
// key, bad cast) is loaded but never fires for those events; the engine counts
// it and this surfaces it.
var ruleEngineState atomic.Pointer[rules.Engine]

// addRuleEvalHealth adds the rule-evaluation health to telemetry.health.
func addRuleEvalHealth(out map[string]any) {
	if e := ruleEngineState.Load(); e != nil {
		out["rule_eval"] = e.Health()
	}
}

// ruleEvalCounters is the loss-monitor view: evaluations vs match-time errors.
func ruleEvalCounters() []telemetryhealth.Counter {
	e := ruleEngineState.Load()
	if e == nil {
		return nil
	}
	h := e.Health()
	return []telemetryhealth.Counter{{Name: "rules:eval", Total: h.Evaluations, Lost: h.Errors}}
}
