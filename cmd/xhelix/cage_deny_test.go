package main

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// The repeated-denials alert must reach the operator: the verdict router
// would otherwise swallow it as an unscored weak signal (it has no lineage).
func TestCageDenyAlertBypassesVerdictScoring(t *testing.T) {
	ev := model.NewEvent("cage.deny", model.SeverityWarn)
	if !isCageDenyAlert(model.Alert{Event: ev, RuleID: "workload_cage_repeated_denials"}) {
		t.Fatal("the repeated-denials alert must bypass lineage scoring")
	}
	if !isCageDenyAlert(model.Alert{Event: ev, RuleID: "workload_cage_twin_refusals"}) {
		t.Fatal("the twin-refusals alert must bypass lineage scoring")
	}
	other := model.NewEvent("ebpf.net", model.SeverityWarn)
	if isCageDenyAlert(model.Alert{Event: other, RuleID: "workload_cage_repeated_denials"}) {
		t.Fatal("a forged alert from another sensor bypassed scoring")
	}
	if isCageDenyAlert(model.Alert{Event: ev, RuleID: "some_other_rule"}) {
		t.Fatal("another rule on the cage.deny sensor bypassed scoring")
	}
}

func TestCageDenyJudgeIsAnUntypedNilWithoutALedger(t *testing.T) {
	cageDenyLedger.Store(nil)
	if cageDenyJudge() != nil {
		t.Fatal("no ledger must mean no judge (a typed nil would be called)")
	}
}
