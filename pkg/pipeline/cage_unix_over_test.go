package pipeline

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

// A flood of decoy unix connects that exhausted the per-workload report budget
// is attributed to the workload from the slice id the sensor carries.
func TestEnrichCageWorkloadUnixOverBudget(t *testing.T) {
	p := &Pipeline{CageWorkloads: &CageWorkloadResolver{
		ByCgroupPath: func(string) (string, bool) { return "", false },
		BySliceID: func(id uint64) (string, bool) {
			if id == 777 {
				return "app1", true
			}
			return "", false
		},
	}}
	ev := model.NewEvent("ebpf.unix", model.SeverityHigh)
	ev.Tags["kind"], ev.Tags["src_slice_id"], ev.Tags["cage_workload"] = "unix_over_budget", "777", "forged"
	p.enrichCageWorkload(&ev)
	if ev.Tags["cage_workload"] != "app1" {
		t.Fatalf("tags=%v", ev.Tags)
	}
	ev2 := model.NewEvent("ebpf.unix", model.SeverityHigh)
	ev2.Tags["kind"], ev2.Tags["src_slice_id"], ev2.Tags["cage_workload"] = "unix_over_budget", "999", "forged"
	p.enrichCageWorkload(&ev2)
	if ev2.Tags["cage_workload"] != "" {
		t.Fatalf("unknown slice tagged / forged tag kept: %v", ev2.Tags)
	}
}
