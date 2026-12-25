package pipeline

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestRelayShedRaisesAlert(t *testing.T) {
	var alerts []model.Alert
	cp := NewCagePivot()
	cp.emit = func(a model.Alert) { alerts = append(alerts, a) }
	cp.relayShed("app1", 7)
	if len(alerts) != 1 || alerts[0].RuleID != "cage.relay_lookup_shed" || alerts[0].Event.Tags["cage_workload"] != "app1" {
		t.Fatalf("alerts: %+v", alerts)
	}
}
