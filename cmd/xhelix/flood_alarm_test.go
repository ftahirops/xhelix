package main

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

func TestFloodShedAlert(t *testing.T) {
	f := sensors.FloodHealth{Alarms: 1, Suppressed: 4, Last: sensors.FloodAlarm{At: time.Unix(5, 0), WindowSeconds: 5, ShedLow: 1200, ShedKernelLow: 1000, ShedConsumerLow: 200}}
	a := floodShedAlert("ebpf", sensors.Health{}, f)
	if a.RuleID != floodShedRule || !isTelemetryHealthAlert(a) {
		t.Fatalf("rule=%s operational=%v", a.RuleID, isTelemetryHealthAlert(a))
	}
	if a.Event.Severity != model.SeverityWarn || a.Event.Tags["shed_low"] != "1200" || a.Event.Tags["high_priority_drops_total"] != "0" {
		t.Fatalf("%+v", a.Event.Tags)
	}
	b := floodShedAlert("ebpf", sensors.Health{HighPriorityDropsTotal: 3}, f)
	if b.Event.Severity != model.SeverityHigh {
		t.Fatal("high-priority loss must raise severity")
	}
}
