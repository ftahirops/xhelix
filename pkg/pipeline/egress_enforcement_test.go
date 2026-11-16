package pipeline

import (
	"context"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestUnavailableScopedEgressBackendIsReportedAsFailed(t *testing.T) {
	backend, _ := egressguard.SelectBackend(egressguard.ModeEnforce)
	guard := egressguard.NewGuard(backend, nil, egressguard.ModeEnforce)
	var alerts []model.Alert
	p := &Pipeline{EgressGuard: guard, Emit: func(alert model.Alert) { alerts = append(alerts, alert) }}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.Time = time.Now().UTC()
	ev.CGroupID = 123
	ev.Tags["kind"] = "net_connect"
	ev.Tags["app_role"] = "nginx-reverse-proxy"
	ev.Tags["dst_ip"] = "203.0.113.5"
	ev.Tags["dst_port"] = "443"
	p.Handle(context.Background(), ev)

	if ev.Tags["egress_decision"] != "deny" {
		t.Fatalf("expected policy decision to remain visible: %v", ev.Tags)
	}
	if ev.Tags["egress_enforcement_state"] != "failed" || ev.Tags["egress_enforcement_error"] == "" {
		t.Fatalf("unavailable enforcement was represented as success: %v", ev.Tags)
	}
	if len(alerts) != 1 || alerts[0].RuleID != "egressguard.enforcement_failed" {
		t.Fatalf("missing honest enforcement-failure alert: %+v", alerts)
	}
}
