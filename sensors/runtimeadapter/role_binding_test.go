//go:build linux

package runtimeadapter

import (
	"context"
	"testing"
	"time"
)

func TestRolePartitionSurvivesSignedSocketAndDispatchRevalidation(t *testing.T) {
	_, reporter, out, registry := transportFixtureWithRole(t, "web")
	ctx, err := reporter.Begin(context.Background(), "request", "GET /orders", "orders")
	if err != nil {
		t.Fatal(err)
	}
	if err := reporter.End(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case e := <-out:
			if e.Workload == nil || e.Workload.BindingRole != "web" || e.Workload.Role != "web" {
				t.Fatal("role partition lost in transport")
			}
			if err := registry.RevalidateReportedEvent(&e); err != nil {
				t.Fatal("role dispatch denied", err)
			}
			if e.Workload.BindingRole != "web" {
				t.Fatal("role partition changed at dispatch")
			}
		case <-time.After(time.Second):
			t.Fatal("missing role-scoped runtime event")
		}
	}
}
