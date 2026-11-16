package model

import (
	"strings"
	"testing"
)

func TestStatementShapeRefinesStatisticsButNotPermissionIdentity(t *testing.T) {
	event := Event{
		Sensor:    "runtime.adapter",
		Execution: &ExecutionContext{Authenticated: true},
		Workload:  &WorkloadContext{Authenticated: true},
		Tags: map[string]string{
			"kind": "runtime_operation", "runtime_operation_kind": "database", "runtime_outcome": "success",
			"db_system": "postgres", "db_name": "app", "db_principal": "reader", "db_object": "orders", "db_verb": "SELECT",
		},
	}
	first := event
	first.Tags = cloneTags(event.Tags)
	first.Tags["db_statement_shape"] = strings.Repeat("a", 64)
	second := event
	second.Tags = cloneTags(event.Tags)
	second.Tags["db_statement_shape"] = strings.Repeat("b", 64)
	_, firstPermission, firstOK := RuntimeFeature(first)
	_, secondPermission, secondOK := RuntimeFeature(second)
	if !firstOK || !secondOK || firstPermission != secondPermission {
		t.Fatal("query shape changed the approved-permission feature")
	}
	firstMeasurement, firstStat, firstOK := RuntimeDatabaseMeasurement(first)
	secondMeasurement, secondStat, secondOK := RuntimeDatabaseMeasurement(second)
	if !firstOK || !secondOK || firstStat == secondStat || firstMeasurement.ResourceKey() == secondMeasurement.ResourceKey() {
		t.Fatal("query shape did not refine database statistical identity")
	}
	second.Tags["db_statement_shape"] = "not-a-sha256"
	if _, _, ok := RuntimeDatabaseMeasurement(second); ok {
		t.Fatal("malformed query shape accepted")
	}
}

func cloneTags(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
