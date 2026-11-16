package recorder

import (
	"fmt"
	"github.com/xhelix/xhelix/pkg/model"
	"testing"
	"time"
)

func runtimeEvent(stage, chain string, at time.Time) model.Event {
	e := evChain("runtime.adapter", "", chain, "app", map[string]string{"kind": "runtime_" + stage, "root_type": "runtime_request", "learnable": "true"}, at)
	e.Execution = &model.ExecutionContext{Authenticated: true, Stage: stage, Key: chain, Module: "orders", Workflow: "GET /orders", Kind: "request"}
	e.Workload = &model.WorkloadContext{Authenticated: true, Application: "app", Tenant: "tenant"}
	if stage == "operation" {
		e.Tags["runtime_operation_kind"] = "secret"
		e.Tags["secret_id"] = "db"
		e.Tags["secret_purpose"] = "query"
		e.Tags["secret_provider"] = "broker"
	}
	return e
}

func TestRuntimeRequiresBeginAndCleanEnd(t *testing.T) {
	now := time.Now()
	a := NewAccumulator(time.Second)
	a.Observe(runtimeEvent("operation", "missing", now))
	a.Observe(runtimeEvent("end", "missing", now))
	a.Observe(runtimeEvent("begin", "clean", now))
	a.Observe(runtimeEvent("operation", "clean", now))
	if got := a.FlushIdle(now.Add(2 * time.Second)); len(got) != 0 {
		t.Fatal("idle request promoted before end")
	}
	a.Observe(runtimeEvent("end", "clean", now.Add(3*time.Second)))
	got := a.FlushIdle(now.Add(3 * time.Second))
	if len(got) != 1 || got[0].ChainID != "clean" || len(got[0].Edges) != 1 {
		t.Fatalf("clean completion not preserved: %+v", got)
	}
	if s := a.Stats(); s.Active != 0 || s.Bytes != 0 {
		t.Fatal(s)
	}
}

func TestRuntimeExclusionAfterIdleCannotLeaveLearningEvidence(t *testing.T) {
	now := time.Now()
	a := NewAccumulator(time.Second)
	r := New(a, nil)
	r.Observe(runtimeEvent("begin", "bad", now))
	r.Observe(runtimeEvent("operation", "bad", now))
	if got := a.FlushIdle(now.Add(2 * time.Second)); len(got) != 0 {
		t.Fatal("partial persisted")
	}
	bad := runtimeEvent("operation", "bad", now.Add(3*time.Second))
	bad.Tags["learnable"] = "false"
	bad.Tags["learning_exclusion"] = "suspicious access"
	r.Observe(bad)
	// Even if later pipeline tags incorrectly claim clean, begin was discarded.
	r.Observe(runtimeEvent("operation", "bad", now.Add(4*time.Second)))
	r.Observe(runtimeEvent("end", "bad", now.Add(5*time.Second)))
	if got := a.FlushAll(); len(got) != 0 {
		t.Fatal("excluded execution recreated", got)
	}
}

func TestRuntimeAbandonedShutdownAndExpiredExecutionAreNotEvidence(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		a := NewAccumulator(time.Second)
		now := time.Now()
		a.Observe(runtimeEvent("begin", "lost", now))
		a.Observe(runtimeEvent("operation", "lost", now))
		var got []Chain
		if shutdown {
			got = a.FlushAll()
		} else {
			got = a.FlushIdle(now.Add(11 * time.Minute))
		}
		if len(got) != 0 {
			t.Fatal("incomplete execution persisted")
		}
		a.Observe(runtimeEvent("operation", "lost", now.Add(12*time.Minute)))
		a.Observe(runtimeEvent("end", "lost", now.Add(12*time.Minute)))
		if got := a.FlushAll(); len(got) != 0 {
			t.Fatal("late end repaired lost begin")
		}
		if s := a.Stats(); s.Active != 0 || s.Bytes != 0 || s.Dropped != 1 {
			t.Fatal(s)
		}
	}
}

func TestRuntimeAccumulatorCapacityAndByteAccounting(t *testing.T) {
	a := NewAccumulator(time.Second)
	now := time.Now()
	for i := 0; i < 4097; i++ {
		a.Observe(runtimeEvent("begin", fmt.Sprint(i), now))
	}
	if s := a.Stats(); s.Active != 4096 || s.Bytes > 16<<20 || s.Dropped != 1 {
		t.Fatal(s)
	}
	if chains := a.FlushAll(); len(chains) != 0 {
		t.Fatal("capacity evidence flushed incomplete")
	}
	if s := a.Stats(); s.Active != 0 || s.Bytes != 0 {
		t.Fatal(s)
	}
	a.Observe(runtimeEvent("begin", "many", now))
	for i := 0; i < 257; i++ {
		e := runtimeEvent("operation", "many", now)
		e.Tags["secret_id"] = fmt.Sprint(i)
		a.Observe(e)
	}
	a.Observe(runtimeEvent("end", "many", now))
	if chains := a.FlushAll(); len(chains) != 0 {
		t.Fatal("edge overflow recreated truncated shape")
	}
	if s := a.Stats(); s.Bytes != 0 || s.Active != 0 {
		t.Fatal(s)
	}
}

func TestRuntimeAdmissionInterruptionDiscardsExecution(t *testing.T) {
	a := NewAccumulator(time.Second)
	r := New(a, nil)
	now := time.Now()
	r.Observe(runtimeEvent("begin", "window", now))
	skipped := runtimeEvent("operation", "window", now)
	skipped.Tags["learnable"] = "false"
	r.Observe(skipped)
	r.Observe(runtimeEvent("operation", "window", now))
	r.Observe(runtimeEvent("end", "window", now))
	if got := a.FlushAll(); len(got) != 0 {
		t.Fatal("partially admitted execution learned")
	}
}
