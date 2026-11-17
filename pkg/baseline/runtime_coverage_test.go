package baseline

import (
	"fmt"
	"github.com/xhelix/xhelix/pkg/model"
	"strings"
	"testing"
	"time"
)

func TestExternalResourceHealthBlocksLearningAndReview(t *testing.T) {
	healthy := true
	s := NewScorer(ScorerConfig{ExternalHealth: func() error {
		if !healthy {
			return fmt.Errorf("shared inventory capacity rejected")
		}
		return nil
	}})
	e := model.Event{Image: "nginx", Time: time.Now().UTC()}
	if err := s.EventLearningAllowed(e); err != nil {
		t.Fatalf("healthy external budget blocked learning: %v", err)
	}
	healthy = false
	if err := s.EventLearningAllowed(e); err == nil || !strings.Contains(err.Error(), "resource health degraded") {
		t.Fatalf("degraded external budget did not block event learning: %v", err)
	}
	review := s.Review()
	if review.Ready || !strings.Contains(strings.Join(review.Blockers, " "), "external resource health degraded") {
		t.Fatalf("degraded external budget did not block review/sealing: %+v", review)
	}
}

func coverageEvent(stage, id string, at time.Time) model.Event {
	return model.Event{Image: "runtime-adapter:orders-go", Sensor: "runtime.adapter", Time: at,
		Tags:      map[string]string{"app_id": "shop", "tenant_id": "a", "deployment_digest": "release", "phase": "request", "learnable": "true", "kind": "runtime_" + stage, "runtime_operation_kind": "secret", "secret_id": "db/reader", "secret_purpose": "query", "secret_provider": "broker"},
		Workload:  &model.WorkloadContext{Authenticated: true, Application: "shop", Tenant: "a", Organization: "org", Generation: 1, DeploymentDigest: "release"},
		Execution: &model.ExecutionContext{Authenticated: true, LearningAllowed: true, Key: id, Kind: "request", Workflow: "GET /orders", Module: "orders", Stage: stage, EndOutcome: "success"}}
}

func TestRuntimeWindowsRequireEveryExecutionToFinishCleanly(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	for _, scenario := range []string{"clean", "pending", "failure", "interrupted", "missing-begin"} {
		t.Run(scenario, func(t *testing.T) {
			a := NewAggregator(Config{})
			if scenario != "missing-begin" {
				a.Observe(coverageEvent("begin", "one", now))
			}
			a.Observe(coverageEvent("operation", "one", now.Add(time.Second)))
			if scenario == "clean" {
				a.Observe(coverageEvent("end", "one", now.Add(2*time.Second)))
			}
			if scenario == "failure" {
				e := coverageEvent("end", "one", now.Add(2*time.Second))
				e.Execution.EndOutcome = "error"
				a.Observe(e)
			}
			if scenario == "interrupted" {
				e := coverageEvent("operation", "one", now.Add(2*time.Second))
				e.Tags["learnable"] = "false"
				a.Observe(e)
				a.Observe(coverageEvent("end", "one", now.Add(3*time.Second)))
			}
			windows := a.FlushAll()
			if len(windows) != 1 || windows[0].RuntimeCoverage == nil {
				t.Fatal("lost runtime observations", windows)
			}
			if windowEvidenceEligible(windows[0]) != (scenario == "clean") {
				t.Fatalf("wrong admission: %+v", windows[0].RuntimeCoverage)
			}
			if windows[0].Syscalls["runtime.adapter"] == 0 {
				t.Fatal("missing raw observation")
			}
			if s := a.Stats(); s.MemoryBytes != 0 || s.RuntimeActive != 0 {
				t.Fatal("retention leaked", s)
			}
		})
	}
}

func TestOverlappingRuntimeExecutionsDoNotClearEachOthersPendingGate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{})
	a.Observe(coverageEvent("begin", "a", now))
	a.Observe(coverageEvent("begin", "b", now))
	a.Observe(coverageEvent("end", "a", now.Add(time.Second)))
	for _, w := range a.tracks {
		if w.RuntimeCoverage.Pending != 1 || w.RuntimeCoverage.Completed != 1 || windowEvidenceEligible(w) {
			t.Fatal(w.RuntimeCoverage)
		}
	}
	a.Observe(coverageEvent("end", "b", now.Add(2*time.Second)))
	windows := a.FlushAll()
	if len(windows) != 1 || !windowEvidenceEligible(windows[0]) || windows[0].RuntimeCoverage.Completed != 2 || windows[0].RuntimeCoverage.SuccessfulEnds != 2 {
		t.Fatal("clean overlap not admitted", windows)
	}
}

func TestLongRunningExecutionCountsOnceInItsCompletionHour(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{})
	a.Observe(coverageEvent("begin", "long", start.Add(time.Minute)))
	for at := start.Add(10 * time.Minute); at.Before(start.Add(2*time.Hour + 5*time.Minute)); at = at.Add(9 * time.Minute) {
		a.Observe(coverageEvent("operation", "long", at))
	}
	a.Observe(coverageEvent("end", "long", start.Add(2*time.Hour+5*time.Minute)))
	windows := a.FlushAll()
	if len(windows) != 3 {
		t.Fatalf("expected one touched window per hour, got %d", len(windows))
	}
	var completed, ends uint64
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1})
	for _, w := range windows {
		if w.RuntimeCoverage == nil || w.RuntimeCoverage.Version != 2 || !windowEvidenceEligible(w) {
			t.Fatalf("long execution window lost clean completion evidence: %+v", w.RuntimeCoverage)
		}
		completed += w.RuntimeCoverage.Completed
		ends += w.RuntimeCoverage.SuccessfulEnds
		s.Score(w, start.Add(4*time.Hour))
	}
	if completed != 3 || ends != 1 {
		t.Fatalf("one execution was not distinguished from touched windows: completion_markers=%d successful_ends=%d", completed, ends)
	}
	workflowID := ProfileKey(&Window{Binary: "runtime-adapter:orders-go", Subject: SubjectFromEvent(coverageEvent("begin", "profile", start))})
	measurement, ok := s.Review().WorkflowMeasurements[workflowID]
	if !ok || measurement.SuccessfulExecutions != 1 || measurement.SuccessfulWindows != 1 {
		t.Fatalf("long execution inflated or lost measured workflow support: %+v", measurement)
	}
}

func TestLateFailureInvalidatesAllUnflushedHoursOfExecution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour).Add(59*time.Minute + 50*time.Second)
	a := NewAggregator(Config{})
	a.Observe(coverageEvent("begin", "one", now))
	a.Observe(coverageEvent("operation", "one", now.Add(20*time.Second)))
	e := coverageEvent("operation", "one", now.Add(21*time.Second))
	e.Tags["learning_exclusion"] = "unexpected resource"
	e.Tags["learnable"] = "false"
	a.Observe(e)
	a.Observe(coverageEvent("end", "one", now.Add(22*time.Second)))
	windows := a.FlushAll()
	if len(windows) != 2 {
		t.Fatal(len(windows))
	}
	for _, w := range windows {
		if windowEvidenceEligible(w) || !w.RuntimeCoverage.Rejected {
			t.Fatal("pre-failure hour admitted", w.RuntimeCoverage)
		}
	}
}

func TestFlushedRuntimeEvidenceCannotBecomeCleanAfterLateEnd(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{KeepHours: 1})
	a.Observe(coverageEvent("begin", "one", now))
	a.Observe(coverageEvent("operation", "one", now.Add(time.Second)))
	flushed := a.FlushReady(now.Add(2 * time.Hour))
	if len(flushed) != 1 || windowEvidenceEligible(flushed[0]) {
		t.Fatal("partial flush eligible")
	}
	before := *flushed[0].RuntimeCoverage
	a.Observe(coverageEvent("end", "one", now.Add(2*time.Hour)))
	if *flushed[0].RuntimeCoverage != before {
		t.Fatal("emitted observation mutated by later execution")
	}
	for _, w := range a.FlushAll() {
		if windowEvidenceEligible(w) {
			t.Fatal("late end recreated completed coverage")
		}
	}
}

func TestMissingAggregationEventAndCapacityInvalidateEarlierRuntimeEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour).Add(59*time.Minute + 50*time.Second)
	a := NewAggregator(Config{MaxWindows: 1})
	a.Observe(coverageEvent("begin", "one", now))
	a.Observe(coverageEvent("operation", "one", now.Add(20*time.Second))) // new hour has no capacity
	a.Observe(coverageEvent("end", "one", now.Add(21*time.Second)))
	windows := a.FlushAll()
	if len(windows) != 1 || windowEvidenceEligible(windows[0]) || !windows[0].RuntimeCoverage.Rejected {
		t.Fatal("missing operation hidden by clean end", windows)
	}
	if s := a.Stats(); s.MemoryBytes != 0 || s.DroppedEvents == 0 || s.RuntimeDropped == 0 {
		t.Fatal(s)
	}

	a = NewAggregator(Config{MaxBytes: 8192})
	for i := 0; i < 30; i++ {
		a.Observe(coverageEvent("begin", fmt.Sprint(i), now))
	}
	if s := a.Stats(); s.MemoryBytes > 8192 || s.DroppedEvents == 0 {
		t.Fatal("runtime state escaped shared budget", s)
	}
	a.FlushAll()
	if s := a.Stats(); s.MemoryBytes != 0 || s.RuntimeActive != 0 {
		t.Fatal("runtime state leaked", s)
	}
}

func TestRuntimeCoverageGatesLearningWithoutHidingNovelOperations(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{})
	a.Observe(coverageEvent("begin", "a", now))
	a.Observe(coverageEvent("operation", "a", now))
	a.Observe(coverageEvent("end", "a", now))
	clean := a.FlushAll()[0]
	s := NewScorer(ScorerConfig{WarmupHours: 1, HysteresisN: 1, MinFeatureClasses: 1})
	s.Score(clean, now)
	// A partial future window must score against existing expectations, without
	// extending the envelope or its support counters.
	partial := *clean
	partial.Hour = now.Add(2 * time.Hour)
	partial.RuntimeCoverage = &RuntimeCoverage{Version: 1, Pending: 1}
	partial.Syscalls = map[string]uint64{"unexpected": 1}
	before := s.baselines[ProfileKey(clean)].totalWindows
	v := s.Score(&partial, partial.Hour)
	if v == nil || !v.LearningFrozen || !v.EvidenceIncomplete || len(v.NewSyscalls) != 1 {
		t.Fatal("partial execution hid novelty", v)
	}
	if b := s.baselines[ProfileKey(clean)]; b.totalWindows != before {
		t.Fatal("partial execution inflated support")
	}
	if _, ok := s.baselines[ProfileKey(clean)].syscalls["unexpected"]; ok {
		t.Fatal("partial execution trained permissions")
	}
	// Completed v1 records lack successful-end evidence. Preserve their
	// observations for comparison, but do not let them expand any baseline.
	legacyComplete := *clean
	legacyComplete.Hour = now.Add(3 * time.Hour)
	legacyComplete.RuntimeCoverage = &RuntimeCoverage{Version: 1, Completed: 1}
	legacyComplete.Syscalls = map[string]uint64{"legacy-only": 1}
	v = s.Score(&legacyComplete, legacyComplete.Hour)
	if v == nil || !v.LearningFrozen || len(v.NewSyscalls) != 1 || v.NewSyscalls[0] != "legacy-only" {
		t.Fatal("completed v1 observation was not score-only", v)
	}
	if b := s.baselines[ProfileKey(clean)]; b.totalWindows != before {
		t.Fatal("completed v1 observation inflated baseline support")
	}
	if _, ok := s.baselines[ProfileKey(clean)].syscalls["legacy-only"]; ok {
		t.Fatal("completed v1 observation trained permissions")
	}
	// Legacy runtime history without lifecycle markers is ineligible too.
	legacy := *clean
	legacy.RuntimeCoverage = nil
	if windowEvidenceEligible(&legacy) {
		t.Fatal("legacy markerless runtime treated as complete")
	}
}

func TestCompletedRuntimeCoverageV1IsScoreOnlyEvidence(t *testing.T) {
	w := &Window{Binary: "runtime-adapter:go", Subject: &Subject{Application: "app", Fidelity: "adapter_reported"}, Events: 2, RuntimeCoverage: &RuntimeCoverage{Version: 1, Completed: 1}}
	if windowEvidenceEligible(w) {
		t.Fatal("v1 runtime evidence admitted for learning")
	}
	if runtimeEvidenceIncomplete(w) {
		t.Fatal("valid v1 observation should remain available for scoring")
	}
}

func TestRuntimeRateScoringContinuesWithoutLearningPendingWindow(t *testing.T) {
	d := NewRateDetector(RateConfig{MinHistory: 2, MinAbsoluteEvents: 20, SigmaThreshold: 2})
	now := time.Now().UTC().Truncate(time.Hour)
	w := &Window{Binary: "runtime-adapter:go", Subject: &Subject{Application: "app", Fidelity: "adapter_reported"}, Hour: now, Events: 10, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 1, SuccessfulEnds: 1}}
	d.Observe(w)
	w.Hour = w.Hour.Add(time.Hour)
	d.Observe(w)
	for i := 0; i < 4; i++ {
		w.Hour = w.Hour.Add(time.Hour)
		w.Events = 100
		w.RuntimeCoverage = &RuntimeCoverage{Version: 2, Pending: 1}
		if d.Observe(w) == nil {
			t.Fatal("pending spike went undetected")
		}
	}
	if tr := d.tracks[ProfileKey(w)]; tr.count != 2 || tr.mean != 10 {
		t.Fatal("pending requests trained statistical expectations", tr)
	}
}

func BenchmarkRuntimeCoverageCompletedExecution(b *testing.B) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{})
	begin := coverageEvent("begin", "execution", now)
	operation := coverageEvent("operation", "execution", now)
	end := coverageEvent("end", "execution", now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.Observe(begin)
		a.Observe(operation)
		a.Observe(end)
	}
}
