package baseline

import (
	"fmt"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// RuntimeCoverage qualifies consistency of instrumented lifecycle reports,
// not independent coverage of all actual application operations. The source
// trust boundary remains adapter_reported even when every report is complete.
type RuntimeCoverage struct {
	Version        int    `json:"version"`
	Pending        uint64 `json:"pending"`
	Completed      uint64 `json:"completed"`
	SuccessfulEnds uint64 `json:"successful_ends,omitempty"`
	Rejected       bool   `json:"rejected"`
}

// addWorkflowMeasurement retains only clean authenticated execution counts.
// Workflow labels are adapter assertions; they remain scoped to the full
// Subject profile and do not establish that the application catalog is
// complete.
func addWorkflowMeasurement(b *binaryBaseline, w *Window) {
	if b == nil || w == nil || w.Subject == nil || strings.TrimSpace(w.Subject.Workflow) == "" || w.RuntimeCoverage == nil {
		return
	}
	c := w.RuntimeCoverage
	if c.Version != 2 || c.Pending != 0 || c.Rejected || c.Completed == 0 || c.Completed > w.Events || c.SuccessfulEnds == 0 || c.SuccessfulEnds > c.Completed || c.SuccessfulEnds > w.Events {
		if c.Version == 2 && (c.Completed > w.Events || c.SuccessfulEnds > c.Completed || c.SuccessfulEnds > w.Events) {
			b.incomplete = true
		}
		return
	}
	if ^uint64(0)-b.successfulWorkflowExecutions < c.SuccessfulEnds || b.successfulWorkflowWindows == ^uint64(0) {
		b.incomplete = true
		return
	}
	b.successfulWorkflowExecutions += c.SuccessfulEnds
	b.successfulWorkflowWindows++
}

// addLoadedWorkflowMeasurement deduplicates durable pre-seal records by exact
// profile and UTC hour. A duplicated history row cannot manufacture either
// another successful execution or another clean support window.
func addLoadedWorkflowMeasurement(b *binaryBaseline, w *Window, hours map[int64]uint64, entries *int) error {
	if b == nil || w == nil || w.Subject == nil || strings.TrimSpace(w.Subject.Workflow) == "" || w.RuntimeCoverage == nil {
		return nil
	}
	c := w.RuntimeCoverage
	if c.Version != 2 || c.Pending != 0 || c.Rejected || c.Completed == 0 || c.Completed > w.Events || c.SuccessfulEnds == 0 || c.SuccessfulEnds > c.Completed || c.SuccessfulEnds > w.Events {
		if c.Version == 2 && (c.Completed > w.Events || c.SuccessfulEnds > c.Completed || c.SuccessfulEnds > w.Events) {
			b.incomplete = true
		}
		return nil
	}
	if w.Hour.IsZero() || hours == nil || entries == nil {
		b.incomplete = true
		return fmt.Errorf("workflow coverage missing profile-hour identity")
	}
	hour := w.Hour.UTC().Truncate(time.Hour).Unix()
	prior, exists := hours[hour]
	if exists && prior >= c.SuccessfulEnds {
		return nil
	}
	if !exists && *entries >= maxWorkflowHourEntries {
		b.incomplete = true
		return fmt.Errorf("pre-approval workflow-hour capacity exceeded")
	}
	newExecutions := c.SuccessfulEnds
	if exists {
		newExecutions -= prior
	}
	if ^uint64(0)-b.successfulWorkflowExecutions < newExecutions || (!exists && b.successfulWorkflowWindows == ^uint64(0)) {
		b.incomplete = true
		return fmt.Errorf("pre-approval workflow counter overflow")
	}
	if !exists {
		(*entries)++
		b.successfulWorkflowWindows++
	}
	hours[hour] = c.SuccessfulEnds
	b.successfulWorkflowExecutions += newExecutions
	return nil
}

// addPostApprovalWorkflowMeasurementLocked measures one clean post-seal
// profile/hour. Caller holds Scorer.mu and has already applied the full
// observation health and incident gates. Duplicate windows in the same hour
// retain the greatest successful end count instead of inflating coverage.
func (s *Scorer) addPostApprovalWorkflowMeasurementLocked(profile string, b *binaryBaseline, w *Window) error {
	if b == nil || w == nil || w.Hour.IsZero() || w.Subject == nil || strings.TrimSpace(w.Subject.Workflow) == "" || w.RuntimeCoverage == nil {
		return nil
	}
	if !s.approvedAt.IsZero() && !w.Hour.UTC().Truncate(time.Hour).After(s.approvedAt.UTC().Truncate(time.Hour)) {
		return nil
	}
	c := w.RuntimeCoverage
	if c.Version != 2 || c.Pending != 0 || c.Rejected || c.Completed == 0 || c.Completed > w.Events || c.SuccessfulEnds == 0 || c.SuccessfulEnds > c.Completed || c.SuccessfulEnds > w.Events {
		return nil
	}
	hour := w.Hour.UTC().Truncate(time.Hour).Unix()
	var prior uint64
	var exists bool
	if b.workflowHours != nil {
		prior, exists = b.workflowHours[hour]
	}
	if exists && prior >= c.SuccessfulEnds {
		return nil
	}
	newExecutions := c.SuccessfulEnds
	if exists {
		newExecutions -= prior
	} else if s.workflowHourEntries >= maxWorkflowHourEntries {
		b.incomplete = true
		s.evidenceBlocked = true
		s.capacityBlocked = true
		s.capacityRevision++
		return fmt.Errorf("post-approval workflow-hour capacity exceeded")
	}
	if ^uint64(0)-b.successfulWorkflowExecutions < newExecutions || (!exists && b.successfulWorkflowWindows == ^uint64(0)) {
		b.incomplete = true
		s.evidenceBlocked = true
		return fmt.Errorf("post-approval workflow counter overflow")
	}
	if !exists {
		if err := s.adjustScorerInventoryLocked(stateEntryBaseBytes, 1); err != nil {
			b.incomplete = true
			return err
		}
		if b.workflowHours == nil {
			b.workflowHours = make(map[int64]uint64)
		}
		b.successfulWorkflowWindows++
		s.workflowHourEntries++
	}
	b.workflowHours[hour] = c.SuccessfulEnds
	b.successfulWorkflowExecutions += newExecutions
	return nil
}

type runtimeExecution struct {
	profile string
	last    time.Time
	windows map[uint64]key
	bytes   uint64
}

func runtimeEvidenceIncomplete(w *Window) bool {
	if w == nil {
		return true
	}
	// Markerless legacy runtime evidence cannot establish lifecycle completeness.
	if w.RuntimeCoverage == nil && !strings.HasPrefix(w.Binary, "runtime-adapter:") && (w.Subject == nil || w.Subject.Fidelity != "adapter_reported") {
		return false
	}
	c := w.RuntimeCoverage
	return c == nil || (c.Version != 1 && c.Version != 2) || c.Pending != 0 || c.Rejected || c.Completed == 0
}

// runtimeLearningEvidenceIncomplete is deliberately stricter than the
// scoring check above. Version 1 records can still be scored against an
// existing baseline, but do not contain the successful-end accounting needed
// to establish that an adapter observation window is complete enough to
// change expected behavior. Keep them visible; make them score-only.
func runtimeLearningEvidenceIncomplete(w *Window) bool {
	if runtimeEvidenceIncomplete(w) {
		return true
	}
	if w != nil && w.RuntimeCoverage != nil && w.RuntimeCoverage.Version == 1 {
		return true
	}
	return false
}

func windowEvidenceEligible(w *Window) bool {
	return w != nil && !w.Incomplete && !w.LearningExcluded && evidenceCoverageValid(w) && !runtimeLearningEvidenceIncomplete(w)
}

// observeRuntime runs with a.mu. A received begin opens bounded state; loss,
// exclusion or timeout discards it. Later operation/end cannot resurrect it.
func (a *Aggregator) observeRuntime(w *Window, e model.Event) {
	if w.RuntimeCoverage == nil {
		w.RuntimeCoverage = &RuntimeCoverage{Version: 2}
	}
	c := w.RuntimeCoverage
	x := e.Execution
	if e.Workload == nil || !e.Workload.Authenticated || x.Key == "" || len(x.Key) > 128 {
		a.abortRuntimeEvent(e)
		c.Rejected = true
		return
	}
	profile := ProfileKey(w)
	id := x.Key
	st := a.runtime[id]
	reject := !x.LearningAllowed || w.LearningExcluded || e.Tags["learnable"] != "true"
	if x.Stage == "begin" {
		if st != nil {
			a.rejectRuntime(st)
			a.releaseRuntime(id, st)
			a.runtimeDropped++
			c.Rejected = true
			return
		}
		cost := uint64(512 + len(id) + len(profile))
		if reject || len(a.runtime) >= 4096 || a.memoryBytes+cost > uint64(a.cfg.MaxBytes) {
			c.Rejected = true
			if !reject {
				a.runtimeDropped++
				a.droppedEvents++
			}
			return
		}
		st = &runtimeExecution{profile: profile, last: e.Time, windows: map[uint64]key{}, bytes: cost}
		a.runtime[id] = st
		a.memoryBytes += cost
	} else if st == nil {
		c.Rejected = true
		return
	}
	if st.profile != profile || (x.Stage != "begin" && x.Stage != "operation" && x.Stage != "end") || e.Time.Before(st.last) {
		reject = true
	}
	if reject {
		c.Rejected = true
		a.rejectRuntime(st)
		a.releaseRuntime(id, st)
		return
	}
	k := key{binary: profile, hour: w.Hour.Unix()}
	if _, exists := st.windows[w.runtimeID]; !exists {
		cost := uint64(128 + len(profile))
		if len(st.windows) >= 32 || a.memoryBytes+cost > uint64(a.cfg.MaxBytes) {
			c.Rejected = true
			a.rejectRuntime(st)
			a.releaseRuntime(id, st)
			a.runtimeDropped++
			a.droppedEvents++
			return
		}
		st.windows[w.runtimeID] = k
		st.bytes += cost
		a.memoryBytes += cost
		c.Pending++
	}
	st.last = e.Time
	if x.Stage == "end" {
		// Completion outcome is carried in typed, authenticated receiver context.
		if x.EndOutcome != "success" {
			c.Rejected = true
			a.rejectRuntime(st)
		} else {
			a.runtimeCompleted++
			for windowID, k := range st.windows {
				if live := a.tracks[k]; live != nil && live.runtimeID == windowID {
					if live.RuntimeCoverage.Pending > 0 {
						live.RuntimeCoverage.Pending--
					}
					live.RuntimeCoverage.Completed++
					if windowID == w.runtimeID {
						live.RuntimeCoverage.SuccessfulEnds++
					}
				}
			}
		}
		a.releaseRuntime(id, st)
	}
}
func (a *Aggregator) rejectRuntime(st *runtimeExecution) {
	for windowID, k := range st.windows {
		if live := a.tracks[k]; live != nil && live.runtimeID == windowID && live.RuntimeCoverage != nil {
			live.RuntimeCoverage.Rejected = true
			if live.RuntimeCoverage.Pending > 0 {
				live.RuntimeCoverage.Pending--
			}
		}
	}
}
func (a *Aggregator) releaseRuntime(id string, st *runtimeExecution) {
	a.memoryBytes -= st.bytes
	delete(a.runtime, id)
}
func (a *Aggregator) expireRuntime(now time.Time) {
	for id, st := range a.runtime {
		if now.Sub(st.last) >= 10*time.Minute {
			a.rejectRuntime(st)
			a.releaseRuntime(id, st)
			a.runtimeDropped++
		}
	}
}

// abortRuntimeEvent requires a.mu and invalidates earlier retained windows
// when a later event cannot be admitted to aggregation.
func (a *Aggregator) abortRuntimeEvent(e model.Event) {
	if e.Execution == nil || !e.Execution.Authenticated {
		return
	}
	if st := a.runtime[e.Execution.Key]; st != nil {
		a.rejectRuntime(st)
		a.releaseRuntime(e.Execution.Key, st)
		a.runtimeDropped++
	}
}

// EventLearningAllowed checks retained incident intervals over the complete
// admitted runtime execution, not just the instant of its latest report.
func (s *Scorer) EventLearningAllowed(e model.Event) error {
	if s.cfg.ExternalHealth != nil {
		if err := s.cfg.ExternalHealth(); err != nil {
			return fmt.Errorf("external resource health degraded: %w", err)
		}
	}
	if e.Execution != nil && e.Execution.Authenticated {
		return s.LearningIntervalAllowed(SubjectFromEvent(e), e.Execution.StartedAt, e.Time.Add(time.Nanosecond))
	}
	return s.LearningAllowed(SubjectFromEvent(e), e.Time)
}
