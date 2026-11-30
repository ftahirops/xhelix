package baseline

import (
	"sort"
	"time"
)

// Clean-window semantics (L1). The daemon samples every cumulative telemetry
// loss counter it has (sensor ring-buffer/consumer/decode/kernel drops, fork
// rate-limit drops, admission drops, secret/file-taint attribution loss,
// connstate drops, unit store drops, this aggregator's own dropped events) via
// RecordLossSample. A unit window is Complete only when:
//
//   - a sample exists from BEFORE the window's hour started (so the daemon was
//     running and accounting for the whole hour; a window that began before
//     the daemon did is incomplete by construction), and
//   - a sample exists from AFTER the hour ended, and
//   - no counter advanced, reset or disappeared between those two samples, and
//   - no sample in between reported loss accounting as degraded/unknown.
//
// Loss is global: the daemon cannot know which unit a dropped record belonged
// to, so any loss marks every unit window overlapping it incomplete. A lossy
// host therefore never becomes "ready" — by design. The exception is loss the
// aggregator CAN attribute to a unit (an event of a known unit cgroup with no
// verified digest, a profile-cap or window-capacity drop): that taints only
// the (unit, hour) — see taintUnitLocked.

const (
	maxLossBoundaryHours  = 96
	maxLossDegradedEvents = 1024
	maxLossCounterKeys    = 512
	// AggregatorLossCounter is injected into every sample.
	AggregatorLossCounter = "baseline-unit:dropped_events"
	// AttributionLossCounter counts pipeline attribution evictions.
	AttributionLossCounter = "baseline-unit:attribution_evictions"
	// UnitCloseGrace: a window's closing loss sample must be at least this
	// long after the hour ended, so events still in flight through the
	// pipeline at the hour boundary are covered by the loss check. The
	// daemon flushes unit windows only once they are KeepHours (2) old, so
	// this holds for every periodic flush.
	UnitCloseGrace = 5 * time.Minute
)

// LossSample is one point-in-time snapshot of cumulative loss counters.
// Degraded lists sources whose loss accounting is unknown at this instant.
type LossSample struct {
	At       time.Time
	Counters map[string]uint64
	Degraded []string
}

type lossDegraded struct {
	at     time.Time
	reason string
}

// RecordLossSample records a loss snapshot. Call it periodically (the daemon
// uses 30s) and immediately before FlushReady. Samples must be monotonic in
// time; out-of-order samples are ignored and counted.
func (a *Aggregator) RecordLossSample(s LossSample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.cfg.UnitLearning || s.At.IsZero() {
		return
	}
	at := s.At.UTC()
	if a.lossLast != nil && at.Before(a.lossLast.At) {
		a.lossOutOfOrder++
		return
	}
	counters := make(map[string]uint64, len(s.Counters)+1)
	for k, v := range s.Counters {
		if len(counters) >= maxLossCounterKeys {
			s.Degraded = append(s.Degraded, "loss_counter_capacity")
			break
		}
		counters[k] = v
	}
	counters[AggregatorLossCounter] = a.droppedEvents
	counters[AttributionLossCounter] = a.unitAttrLoss
	counters[UnattributedLossCounter] = a.unitUnattributed
	sample := &LossSample{At: at, Counters: counters, Degraded: append([]string(nil), s.Degraded...)}
	for _, reason := range sample.Degraded {
		if len(a.lossDegraded) >= maxLossDegradedEvents {
			a.lossDegraded = a.lossDegraded[1:]
		}
		a.lossDegraded = append(a.lossDegraded, lossDegraded{at: at, reason: reason})
	}
	if a.lossBoundary == nil {
		a.lossBoundary = map[int64]*LossSample{}
	}
	if prev := a.lossLast; prev != nil {
		// Every hour boundary crossed since prev gets prev as its opening
		// snapshot: prev was taken before that hour began.
		for h := prev.At.Truncate(time.Hour).Add(time.Hour); !h.After(at); h = h.Add(time.Hour) {
			a.lossBoundary[h.Unix()] = prev
			if len(a.lossBoundary) > maxLossBoundaryHours*2 {
				break
			}
		}
	}
	a.lossLast = sample
	cutoff := at.Add(-maxLossBoundaryHours * time.Hour).Unix()
	for h := range a.lossBoundary {
		if h < cutoff {
			delete(a.lossBoundary, h)
		}
	}
	for len(a.lossDegraded) > 0 && a.lossDegraded[0].at.Unix() < cutoff {
		a.lossDegraded = a.lossDegraded[1:]
	}
	for k := range a.unitTaint {
		if k.hour < cutoff {
			delete(a.unitTaint, k)
		}
	}
	for k := range a.unitFlushed {
		if k.hour < cutoff {
			delete(a.unitFlushed, k)
		}
	}
}

// finalizeUnitValidity is called with a.mu held when a unit window leaves
// memory. end is the moment observation of this window stopped.
func (a *Aggregator) finalizeUnitValidity(w *Window, flushedEarly bool) {
	v := &WindowValidity{Version: 1}
	w.Validity = v
	open := a.lossBoundary[w.Hour.Unix()]
	closeSample := a.lossLast
	switch {
	case flushedEarly:
		addReason(w, "flushed_before_window_end")
	case open == nil:
		addReason(w, "loss_baseline_unavailable")
	case closeSample == nil || closeSample.At.Before(hourEnd(w.Hour).Add(UnitCloseGrace)):
		addReason(w, "loss_window_end_unverified")
	}
	if reason, ok := a.unitTaint[unitHourKey{unit: w.Binary, hour: w.Hour.Unix()}]; ok {
		addReason(w, "unit_events_unattributed:"+reason)
	}
	if a.cfg.SubjectRangeGate != nil && w.Subject != nil {
		// Re-check learning incidents over the whole hour: an incident opened
		// after some of this hour's events were admitted must still exclude
		// them from evidence.
		if err := a.cfg.SubjectRangeGate(w.Subject, w.Hour, hourEnd(w.Hour)); err != nil {
			w.LearningExcluded = true
			if w.LearningExclusionReason == "" {
				w.LearningExclusionReason = admissionReason(err.Error())
			}
		}
	}
	if open != nil {
		v.LossCheckFrom = open.At
	}
	if closeSample != nil {
		v.LossCheckTo = closeSample.At
	}
	if open != nil && closeSample != nil {
		keys := make([]string, 0, len(closeSample.Counters))
		for k := range closeSample.Counters {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cv := closeSample.Counters[k]
			ov := open.Counters[k]
			if cv < ov {
				addReason(w, "loss_counter_reset:"+k)
				continue
			}
			if cv > ov {
				addReason(w, "telemetry_loss:"+k)
				if v.LossDelta == nil {
					v.LossDelta = map[string]uint64{}
				}
				if len(v.LossDelta) < unitMaxLossDeltaKeys {
					v.LossDelta[k] = cv - ov
				}
			}
		}
		for k := range open.Counters {
			if _, ok := closeSample.Counters[k]; !ok {
				addReason(w, "loss_counter_missing:"+k)
			}
		}
		for _, d := range a.lossDegraded {
			if !d.at.Before(open.At) && !d.at.After(closeSample.At) {
				addReason(w, "loss_accounting_degraded:"+d.reason)
			}
		}
	}
	if w.Incomplete && len(w.IncompleteReasons) == 0 {
		addReason(w, "feature_capacity")
	}
	if len(w.IncompleteReasons) > 0 {
		w.Incomplete = true
	}
	v.Complete = !w.Incomplete
}

// WindowComplete reports whether a unit window is clean readiness evidence.
func WindowComplete(w *Window) bool {
	return w != nil && w.Validity != nil && w.Validity.Complete && !w.Incomplete && !w.LearningExcluded
}
