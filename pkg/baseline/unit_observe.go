package baseline

import (
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Unit-learning accounting bounds.
const (
	// unitMaxProfilesPerUnit caps distinct exe digests with open windows per
	// unit. A unit cycling through many binaries (a build/CI service, a
	// self-updating agent) cannot crowd out other units; overflow events are
	// dropped, counted per unit (Stats().UnitProfileOverflow) and taint that
	// unit's hour.
	unitMaxProfilesPerUnit = 16
	unitMaxTaints          = 16384
	unitMaxCgroupUnits     = 16384
	unitMaxFlushed         = 65536
	unitMaxGateCache       = 4096
	// UnattributedLossCounter is injected into every loss sample: unit events
	// that could not be attributed to any unit (no pid, no cgroup) or whose
	// per-unit taint could not be recorded. It marks EVERY unit window that
	// spans it incomplete.
	UnattributedLossCounter = "baseline-unit:unit_events_unattributed"
)

type unitHourKey struct {
	unit string
	hour int64
}

type unitGateCache struct {
	mu  sync.Mutex
	sec int64
	res map[string]error
}

// subjectGateCached memoises SubjectGate per (subject, UTC second) so the
// per-event incident check does not take the scorer lock for every event.
// An incident opened within an already-cached second is still caught: every
// window is re-checked over its whole hour at finalize (SubjectRangeGate).
func (a *Aggregator) subjectGateCached(subject *Subject, at time.Time) error {
	sec := at.Unix()
	k := subject.Application + "\x00" + subject.Version
	c := &a.unitGate
	c.mu.Lock()
	if c.sec == sec && c.res != nil {
		if err, ok := c.res[k]; ok {
			c.mu.Unlock()
			return err
		}
	}
	c.mu.Unlock()
	err := a.cfg.SubjectGate(subject, at)
	c.mu.Lock()
	if c.sec != sec || c.res == nil {
		c.sec, c.res = sec, map[string]error{}
	}
	if len(c.res) < unitMaxGateCache {
		c.res[k] = err
	}
	c.mu.Unlock()
	return err
}

// taintUnitLocked marks (unit, hour) as having unit events that could not
// be learned. finalizeUnitValidity makes every window of that unit-hour
// incomplete. Taint is per unit so one unit's gap does not poison all units;
// when the hour's windows already left memory, or the taint set is full, it
// degrades to the global UnattributedLossCounter (conservative).
func (a *Aggregator) taintUnitLocked(unit string, hour time.Time, reason string) {
	h := hour.UTC().Truncate(time.Hour).Unix()
	if unit == "" || (a.unitFlushCutoff != 0 && h < a.unitFlushCutoff) {
		a.unitUnattributed++
		return
	}
	k := unitHourKey{unit: unit, hour: h}
	if a.unitTaint == nil {
		a.unitTaint = map[unitHourKey]string{}
	}
	if _, ok := a.unitTaint[k]; ok {
		return
	}
	if len(a.unitTaint) >= unitMaxTaints {
		a.unitUnattributed++
		return
	}
	a.unitTaint[k] = reason
}

// unitIgnored matches the ignore list ONLY against the verified digest-bound
// executable path and the kernel-derived unit. comm and the event image are
// process-controlled (prctl/argv[0]) and never consulted.
func (a *Aggregator) unitIgnored(unit string, obs UnitObservation) bool {
	if len(a.cfg.IgnoreBinaries) == 0 {
		return false
	}
	if a.cfg.IgnoreBinaries[unit] {
		return true
	}
	return obs.ExePath != "" && obs.ShaSource != "" && a.cfg.IgnoreBinaries[obs.ExePath]
}

// noteUnitSkipLocked turns a skip into a loss signal where the event may
// have belonged to a learnable service unit.
func (a *Aggregator) noteUnitSkipLocked(e model.Event, unit, skip string, hour time.Time) {
	a.countUnitSkip(skip)
	switch skip {
	case UnitSkipNoDigest:
		if a.unitNoDigest == nil {
			a.unitNoDigest = map[string]uint64{}
		}
		if _, ok := a.unitNoDigest[unit]; ok || len(a.unitNoDigest) < unitsMaxUnits {
			a.unitNoDigest[unit]++
		} else {
			a.unitNoDigest["<other>"]++
		}
		a.taintUnitLocked(unit, hour, skip)
	case UnitSkipNoPID, UnitSkipNoCgroup, UnitSkipKernel:
		// The kernel cgroup id (when present) identifies which unit's
		// cgroup the event came from even when /proc could not be read.
		if e.CGroupID != 0 {
			if u := a.unitCgroups[e.CGroupID]; u != "" {
				a.taintUnitLocked(u, hour, skip)
				return
			}
		}
		switch {
		case skip == UnitSkipKernel:
			// Kernel threads / exited processes in a cgroup never seen as a
			// service: not unit activity.
		case skip == UnitSkipNoPID && e.CGroupID == 0:
			// Host-level record without a process (netids, sensor health).
		default:
			a.unitUnattributed++
		}
	}
}

// ObserveUnit folds one event into the (systemd unit, exe sha256) profile
// window selected by the pipeline's kernel-derived UnitObservation. Events
// that do not resolve to a learnable .service unit with a verified digest are
// skipped and counted by reason (Stats().UnitSkipped); skips that may hide a
// service unit's activity (no digest, no pid, cgroup unreadable) are loss
// signals (per-unit taint, else the global unattributed counter), so such
// windows never count as complete. Observation continues for excluded events
// (risk verdicts, incidents, stale intelligence) so the dossier stays
// complete, but the window is marked LearningExcluded and never counts as
// readiness evidence.
func (a *Aggregator) ObserveUnit(e model.Event, obs UnitObservation) {
	if !a.cfg.UnitLearning {
		return
	}
	unit, skip := "", ""
	switch {
	case e.PID == 0:
		skip = UnitSkipNoPID
	default:
		unit, skip = UnitFromCgroupWith(a.cfg.WorkloadResolver, obs.CGroupClass, obs.CGroupPath)
	}
	if skip == "" && !evidenceDigest(obs.ExeSHA256) {
		skip = UnitSkipNoDigest
	}
	if skip == "" && a.unitIgnored(unit, obs) {
		skip = UnitSkipIgnored
	}
	hour := e.Time.UTC().Truncate(time.Hour)
	if skip != "" {
		a.mu.Lock()
		a.noteUnitSkipLocked(e, unit, skip, hour)
		a.mu.Unlock()
		return
	}
	subject := UnitSubject(unit, obs.ExeSHA256)
	evidence, evidenceErr := a.eventEvidence(e)
	var gateErr error
	if a.cfg.LearningGate != nil {
		gateErr = a.cfg.LearningGate(e)
	}
	if gateErr == nil && a.cfg.SubjectGate != nil {
		gateErr = a.subjectGateCached(subject, e.Time)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.observedEvents++
	a.unitObserved++
	if e.CGroupID != 0 {
		if a.unitCgroups == nil {
			a.unitCgroups = map[uint64]string{}
		}
		if _, ok := a.unitCgroups[e.CGroupID]; ok || len(a.unitCgroups) < unitMaxCgroupUnits {
			a.unitCgroups[e.CGroupID] = unit
		}
	}
	w := a.unitWindowLocked(unit, subject, hour)
	if w == nil {
		return // accounted per unit (taint / overflow counters)
	}
	a.recordEvidence(w, e, evidence, evidenceErr)
	exclude := func(reason string) {
		w.LearningExcluded = true
		if w.LearningExclusionReason == "" {
			w.LearningExclusionReason = admissionReason(reason)
		}
	}
	if obs.RiskExclusion != "" {
		exclude(obs.RiskExclusion)
	}
	if gateErr != nil {
		exclude(gateErr.Error())
	}
	w.Events++
	noteUnitSignalSources(w, obs.SignalSources)
	if e.Sensor != "" {
		a.unitCount(w, &w.Syscalls, e.Sensor, "syscalls", a.cfg.MaxKeysPerWindow, false)
	}
	a.unitCount(w, &w.Severities, e.Severity.String(), "severities", 16, false)
	a.unitCount(w, &w.BinarySHAs, obs.ExeSHA256, "binary_shas", 4, true)
	if _, exists := w.UIDs[e.UID]; exists {
		w.UIDs[e.UID]++
	} else if a.unitAdmit(w, len(w.UIDs), a.cfg.MaxKeysPerWindow, unitReserveCounter, "uids", false) {
		w.UIDs[e.UID] = 1
	}
	a.observeUnitFeatures(w, e, obs)
	a.maybeFlushOldUnlocked(hour)
}

// unitWindowLocked returns the open window for (unit, sha, hour), creating
// it within the per-unit profile cap. Failures are accounted PER UNIT: a
// noisy unit exhausting MaxWindows/MaxBytes taints only its own hour instead
// of advancing the global dropped-events loss counter (which would mark every
// unit's windows incomplete). A window re-opened for an already flushed
// (profile, hour) — an event later than the flush grace — is created but
// marked incomplete ("reopened_after_flush"); readers merge duplicate
// (profile, hour) records and the merged hour is never complete.
func (a *Aggregator) unitWindowLocked(unit string, subject *Subject, hour time.Time) *Window {
	id := ProfileKey(&Window{Binary: unit, Subject: subject})
	k := key{binary: id, hour: hour.Unix()}
	if w := a.tracks[k]; w != nil {
		return w
	}
	profiles := map[string]bool{}
	for _, w := range a.tracks {
		if w.Binary == unit && w.Subject != nil {
			profiles[w.Subject.Version] = true
		}
	}
	if !profiles[subject.Version] && len(profiles) >= unitMaxProfilesPerUnit {
		if a.unitProfileOverflow == nil {
			a.unitProfileOverflow = map[string]uint64{}
		}
		if _, ok := a.unitProfileOverflow[unit]; ok || len(a.unitProfileOverflow) < unitsMaxUnits {
			a.unitProfileOverflow[unit]++
		}
		a.taintUnitLocked(unit, hour, "profile_cap")
		return nil
	}
	w, ok := a.lookupOrCreateWindow(unit, subject, hour)
	if !ok {
		a.unitWindowDrops++
		a.taintUnitLocked(unit, hour, "window_capacity")
		return nil
	}
	if _, reopened := a.unitFlushed[k]; reopened {
		w.Incomplete = true
		addReason(w, "reopened_after_flush")
		a.unitLateWindows++
	}
	return w
}

// noteUnitFlushedLocked remembers flushed (profile, hour) keys so a late
// event cannot silently re-open a second "complete" window for them.
func (a *Aggregator) noteUnitFlushedLocked(w *Window) {
	if a.unitFlushed == nil {
		a.unitFlushed = map[key]struct{}{}
	}
	if len(a.unitFlushed) >= unitMaxFlushed {
		oldest := int64(0)
		for k := range a.unitFlushed {
			if oldest == 0 || k.hour < oldest {
				oldest = k.hour
			}
		}
		for k := range a.unitFlushed {
			if k.hour == oldest {
				delete(a.unitFlushed, k)
			}
		}
	}
	a.unitFlushed[key{binary: ProfileKey(w), hour: w.Hour.Unix()}] = struct{}{}
}

func (a *Aggregator) countUnitSkip(reason string) {
	if a.unitSkipped == nil {
		a.unitSkipped = map[string]uint64{}
	}
	a.unitSkipped[reason]++
}

func copyCounts(m map[string]uint64) map[string]uint64 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func lossSampleAt(s *LossSample) time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.At
}

func (a *Aggregator) unitStatsLocked(st *Stats) {
	if !a.cfg.UnitLearning {
		return
	}
	st.UnitLearning = true
	st.UnitObserved = a.unitObserved
	st.UnitSkipped = copyCounts(a.unitSkipped)
	st.LossSamples = a.lossLast != nil
	st.LossSampleAt = lossSampleAt(a.lossLast)
	st.LossOutOfOrder = a.lossOutOfOrder
	st.UnitNoDigest = copyCounts(a.unitNoDigest)
	st.UnitAttributionLoss = a.unitAttrLoss
	st.UnitUnattributed = a.unitUnattributed
	st.UnitTaintedHours = len(a.unitTaint)
	st.UnitProfileOverflow = copyCounts(a.unitProfileOverflow)
	st.UnitWindowDrops = a.unitWindowDrops
	st.UnitLateWindows = a.unitLateWindows
}

// NoteUnitAttributionLoss records that the pipeline evicted attribution state
// (e.g. a fork-only child's inherited image) so later events of that process
// cannot be learned. It is a loss counter: open unit windows become
// incomplete at their next validity check.
func (a *Aggregator) NoteUnitAttributionLoss(n uint64) {
	a.mu.Lock()
	a.unitAttrLoss += n
	a.mu.Unlock()
}
