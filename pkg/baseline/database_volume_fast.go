package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// ObserveRuntimeOperation scores authenticated terminal database-operation
// reports against an already established hourly model. It maintains a bounded
// durable exact-timestamp 15-minute accumulator, but never trains or alters the
// hourly mean, variance, or history. Each accepted operation is fsynced in the
// bounded replay journal; a verdict and its suppression marker are checkpointed
// before the verdict is returned.
//
// The 15-minute expectation is one quarter of the hourly total. This is a
// coarse rate assumption, not a query-size distribution; callers must keep the
// resulting signal in detect/log mode and evaluate workload-specific false
// positives before enforcement.
func (d *DatabaseVolumeDetector) ObserveRuntimeOperation(ev model.Event, now time.Time) ([]DatabaseVolumeVerdict, error) {
	if ev.Sensor != "runtime.adapter" || ev.Execution == nil || !ev.Execution.Authenticated || ev.Workload == nil || !ev.Workload.Authenticated {
		return nil, nil
	}
	measurement, _, ok := model.RuntimeDatabaseMeasurement(ev)
	if !ok || measurement.Outcome != "success" {
		return nil, nil
	}
	if ev.Execution.Session == "" || ev.Execution.Sequence == 0 || len(ev.Execution.ReportHash) != 64 {
		return nil, fmt.Errorf("database operation lacks authenticated replay identity")
	}
	if _, err := hex.DecodeString(ev.Execution.ReportHash); err != nil {
		return nil, fmt.Errorf("database operation report hash is invalid")
	}
	subject := SubjectFromEvent(ev)
	if !qualifiedDatabaseSubject(subject) || !AuthenticatedSubject(subject) || len(ev.Image) > 8192 {
		return nil, fmt.Errorf("database operation lacks qualified workload attribution")
	}
	if !validDatabaseResource(measurement) || measurement.Scope != "" {
		return nil, fmt.Errorf("database operation resource is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	at := ev.Time.UTC()
	if at.IsZero() || at.After(now.Add(time.Minute)) || at.Before(now.Add(-databaseFastSpan)) {
		return nil, fmt.Errorf("database operation timestamp is outside the fast-scoring window")
	}
	if !measurement.RowsKnown && !measurement.BytesKnown {
		return nil, nil
	}
	binary := ev.Image
	if binary == "" {
		binary = ev.Comm
	}
	if binary == "" || len(binary) > 8192 {
		return nil, fmt.Errorf("database operation binary identity is invalid")
	}
	profile := ProfileKey(&Window{Binary: binary, Subject: subject})
	if len(profile) > 16384 {
		return nil, fmt.Errorf("database operation profile identity exceeds limit")
	}
	operationID := fastOperationID(ev.Execution.Session, ev.Execution.Sequence, ev.Execution.ReportHash)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, fmt.Errorf("database-volume detector closed")
	}
	if d.blocked != nil {
		return nil, d.blocked
	}
	warmup := now.Before(d.state.FastNotBefore)
	d.pruneFastSeenLocked(now)
	pruneFastTracksLocked(d, now)
	if _, duplicate := d.fastSeen[operationID]; duplicate {
		d.fastDuplicates++
		return nil, nil
	}
	if len(d.fastSeen) >= databaseFastSeenCap {
		d.fastRejected++
		d.fastDegraded = true
		return nil, fmt.Errorf("database fast operation dedup capacity exhausted")
	}

	resources := []model.DatabaseMeasurement{measurement}
	// The finalized-hour detector also trains a per-database/principal/verb
	// aggregate when multiple objects are present. Feed the operation into that
	// exact aggregate profile when it already has a warmed model.
	aggregate := measurement
	aggregate.Object = "<all-objects>"
	aggregate.Scope = "database_aggregate_v1"
	aggregate.StatementShape = ""
	if _, exists := d.state.Tracks[databaseTrackKey(profile, aggregate.ResourceKey(), "rows")]; exists || d.state.Tracks[databaseTrackKey(profile, aggregate.ResourceKey(), "bytes")] != nil {
		resources = append(resources, aggregate)
	}

	verdicts := make([]DatabaseVolumeVerdict, 0, 4)
	trackUpdates := map[string]*databaseVolumeTrack{}
	operationObservations := make([]databaseFastObservation, 0, 4)
	fastUpdates := map[string]*databaseFastTrack{}
	for _, resource := range resources {
		resourceKey := resource.ResourceKey()
		for _, metric := range []string{"rows", "bytes"} {
			value, known, floor := resource.Rows, resource.RowsKnown, d.cfg.MinRows
			lower := resource.ResultState != "complete"
			if metric == "rows" {
				if resource.RowsKind == "" {
					continue
				}
			} else {
				value, known, floor = resource.Bytes, resource.BytesKnown, d.cfg.MinBytes
			}
			if !known {
				continue
			}
			key := databaseTrackKey(profile, resourceKey, metric)
			modelTrack := d.state.Tracks[key]
			if modelTrack == nil || modelTrack.Samples < d.cfg.WarmupHours {
				continue
			}
			if !modelTrack.LastHour.IsZero() && !at.Truncate(time.Hour).After(modelTrack.LastHour) {
				continue // a late operation cannot revise a finalized hourly sample
			}
			fast := fastUpdates[key]
			if fast == nil {
				fast = d.fastTracks[key]
			}
			if fast == nil {
				fast = &databaseFastTrack{}
			}
			copyFast := &databaseFastTrack{Observations: append([]databaseFastObservation(nil), fast.Observations...), LastEvent: fast.LastEvent}
			copyFast.Observations = append(copyFast.Observations, databaseFastObservation{TrackKey: key, Metric: metric, At: at, Value: value, Lower: lower})
			operationObservations = append(operationObservations, copyFast.Observations[len(copyFast.Observations)-1])
			if copyFast.LastEvent.Before(at) {
				copyFast.LastEvent = at
			}
			fastUpdates[key] = copyFast

			var observed uint64
			anyLower := false
			// Exact event times define the closed interval [at-15m, at]. This
			// avoids partial-bucket ambiguity at the rolling cutoff.
			cutoff := at.Add(-databaseFastSpan)
			for _, recent := range copyFast.Observations {
				if recent.At.Before(cutoff) || recent.At.After(at) {
					continue
				}
				if math.MaxUint64-observed < recent.Value {
					d.fastRejected++
					d.fastDegraded = true
					return nil, fmt.Errorf("database fast rolling counter overflow")
				}
				observed += recent.Value
				anyLower = anyLower || recent.Lower
			}
			if observed < floor {
				continue
			}
			variance := 1.0
			if modelTrack.Samples > 1 {
				variance = modelTrack.M2 / float64(modelTrack.Samples-1)
			}
			// Hourly totals can be bursty. Use both empirical dispersion and a
			// Poisson floor before scaling to the shorter interval.
			variance = math.Max(variance, modelTrack.Mean)
			expected := modelTrack.Mean * float64(databaseFastSpan) / float64(time.Hour)
			fastVariance := variance * float64(databaseFastSpan) / float64(time.Hour)
			if fastVariance < 1 {
				fastVariance = 1
			}
			z := (float64(observed) - expected) / math.Sqrt(fastVariance)
			if z < d.cfg.Sigma || float64(observed) <= expected {
				continue
			}
			if warmup {
				continue
			}
			// Suppress repeat alerts by elapsed event time, not aligned wall
			// clock buckets. Adjacent rolling windows overlap, so a bucket
			// boundary could otherwise emit duplicate alerts seconds apart.
			if !modelTrack.LastFastAlertWindow.IsZero() && at.Before(modelTrack.LastFastAlertWindow.Add(databaseFastSpan)) {
				continue
			}
			windowStart := at.Truncate(databaseFastSpan)
			verdicts = append(verdicts, DatabaseVolumeVerdict{ProfileID: profile, Binary: binary, Subject: cloneSubject(subject), Resource: resource, Metric: metric, Hour: at.Truncate(time.Hour), ObservedAt: at, WindowStart: windowStart, Granularity: "rolling_15m", Observed: float64(observed), Expected: expected, SigmaAbove: z, Hours: 1, Samples: modelTrack.Samples, LowerBound: anyLower})
			updatedModel := *modelTrack
			// Persist the actual alert timestamp as the cooldown anchor. The
			// legacy field name is retained for checkpoint compatibility.
			updatedModel.LastFastAlertWindow = at
			trackUpdates[key] = &updatedModel
		}
	}
	// Mark the authenticated report after all resource and counter validation.
	// The operation deltas and replay key are durable before memory admission.
	newProfiles, addedObservations := 0, 0
	for key, fast := range fastUpdates {
		oldCount := 0
		if d.fastTracks[key] == nil {
			newProfiles++
		} else {
			oldCount = len(d.fastTracks[key].Observations)
		}
		addedObservations += len(fast.Observations) - oldCount
	}
	if len(d.fastTracks)+newProfiles > d.cfg.MaxProfiles || d.fastObservationCount+addedObservations > databaseFastObservationCap {
		d.fastDropped++
		d.fastDegraded = true
		return nil, fmt.Errorf("database fast persisted state capacity exhausted")
	}
	if err := d.persistFastVerdictsLocked(verdicts, trackUpdates, fastUpdates, operationID, now, at, operationObservations); err != nil {
		return nil, err
	}
	for key, fast := range fastUpdates {
		if old := d.fastTracks[key]; old != nil {
			d.fastObservationCount -= len(old.Observations)
		}
		d.fastTracks[key] = fast
		d.fastObservationCount += len(fast.Observations)
	}
	d.fastSeen[operationID] = now.UTC()
	d.fastSeenOrder = append(d.fastSeenOrder, databaseFastSeen{ID: operationID, At: now.UTC()})
	return verdicts, nil
}

func fastOperationID(session string, sequence uint64, reportHash string) string {
	raw := fmt.Sprintf("%s\x00%d\x00%s", session, sequence, strings.ToLower(reportHash))
	hash := sha256.Sum256(append([]byte("xhelix.database-volume.operation.v1\x00"), []byte(raw)...))
	return hex.EncodeToString(hash[:])
}

func (d *DatabaseVolumeDetector) pruneFastSeenLocked(now time.Time) {
	cutoff := now.Add(-databaseFastRetention)
	for d.fastSeenHead < len(d.fastSeenOrder) {
		old := d.fastSeenOrder[d.fastSeenHead]
		if !old.At.Before(cutoff) {
			break
		}
		if current, ok := d.fastSeen[old.ID]; ok && current.Equal(old.At) {
			delete(d.fastSeen, old.ID)
		}
		d.fastSeenHead++
	}
	if d.fastSeenHead > 1024 && d.fastSeenHead*2 >= len(d.fastSeenOrder) {
		d.fastSeenOrder = append([]databaseFastSeen(nil), d.fastSeenOrder[d.fastSeenHead:]...)
		d.fastSeenHead = 0
	}
}

func pruneFastTracksLocked(d *DatabaseVolumeDetector, now time.Time) {
	cutoff := now.Add(-databaseFastRetention)
	for key, fast := range d.fastTracks {
		kept := fast.Observations[:0]
		for _, observation := range fast.Observations {
			if !observation.At.Before(cutoff) {
				kept = append(kept, observation)
			}
		}
		d.fastObservationCount -= len(fast.Observations) - len(kept)
		fast.Observations = kept
		if len(kept) == 0 {
			delete(d.fastTracks, key)
		}
	}
}

func countFastObservations(tracks map[string]*databaseFastTrack) int {
	n := 0
	for _, track := range tracks {
		if track != nil {
			n += len(track.Observations)
		}
	}
	return n
}

func cloneFastTracks(in map[string]*databaseFastTrack) map[string]*databaseFastTrack {
	out := make(map[string]*databaseFastTrack, len(in))
	for key, track := range in {
		if track == nil {
			continue
		}
		out[key] = &databaseFastTrack{LastEvent: track.LastEvent, Observations: append([]databaseFastObservation(nil), track.Observations...)}
	}
	return out
}

func cloneFastSeen(in map[string]time.Time) map[string]time.Time {
	out := make(map[string]time.Time, len(in))
	for id, at := range in {
		out[id] = at
	}
	return out
}

func validFastOperationID(id string) bool {
	if len(id) != 64 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func validFastNotBefore(at time.Time) bool {
	return at.IsZero() || at.Unix() > 0 && at.Year() < 10000
}

func (d *DatabaseVolumeDetector) persistFastVerdictsLocked(verdicts []DatabaseVolumeVerdict, updates map[string]*databaseVolumeTrack, fastUpdates map[string]*databaseFastTrack, operationID string, now, eventAt time.Time, observations []databaseFastObservation) error {
	if d.cfg.Path == "" {
		d.blocked = fmt.Errorf("database-volume fast verdict requires durable checkpoint storage")
		return d.blocked
	}
	if d.fastSequence == ^uint64(0) {
		d.blocked = fmt.Errorf("database-volume fast journal sequence exhausted")
		return d.blocked
	}
	sequence := d.fastSequence + 1
	if len(verdicts) != 0 || !d.initialized || d.state.Revision == 0 {
		next, err := d.fastCheckpointCandidate(verdicts, updates, fastUpdates, operationID, now, sequence)
		if err != nil {
			return err
		}
		return d.commitFastCheckpointLocked(next)
	}
	record := databaseFastJournalRecord{Sequence: sequence, OperationID: operationID, At: now.UTC(), EventAt: eventAt.UTC(), Observations: observations}
	if len(marshalFastJournalRecord(record)) > databaseFastRecordBytes {
		d.blocked = fmt.Errorf("database-volume fast journal record exceeds byte cap")
		return d.blocked
	}
	appended, err := d.appendFastJournalLocked(record)
	if errors.Is(err, errDatabaseFastJournalFull) {
		next, candidateErr := d.fastCheckpointCandidate(verdicts, updates, fastUpdates, operationID, now, sequence)
		if candidateErr != nil {
			return candidateErr
		}
		if err := d.commitFastCheckpointLocked(next); err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		d.blocked = err
		return err
	}
	if !appended {
		d.blocked = fmt.Errorf("database-volume fast journal append was not committed")
		return d.blocked
	}
	// The append is the durable commit point. Later full model/outbox
	// checkpoints fold the current in-memory fast state into the JSON snapshot.
	d.fastSequence = sequence
	return nil
}

func (d *DatabaseVolumeDetector) fastCheckpointCandidate(verdicts []DatabaseVolumeVerdict, updates map[string]*databaseVolumeTrack, fastUpdates map[string]*databaseFastTrack, operationID string, now time.Time, sequence uint64) (databaseVolumeState, error) {
	next := d.state
	next.Version = 4
	next.FastSequence = sequence
	next.FastTracks = cloneFastTracks(d.fastTracks)
	for key, fast := range fastUpdates {
		next.FastTracks[key] = fast
	}
	next.FastSeen = cloneFastSeen(d.fastSeen)
	for id, seenAt := range next.FastSeen {
		if seenAt.Before(now.Add(-databaseFastRetention)) {
			delete(next.FastSeen, id)
		}
	}
	next.FastSeen[operationID] = now.UTC()
	next.Pending = make(map[string]DatabaseVolumeVerdict, len(d.state.Pending)+len(verdicts))
	for id, v := range d.state.Pending {
		next.Pending[id] = v
	}
	next.Tracks = make(map[string]*databaseVolumeTrack, len(d.state.Tracks))
	for key, track := range d.state.Tracks {
		next.Tracks[key] = track
	}
	for key, track := range updates {
		next.Tracks[key] = track
	}
	for _, verdict := range verdicts {
		id := verdict.DeliveryID()
		if _, exists := next.Pending[id]; exists {
			continue
		}
		if len(next.Pending) >= 4096 {
			d.blocked = fmt.Errorf("database-volume alert outbox full")
			return databaseVolumeState{}, d.blocked
		}
		next.Pending[id] = cloneDatabaseVerdict(verdict)
	}
	return next, nil
}

func (d *DatabaseVolumeDetector) commitFastCheckpointLocked(next databaseVolumeState) error {
	if next.Revision == ^uint64(0) {
		d.blocked = fmt.Errorf("database-volume revision exhausted")
		return d.blocked
	}
	next.Revision++
	next.Digest = databaseStateDigest(next)
	raw, err := json.Marshal(next)
	if err == nil && len(raw) > d.cfg.MaxBytes {
		err = fmt.Errorf("database-volume fast checkpoint exceeds byte budget")
	}
	if err == nil {
		writer := d.checkpointWriter
		if writer == nil {
			writer = replaceDurable
		}
		err = writer(d.cfg.Path, raw)
	}
	if err == nil && !d.initialized {
		err = replaceDurable(d.cfg.Path+".initialized", []byte(databaseVolumeMarker))
		if err == nil {
			d.initialized = true
		}
	}
	if err != nil {
		d.blocked = err
		return err
	}
	d.state = next
	d.fastSequence = next.FastSequence
	d.stateBytes = len(raw)
	if err := d.resetFastJournalLocked(); err != nil {
		d.blocked = err
		return err
	}
	return nil
}
