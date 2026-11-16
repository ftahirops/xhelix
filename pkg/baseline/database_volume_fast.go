package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// ObserveRuntimeOperation scores authenticated terminal database-operation
// reports against an already established hourly model. It maintains a bounded
// process-local 15-minute accumulator, but never trains or alters the hourly
// mean, variance, or history. Any verdict and its repeat-suppression marker are
// committed to the durable detector checkpoint before the verdict is returned.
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
	d.pruneFastSeenLocked(now)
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
	if _, exists := d.state.Tracks[databaseTrackKey(profile, aggregate.ResourceKey(), "rows")]; exists || d.state.Tracks[databaseTrackKey(profile, aggregate.ResourceKey(), "bytes")] != nil {
		resources = append(resources, aggregate)
	}

	verdicts := make([]DatabaseVolumeVerdict, 0, 4)
	trackUpdates := map[string]*databaseVolumeTrack{}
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
			fast := d.fastTracks[key]
			if fast == nil {
				fast = &databaseFastTrack{}
			}
			copyFast := *fast
			bucketStart := at.Truncate(databaseFastBucket)
			idx := (bucketStart.Unix() / int64(databaseFastBucket/time.Second)) % databaseFastSlots
			if idx < 0 {
				idx += databaseFastSlots
			}
			bucket := &copyFast.Buckets[idx]
			if !bucket.Start.Equal(bucketStart) {
				*bucket = databaseFastSlot{Start: bucketStart}
			}
			if metric == "rows" {
				if math.MaxUint64-bucket.Rows < value {
					d.fastRejected++
					d.fastDegraded = true
					return nil, fmt.Errorf("database fast row counter overflow")
				}
				bucket.Rows += value
				bucket.LowerRows = bucket.LowerRows || lower
			} else {
				if math.MaxUint64-bucket.Bytes < value {
					d.fastRejected++
					d.fastDegraded = true
					return nil, fmt.Errorf("database fast byte counter overflow")
				}
				bucket.Bytes += value
				bucket.LowerBytes = bucket.LowerBytes || lower
			}
			copyFast.LastEvent = at
			fastUpdates[key] = &copyFast

			var observed uint64
			anyLower := false
			cutoff := at.Add(-databaseFastSpan)
			for _, recent := range copyFast.Buckets {
				if recent.Start.IsZero() || recent.Start.Before(cutoff) || recent.Start.After(at) {
					continue
				}
				part := recent.Rows
				anyLower = anyLower || recent.LowerRows
				if metric == "bytes" {
					part = recent.Bytes
					anyLower = anyLower || recent.LowerBytes
				}
				if math.MaxUint64-observed < part {
					d.fastRejected++
					d.fastDegraded = true
					return nil, fmt.Errorf("database fast rolling counter overflow")
				}
				observed += part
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
			windowStart := at.Truncate(databaseFastSpan)
			if modelTrack.LastFastAlertWindow.Equal(windowStart) {
				continue
			}
			verdicts = append(verdicts, DatabaseVolumeVerdict{ProfileID: profile, Binary: binary, Subject: cloneSubject(subject), Resource: resource, Metric: metric, Hour: at.Truncate(time.Hour), ObservedAt: at, WindowStart: windowStart, Granularity: "rolling_15m", Observed: float64(observed), Expected: expected, SigmaAbove: z, Hours: 1, Samples: modelTrack.Samples, LowerBound: anyLower})
			updatedModel := *modelTrack
			updatedModel.LastFastAlertWindow = windowStart
			trackUpdates[key] = &updatedModel
		}
	}
	// Mark the authenticated report after all resource and counter validation.
	// This process-local replay cache bounds duplicate contribution; durable
	// alert dedup is separately bound by the checkpointed model window marker.
	newFast := 0
	for key := range fastUpdates {
		if d.fastTracks[key] == nil {
			newFast++
		}
	}
	if len(d.fastTracks)+newFast > d.cfg.MaxProfiles {
		d.fastDropped++
		d.fastDegraded = true
		return nil, fmt.Errorf("database fast profile capacity exhausted")
	}
	if len(verdicts) > 0 {
		if err := d.persistFastVerdictsLocked(verdicts, trackUpdates); err != nil {
			return nil, err
		}
		// Only expose a decision after its atomic outbox/model-marker commit.
	}
	for key, fast := range fastUpdates {
		d.fastTracks[key] = fast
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
	cutoff := now.Add(-databaseFastSpan)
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

func (d *DatabaseVolumeDetector) persistFastVerdictsLocked(verdicts []DatabaseVolumeVerdict, updates map[string]*databaseVolumeTrack) error {
	if d.cfg.Path == "" {
		d.blocked = fmt.Errorf("database-volume fast verdict requires durable checkpoint storage")
		return d.blocked
	}
	next := d.state
	next.Version = 2
	next.Pending = make(map[string]DatabaseVolumeVerdict, len(d.state.Pending)+len(verdicts))
	for id, v := range d.state.Pending {
		next.Pending[id] = v
	}
	next.Tracks = make(map[string]*databaseVolumeTrack, len(d.state.Tracks))
	for key, track := range d.state.Tracks {
		next.Tracks[key] = track
	}
	changed := false
	for key, track := range updates {
		next.Tracks[key] = track
		changed = true
	}
	for _, verdict := range verdicts {
		id := verdict.DeliveryID()
		if _, exists := next.Pending[id]; exists {
			continue
		}
		if len(next.Pending) >= 4096 {
			d.blocked = fmt.Errorf("database-volume alert outbox full")
			return d.blocked
		}
		next.Pending[id] = cloneDatabaseVerdict(verdict)
		changed = true
	}
	if !changed {
		return nil
	}
	if next.Revision == ^uint64(0) {
		d.blocked = fmt.Errorf("database-volume revision exhausted")
		return d.blocked
	}
	next.Revision++
	next.Digest = databaseStateDigest(next)
	raw, err := json.Marshal(next)
	if err == nil && len(raw) > d.cfg.MaxBytes {
		err = fmt.Errorf("database-volume fast decision checkpoint exceeds byte budget")
	}
	if err == nil && d.cfg.Path != "" {
		writer := d.checkpointWriter
		if writer == nil {
			writer = replaceDurable
		}
		err = writer(d.cfg.Path, raw)
	}
	if err != nil {
		d.blocked = err
		return err
	}
	d.state = next
	d.stateBytes = len(raw)
	return nil
}
