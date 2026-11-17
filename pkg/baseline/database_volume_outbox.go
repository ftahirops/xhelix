package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/xhelix/xhelix/pkg/model"
)

func (v DatabaseVolumeVerdict) DeliveryID() string {
	if v.Detection == databaseShapeNovelty {
		return databaseShapeReferenceKey(v.ProfileID, v.Resource)
	}
	domain := "xhelix.database-volume.alert.v1\x00"
	key := []string{v.ProfileID, v.Resource.ResourceKey(), v.Metric, v.Hour.UTC().Format(time.RFC3339Nano)}
	if v.Granularity == "rolling_15m" {
		domain = "xhelix.database-volume.fast-alert.v1\x00"
		key = []string{v.ProfileID, v.Resource.ResourceKey(), v.Metric, v.Granularity, v.WindowStart.UTC().Format(time.RFC3339Nano)}
	}
	raw, _ := json.Marshal(key)
	h := sha256.Sum256(append([]byte(domain), raw...))
	return hex.EncodeToString(h[:])
}
func cloneDatabaseVerdict(v DatabaseVolumeVerdict) DatabaseVolumeVerdict {
	v.Subject = cloneSubject(v.Subject)
	return v
}
func validDatabaseVerdict(v DatabaseVolumeVerdict) bool {
	valid := qualifiedDatabaseSubject(v.Subject) && validDatabaseResource(v.Resource) && v.ProfileID == ProfileKey(&Window{Binary: v.Binary, Subject: v.Subject}) && len(v.ProfileID) <= 16384 && len(v.Binary) > 0 && v.Hour.After(time.Unix(0, 0)) && v.Hour.Equal(v.Hour.Truncate(time.Hour))
	if !valid {
		return false
	}
	if v.Detection == databaseShapeNovelty {
		return v.Resource.Scope == "" && v.Resource.StatementShape != "" && v.Metric == "" && v.Granularity == "" && v.WindowStart.IsZero() && v.ObservedAt.IsZero() && v.Hours == 0 && v.Samples == 0 && v.Observed == 0 && v.Expected == 0 && v.SigmaAbove == 0 && !v.LowerBound && databaseShapeReferenceKey(v.ProfileID, v.Resource) != ""
	}
	if v.Detection != "" || (v.Metric != "rows" && v.Metric != "bytes") || v.Hours <= 0 || v.Hours > 168 || v.Samples <= 0 || v.Samples > 168 || v.Observed < 0 || v.Expected < 0 || v.SigmaAbove <= 0 || math.IsNaN(v.Observed) || math.IsInf(v.Observed, 0) || math.IsNaN(v.Expected) || math.IsInf(v.Expected, 0) || math.IsNaN(v.SigmaAbove) || math.IsInf(v.SigmaAbove, 0) {
		return false
	}
	if v.Granularity == "" {
		return v.WindowStart.IsZero() && v.ObservedAt.IsZero()
	}
	return v.Granularity == "rolling_15m" && v.WindowStart.After(time.Unix(0, 0)) && v.WindowStart.Equal(v.WindowStart.Truncate(databaseFastSpan)) && v.ObservedAt.After(time.Unix(0, 0)) && !v.ObservedAt.Before(v.WindowStart) && v.ObservedAt.Before(v.WindowStart.Add(databaseFastSpan)) && v.Hour.Equal(v.ObservedAt.Truncate(time.Hour)) && v.Hours == 1
}

// Alert is stable across restart/replay. The full 256-bit DeliveryID is the
// durable inbox key; the timestamped ULID is the compatible display/event ID.
func (v DatabaseVolumeVerdict) Alert() model.Alert {
	sensor := "baseline.database-volume"
	if v.Detection == databaseShapeNovelty {
		sensor = "baseline.database-shape"
	}
	ev := model.NewEvent(sensor, model.SeverityHigh)
	digest, _ := hex.DecodeString(v.DeliveryID())
	var id ulid.ULID
	timestamp := v.Hour
	if v.Granularity == "rolling_15m" {
		timestamp = v.ObservedAt
	}
	_ = id.SetTime(ulid.Timestamp(timestamp))
	copy(id[6:], digest[:10])
	ev.ID = id
	ev.Time = timestamp
	ev.Image = v.Binary
	ev.Comm = v.Binary
	ev.Tags["durable_alert_id"] = v.DeliveryID()
	ev.Tags["behavior_profile_id"] = v.ProfileID
	ev.Tags["fidelity"] = "adapter_reported"
	ev.Tags["db_system"], ev.Tags["db_name"], ev.Tags["db_principal"], ev.Tags["db_object"], ev.Tags["db_verb"] = v.Resource.System, v.Resource.Database, v.Resource.Principal, v.Resource.Object, v.Resource.Verb
	ev.Tags["db_scope"] = v.Resource.Scope
	ev.Tags["db_rows_kind"] = v.Resource.RowsKind
	if v.Detection == databaseShapeNovelty {
		ev.Tags["detection_kind"] = databaseShapeNovelty
		ev.Tags["db_query_fingerprint"] = "sql1:" + v.Resource.StatementShape
	} else {
		ev.Tags["metric"], ev.Tags["observed"], ev.Tags["expected"], ev.Tags["sigma_above"] = v.Metric, fmt.Sprintf("%.0f", v.Observed), fmt.Sprintf("%.2f", v.Expected), fmt.Sprintf("%.2f", v.SigmaAbove)
		ev.Tags["observed_hours"], ev.Tags["lower_bound"] = fmt.Sprint(v.Hours), fmt.Sprint(v.LowerBound)
	}
	if v.Granularity != "" {
		ev.Tags["detection_granularity"] = v.Granularity
		ev.Tags["window_start"] = v.WindowStart.UTC().Format(time.RFC3339)
		ev.Tags["elapsed_seconds"] = fmt.Sprint(int64(v.ObservedAt.Sub(v.WindowStart).Seconds()))
	}
	if v.Subject != nil {
		ev.Tags["app_id"], ev.Tags["tenant_id"], ev.Tags["deployment_digest"], ev.Tags["module_id"], ev.Tags["workflow"] = v.Subject.Application, v.Subject.Tenant, v.Subject.Version, v.Subject.Module, v.Subject.Workflow
	}
	ev.Raw = cloneDatabaseVerdict(v)
	if v.Detection == databaseShapeNovelty {
		return model.Alert{Event: ev, RuleID: "baseline.database_shape.novelty", Class: 2, Mode: model.ModeDetect, Action: "log", Reason: fmt.Sprintf("A previously unseen normalized database query shape was observed for %s, database %s, object %s, verb %s; SQL text and values are not retained", v.Resource.Principal, v.Resource.Database, v.Resource.Object, v.Resource.Verb)}
	}
	resource := v.Resource.Object
	if v.Resource.Scope == "database_aggregate_v1" {
		resource = "all objects for principal " + v.Resource.Principal
	}
	if v.Granularity == "rolling_15m" {
		return model.Alert{Event: ev, RuleID: "baseline.database_volume.fast", Class: 2, Mode: model.ModeDetect, Action: "log", Reason: fmt.Sprintf("Adapter-reported database %s volume: %.0f observed vs %.0f rate-scaled expected in a rolling 15-minute window, %.1f sigma; database %s, %s, verb %s", v.Metric, v.Observed, v.Expected, v.SigmaAbove, v.Resource.Database, resource, v.Resource.Verb)}
	}
	return model.Alert{Event: ev, RuleID: "baseline.database_volume", Class: 2, Mode: model.ModeDetect, Action: "log", Reason: fmt.Sprintf("Adapter-reported database %s volume: %.0f observed vs %.0f expected across %d observed hour(s), %.1f sigma; database %s, %s, verb %s", v.Metric, v.Observed, v.Expected, v.Hours, v.SigmaAbove, v.Resource.Database, resource, v.Resource.Verb)}
}
func (d *DatabaseVolumeDetector) PendingAlerts(limit int) []DatabaseVolumeVerdict {
	d.mu.Lock()
	defer d.mu.Unlock()
	if limit <= 0 || limit > 128 {
		limit = 128
	}
	ids := make([]string, 0, len(d.state.Pending))
	for id := range d.state.Pending {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := d.state.Pending[ids[i]], d.state.Pending[ids[j]]
		if a.Hour.Equal(b.Hour) {
			return ids[i] < ids[j]
		}
		return a.Hour.Before(b.Hour)
	})
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]DatabaseVolumeVerdict, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneDatabaseVerdict(d.state.Pending[id]))
	}
	return out
}

// AcknowledgeAlert is internal delivery bookkeeping, not incident release or
// permission approval. Call only after durable local acceptance succeeds.
func (d *DatabaseVolumeDetector) AcknowledgeAlert(id string) error {
	return d.AcknowledgeAlerts([]string{id})
}

// AcknowledgeAlerts commits one bounded delivery batch in one checkpoint.
func (d *DatabaseVolumeDetector) AcknowledgeAlerts(ids []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return fmt.Errorf("database-volume detector closed")
	}
	if d.blocked != nil {
		return d.blocked
	}
	if len(ids) > 128 {
		return fmt.Errorf("database-volume acknowledgement batch too large")
	}
	remove := map[string]bool{}
	for _, id := range ids {
		if _, exists := d.state.Pending[id]; exists {
			remove[id] = true
		}
	}
	if len(remove) == 0 {
		return nil
	}
	if d.state.Revision == ^uint64(0) {
		return fmt.Errorf("database-volume revision exhausted")
	}
	next := d.state
	next.Version = 4
	next.FastSequence = d.fastSequence
	next.FastTracks = cloneFastTracks(d.fastTracks)
	next.FastSeen = cloneFastSeen(d.fastSeen)
	next.Revision++
	next.Pending = make(map[string]DatabaseVolumeVerdict, len(d.state.Pending)-len(remove))
	for key, v := range d.state.Pending {
		if !remove[key] {
			next.Pending[key] = v
		}
	}
	next.Digest = databaseStateDigest(next)
	raw, err := json.Marshal(next)
	if err == nil && len(raw) > d.cfg.MaxBytes {
		err = fmt.Errorf("database-volume outbox acknowledgement byte budget")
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
	if d.cfg.Path != "" {
		if err := d.resetFastJournalLocked(); err != nil {
			d.blocked = err
			return err
		}
	}
	return nil
}
