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
	raw, _ := json.Marshal([]string{v.ProfileID, v.Resource.ResourceKey(), v.Metric, v.Hour.UTC().Format(time.RFC3339Nano)})
	h := sha256.Sum256(append([]byte("xhelix.database-volume.alert.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}
func cloneDatabaseVerdict(v DatabaseVolumeVerdict) DatabaseVolumeVerdict {
	v.Subject = cloneSubject(v.Subject)
	return v
}
func validDatabaseVerdict(v DatabaseVolumeVerdict) bool {
	return qualifiedDatabaseSubject(v.Subject) && validDatabaseResource(v.Resource) && v.ProfileID == ProfileKey(&Window{Binary: v.Binary, Subject: v.Subject}) && len(v.ProfileID) <= 16384 && (v.Metric == "rows" || v.Metric == "bytes") && v.Hour.After(time.Unix(0, 0)) && v.Hour.Equal(v.Hour.Truncate(time.Hour)) && v.Hours > 0 && v.Hours <= 168 && v.Samples > 0 && v.Samples <= 168 && v.Observed >= 0 && v.Expected >= 0 && v.SigmaAbove > 0 && !math.IsNaN(v.Observed) && !math.IsInf(v.Observed, 0) && !math.IsNaN(v.Expected) && !math.IsInf(v.Expected, 0) && !math.IsNaN(v.SigmaAbove) && !math.IsInf(v.SigmaAbove, 0)
}

// Alert is stable across restart/replay. The full 256-bit DeliveryID is the
// durable inbox key; the timestamped ULID is the compatible display/event ID.
func (v DatabaseVolumeVerdict) Alert() model.Alert {
	ev := model.NewEvent("baseline.database-volume", model.SeverityHigh)
	digest, _ := hex.DecodeString(v.DeliveryID())
	var id ulid.ULID
	_ = id.SetTime(ulid.Timestamp(v.Hour))
	copy(id[6:], digest[:10])
	ev.ID = id
	ev.Time = v.Hour
	ev.Image = v.Binary
	ev.Comm = v.Binary
	ev.Tags["durable_alert_id"] = v.DeliveryID()
	ev.Tags["behavior_profile_id"] = v.ProfileID
	ev.Tags["fidelity"] = "adapter_reported"
	ev.Tags["db_system"], ev.Tags["db_name"], ev.Tags["db_principal"], ev.Tags["db_object"], ev.Tags["db_verb"] = v.Resource.System, v.Resource.Database, v.Resource.Principal, v.Resource.Object, v.Resource.Verb
	ev.Tags["db_scope"] = v.Resource.Scope
	ev.Tags["db_rows_kind"] = v.Resource.RowsKind
	ev.Tags["metric"], ev.Tags["observed"], ev.Tags["expected"], ev.Tags["sigma_above"] = v.Metric, fmt.Sprintf("%.0f", v.Observed), fmt.Sprintf("%.2f", v.Expected), fmt.Sprintf("%.2f", v.SigmaAbove)
	ev.Tags["observed_hours"], ev.Tags["lower_bound"] = fmt.Sprint(v.Hours), fmt.Sprint(v.LowerBound)
	if v.Subject != nil {
		ev.Tags["app_id"], ev.Tags["tenant_id"], ev.Tags["deployment_digest"], ev.Tags["module_id"], ev.Tags["workflow"] = v.Subject.Application, v.Subject.Tenant, v.Subject.Version, v.Subject.Module, v.Subject.Workflow
	}
	ev.Raw = cloneDatabaseVerdict(v)
	resource := v.Resource.Object
	if v.Resource.Scope == "database_aggregate_v1" {
		resource = "all objects for principal " + v.Resource.Principal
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
	next.Version = 2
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
	return nil
}
