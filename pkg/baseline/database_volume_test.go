package baseline

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func databaseWindow(hour time.Time, rows uint64) *Window {
	resource := model.DatabaseMeasurement{System: "postgres", Database: "shop", Principal: "orders_reader", Object: "orders", Verb: "SELECT", RowsKind: "consumed"}
	return &Window{Binary: "runtime-adapter:orders-go", Subject: &Subject{Application: "shop", Tenant: "a", Organization: "org", Generation: 1, Version: "release", Role: "web", IdentitySource: "signed_intent", AttributionConfidence: "reported_context", Module: "orders", Workflow: "GET /orders", Fidelity: "adapter_reported", AuthenticatedIntent: true}, Hour: hour, Events: 1, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: 1, SuccessfulEnds: 1}, DatabaseUsage: map[string]*DatabaseUsage{resource.ResourceKey(): {Resource: resource, Results: 1, Rows: rows, UnknownBytes: 1}}}
}
func databaseWindowWithShape(hour time.Time, rows uint64, shape string) *Window {
	w := databaseWindow(hour, rows)
	for _, usage := range w.DatabaseUsage {
		resource := usage.Resource
		resource.StatementShape = shape
		usage.Resource = resource
		w.DatabaseUsage = map[string]*DatabaseUsage{resource.ResourceKey(): usage}
		break
	}
	return w
}
func volumeDetector(t *testing.T, cfg DatabaseVolumeConfig) *DatabaseVolumeDetector {
	t.Helper()
	d, err := OpenDatabaseVolumeDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}
func trainDatabaseVolume(t *testing.T, d *DatabaseVolumeDetector, now time.Time) {
	t.Helper()
	for i, v := range []uint64{80, 120, 80, 120} {
		if alerts, err := d.Observe(databaseWindow(now.Add(time.Duration(i)*time.Hour), v), true); err != nil || len(alerts) != 0 {
			t.Fatal("warmup failed", alerts, err)
		}
	}
}
func TestDatabaseVolumeDetectsBulkAndAccumulatedExtractionWithoutNewConnections(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{WarmupHours: 4, RollingHours: 24, Sigma: 3, MinRows: 100}
	for _, mode := range []string{"bulk", "slow"} {
		t.Run(mode, func(t *testing.T) {
			d := volumeDetector(t, cfg)
			trainDatabaseVolume(t, d, now)
			for i := 4; i < 8; i++ {
				value := uint64(140)
				if mode == "bulk" {
					value = 10000
				}
				alerts, err := d.Observe(databaseWindow(now.Add(time.Duration(i)*time.Hour), value), true)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "bulk" && len(alerts) != 1 {
					t.Fatal("bulk extraction on familiar resource missed", alerts)
				}
				if mode == "slow" && i == 4 && len(alerts) != 0 {
					t.Fatal("single below-threshold deviation should accumulate first")
				}
				if mode == "slow" && i == 7 && (len(alerts) != 1 || alerts[0].Hours < 2) {
					t.Fatal("accumulated extraction missed", alerts)
				}
			}
			for _, track := range d.state.Tracks {
				if track.Samples != 4 || track.Mean != 100 {
					t.Fatal("extraction raised its own expectation", track.Samples, track.Mean)
				}
			}
		})
	}
}

func TestDatabaseVolumeDetectsExtractionSplitAcrossObjects(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 4, RollingHours: 24, Sigma: 3, MinRows: 140})
	window := func(hour time.Time, established, newObject uint64) *Window {
		w := databaseWindow(hour, established)
		var base model.DatabaseMeasurement
		for _, u := range w.DatabaseUsage {
			base = u.Resource
		}
		base.StatementShape = strings.Repeat("a", 64)
		audit := base
		audit.Object = "audit_events"
		audit.StatementShape = strings.Repeat("b", 64)
		w.DatabaseUsage[audit.ResourceKey()] = &DatabaseUsage{Resource: audit, Results: 1, Rows: established, UnknownBytes: 1}
		if newObject > 0 {
			for i, object := range []string{"customer_notes", "token_cache"} {
				other := base
				other.Object = object
				other.StatementShape = strings.Repeat(string(rune('c'+i)), 64)
				w.DatabaseUsage[other.ResourceKey()] = &DatabaseUsage{Resource: other, Results: 1, Rows: newObject, UnknownBytes: 1}
			}
		}
		return w
	}
	for i := 0; i < 4; i++ {
		if alerts, err := d.Observe(window(now.Add(time.Duration(i)*time.Hour), 50, 0), true); err != nil || len(alerts) != 0 {
			t.Fatal("multi-object warmup failed", alerts, err)
		}
	}
	// Existing objects stay at their normal per-object volumes. Extraction adds
	// two previously unseen objects with individually sub-floor reads. The total
	// reaches 180 against the learned 100-row database/principal/verb envelope.
	alerts, err := d.Observe(window(now.Add(4*time.Hour), 50, 40), false)
	if err != nil || len(alerts) != 1 || alerts[0].Resource.Scope != "database_aggregate_v1" || alerts[0].Metric != "rows" || alerts[0].Observed != 180 || alerts[0].Expected != 100 {
		t.Fatal("split extraction across objects was not detected by scoped aggregate", alerts, err)
	}
	if alerts[0].LowerBound {
		t.Fatal("complete adapter counts should not be mislabeled as a lower bound", alerts[0])
	}
	otherTenant := window(now.Add(5*time.Hour), 500, 0)
	otherTenant.Subject.Tenant = "another-tenant"
	if alerts, err := d.Observe(otherTenant, false); err != nil || len(alerts) != 0 {
		t.Fatal("aggregate model crossed tenant boundary", alerts, err)
	}
	otherModule := window(now.Add(5*time.Hour), 500, 0)
	otherModule.Subject.Module = "report-worker"
	if alerts, err := d.Observe(otherModule, false); err != nil || len(alerts) != 0 {
		t.Fatal("aggregate model crossed module boundary", alerts, err)
	}
	for _, track := range d.state.Tracks {
		if track.Resource.Scope == "database_aggregate_v1" && (track.Samples != 4 || track.Mean != 100) {
			t.Fatal("detected aggregate updated the normal reference", track.Samples, track.Mean)
		}
	}
}
func TestDatabaseVolumeUnknownPartialScopesAndReplay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 4, Sigma: 3, MinRows: 100})
	trainDatabaseVolume(t, d, now)
	w := databaseWindow(now.Add(4*time.Hour), 3000)
	for _, u := range w.DatabaseUsage {
		u.PartialResults = 1
	}
	w.LearningExcluded = true
	alerts, err := d.Observe(w, false)
	if err != nil || len(alerts) != 1 || !alerts[0].LowerBound {
		t.Fatal("known lower bound hidden by partial/frozen state", alerts, err)
	}
	rev := d.Stats().Revision
	if alerts, err := d.Observe(w, true); err != nil || len(alerts) != 0 || d.Stats().Revision != rev {
		t.Fatal("same-hour replay changed model", alerts, err)
	}
	other := databaseWindow(now.Add(5*time.Hour), 10000)
	other.Subject.Tenant = "other"
	if alerts, err := d.Observe(other, false); err != nil || len(alerts) != 0 {
		t.Fatal("borrowed another tenant's model", alerts, err)
	}
	other.Subject.Tenant = "a"
	other.Subject.Module = "cache"
	if alerts, err := d.Observe(other, false); err != nil || len(alerts) != 0 {
		t.Fatal("borrowed another module's model", alerts, err)
	}
	unknown := databaseWindow(now.Add(6*time.Hour), 0)
	for _, u := range unknown.DatabaseUsage {
		u.UnknownRows = 1
	}
	rev = d.Stats().Revision
	if alerts, err := d.Observe(unknown, true); err != nil || len(alerts) != 0 || d.Stats().Revision != rev {
		t.Fatal("unknown volume imputed as zero", alerts, err)
	}
}
func TestDatabaseVolumeBoundsAndNoBytesWithoutByteEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 1, MaxProfiles: 1, RollingHours: 2, MinRows: 100})
	for i := 0; i < 5; i++ {
		w := databaseWindow(now.Add(time.Duration(i)*time.Hour), 0)
		if _, err := d.Observe(w, true); err != nil {
			t.Fatal(err)
		}
	}
	if d.Stats().Profiles != 1 {
		t.Fatal("unsupported bytes trained a zero model", d.Stats())
	}
	for _, track := range d.state.Tracks {
		if len(track.Buckets) > 2 {
			t.Fatal("unbounded rolling history")
		}
	}
	w := databaseWindow(now.Add(6*time.Hour), 100)
	w.Subject.Module = "cache"
	if _, err := d.Observe(w, true); err != nil {
		t.Fatal(err)
	}
	if d.Stats().Profiles != 1 || d.Stats().Dropped != 1 {
		t.Fatal("profile budget failed", d.Stats())
	}
	tiny := volumeDetector(t, DatabaseVolumeConfig{MaxBytes: 128})
	if _, err := tiny.Observe(w, true); err == nil || !tiny.Stats().Blocked || tiny.Stats().Revision != 0 {
		t.Fatal("byte budget failed open", tiny.Stats())
	}
}

func TestDatabaseQueryShapeNoveltyIsBoundedDetectOnlyAndDurable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: t.TempDir() + "/database.json", WarmupHours: 2, MaxProfiles: 8, MinRows: 100}
	d := volumeDetector(t, cfg)
	shapeA, shapeB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for i, rows := range []uint64{80, 120} {
		if verdicts, err := d.Observe(databaseWindowWithShape(now.Add(time.Duration(i)*time.Hour), rows, shapeA), true); err != nil || len(verdicts) != 0 {
			t.Fatalf("shape reference warmup: verdicts=%+v err=%v", verdicts, err)
		}
	}
	trackCount := len(d.state.Tracks)
	for _, track := range d.state.Tracks {
		if track.Mean != 100 || track.Samples != 2 {
			t.Fatalf("unexpected volume expectation: %+v", track)
		}
	}
	verdicts, err := d.Observe(databaseWindowWithShape(now.Add(2*time.Hour), 1, shapeB), false)
	if err != nil || len(verdicts) != 1 || verdicts[0].Detection != databaseShapeNovelty || verdicts[0].Resource.StatementShape != shapeB {
		t.Fatalf("low-volume new query shape was not detected: verdicts=%+v err=%v", verdicts, err)
	}
	alert := verdicts[0].Alert()
	if alert.RuleID != "baseline.database_shape.novelty" || alert.Event.Tags["db_query_fingerprint"] != "sql1:"+shapeB || strings.Contains(alert.Reason, shapeB) || !validDatabaseVerdict(verdicts[0]) {
		t.Fatalf("shape alert is invalid or leaks a fingerprint into prose: %+v", alert)
	}
	if len(d.state.Tracks) != trackCount || len(d.state.ShapeReferences) != 1 {
		t.Fatal("detect-only shape changed reference/model cardinality")
	}
	for _, ref := range d.state.ShapeReferences {
		if ref.Resource.StatementShape != shapeA {
			t.Fatal("detect-only shape entered the learned reference set", ref)
		}
	}
	for _, track := range d.state.Tracks {
		if track.Mean != 100 || track.Samples != 2 {
			t.Fatal("new shape changed the volume model", track)
		}
	}
	if len(d.PendingAlerts(10)) != 1 {
		t.Fatal("query-shape anomaly was not persisted to the alert outbox")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := volumeDetector(t, cfg)
	if reopened.state.Version != 4 || len(reopened.PendingAlerts(10)) != 1 || len(reopened.state.ShapeAlerts) != 1 {
		t.Fatal("query-shape alert/dedup state did not survive restart")
	}
	if err := reopened.AcknowledgeAlert(verdicts[0].DeliveryID()); err != nil {
		t.Fatal(err)
	}
	if repeat, err := reopened.Observe(databaseWindowWithShape(now.Add(3*time.Hour), 1, shapeB), false); err != nil || len(repeat) != 0 {
		t.Fatalf("same novel shape repeated alerts after durable acknowledgement: %+v %v", repeat, err)
	}
	if known, err := reopened.Observe(databaseWindowWithShape(now.Add(4*time.Hour), 1, shapeA), false); err != nil || len(known) != 0 {
		t.Fatalf("known shape was reported as novel: %+v %v", known, err)
	}
	unknownScope := databaseWindowWithShape(now.Add(5*time.Hour), 1, shapeB)
	unknownScope.Subject.Module = "new-module"
	if absent, err := reopened.Observe(unknownScope, false); err != nil || len(absent) != 0 {
		t.Fatalf("unprofiled module borrowed another module's shape reference: %+v %v", absent, err)
	}
	withoutFingerprint := databaseWindow(now.Add(6*time.Hour), 1)
	if absent, err := reopened.Observe(withoutFingerprint, false); err != nil || len(absent) != 0 {
		t.Fatalf("missing query fingerprint was treated as novel: %+v %v", absent, err)
	}
}

func TestDatabaseQueryShapeReferenceCapacityFailsClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 1, MaxProfiles: 1, MinRows: 100})
	if _, err := d.Observe(databaseWindowWithShape(now, 1, strings.Repeat("a", 64)), true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Observe(databaseWindowWithShape(now.Add(time.Hour), 1, strings.Repeat("b", 64)), true); err == nil || !d.Stats().Blocked {
		t.Fatal("shape-reference overflow was admitted or hidden", err, d.Stats())
	}
}

func TestDatabaseQueryShapeV3CheckpointMigrationRecoversRetainedShapes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "database.json"), WarmupHours: 1}
	d := volumeDetector(t, cfg)
	shape := strings.Repeat("c", 64)
	if _, err := d.Observe(databaseWindowWithShape(now, 1, shape), true); err != nil {
		t.Fatal(err)
	}
	legacy := d.state
	legacy.Version = 3
	legacy.ShapeReferences = nil
	legacy.ShapeAlerts = nil
	legacy.Revision++
	legacy.Digest = databaseStateDigest(legacy)
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := replaceDurable(cfg.Path, raw); err != nil {
		t.Fatal(err)
	}
	reopened := volumeDetector(t, cfg)
	if reopened.state.Version != 4 || len(reopened.state.ShapeReferences) != 1 {
		t.Fatalf("v3 query-shape history was not migrated: version=%d refs=%d", reopened.state.Version, len(reopened.state.ShapeReferences))
	}
	for _, ref := range reopened.state.ShapeReferences {
		if ref.Resource.StatementShape != shape {
			t.Fatalf("migration restored the wrong shape: %+v", ref)
		}
	}
}

func TestDatabaseQueryShapeNoveltyCreatesScopedLearningRestriction(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 1, MinRows: 100})
	shapeA, shapeB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if _, err := d.Observe(databaseWindowWithShape(now, 1, shapeA), true); err != nil {
		t.Fatal(err)
	}
	verdicts, err := d.Observe(databaseWindowWithShape(now.Add(time.Hour), 1, shapeB), false)
	if err != nil || len(verdicts) != 1 || verdicts[0].Detection != databaseShapeNovelty {
		t.Fatalf("shape novelty not produced: %+v %v", verdicts, err)
	}
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	if _, err := s.RestrictDatabaseVolume(verdicts[0]); err != nil {
		t.Fatal("shape novelty failed to persist its learning restriction", err)
	}
	state, err := s.IncidentState()
	if err != nil || len(state.Records) != 1 || state.Records[0].DetectedRule != "baseline.database_shape.novelty" || state.Records[0].Actor != "detector:baseline.database_shape.novelty" {
		t.Fatalf("shape incident scope/identity invalid: %+v %v", state, err)
	}
}
func TestDatabaseUsageCountsOnlyTerminalResultsAndKeepsUnknownExplicit(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{MaxKeysPerWindow: 4})
	e := coverageEvent("begin", "request", now)
	a.Observe(e)
	e = coverageEvent("operation", "request", now)
	e.Tags["runtime_operation_kind"] = "database"
	e.Tags["db_system"] = "postgres"
	e.Tags["db_name"] = "shop"
	e.Tags["db_principal"] = "reader"
	e.Tags["db_object"] = "orders"
	e.Tags["db_verb"] = "SELECT"
	e.Tags["db_rows_kind"] = "consumed"
	// The wire report may contain arbitrary tags, but a runtime adapter cannot
	// assert the detector's internal aggregate scope.
	e.Tags["db_scope"] = "database_aggregate_v1"
	e.Tags["runtime_outcome"] = "attempt"
	a.Observe(e)
	e.Tags["runtime_outcome"] = "success"
	e.Tags["db_rows_known"] = "true"
	e.Tags["db_rows"] = "0"
	e.Tags["db_result_state"] = "complete"
	a.Observe(e)
	e.Tags["db_rows_known"] = "false"
	delete(e.Tags, "db_rows")
	a.Observe(e)
	a.Observe(coverageEvent("end", "request", now))
	windows := a.FlushAll()
	if len(windows) != 1 || len(windows[0].DatabaseUsage) != 1 {
		t.Fatal("terminal resource usage missing", windows)
	}
	for _, u := range windows[0].DatabaseUsage {
		if u.Results != 2 || u.Rows != 0 || u.UnknownRows != 1 || u.UnknownBytes != 2 || u.Resource.Scope != "" {
			t.Fatal("unknown or attempt counted as known zero", u)
		}
	}
	if a.Stats().MemoryBytes != 0 {
		t.Fatal("usage budget not released")
	}
	// Quantitative metadata must not be exported through coarse fleet uploads.
	if len(cohortWindows(windows)[0].DatabaseUsage) != 0 || len(windows[0].DatabaseUsage) != 1 {
		t.Fatal("fleet projection leaked or mutated local resource usage")
	}
}
func TestDatabaseUsageCardinalityBudget(t *testing.T) {
	now := time.Now().UTC()
	a := NewAggregator(Config{MaxKeysPerWindow: 2, MaxBytes: 8192})
	for i := 0; i < 50; i++ {
		e := coverageEvent("operation", "r", now)
		e.Tags["runtime_operation_kind"] = "database"
		e.Tags["runtime_outcome"] = "success"
		e.Tags["db_system"] = "p"
		e.Tags["db_name"] = "d"
		e.Tags["db_principal"] = "r"
		e.Tags["db_object"] = fmt.Sprint(i)
		e.Tags["db_verb"] = "SELECT"
		e.Tags["db_rows_kind"] = "consumed"
		e.Tags["db_rows_known"] = "true"
		e.Tags["db_rows"] = "1"
		a.Observe(e)
	}
	stats := a.Stats()
	if stats.MemoryBytes > 8192 || stats.DroppedFeatures == 0 {
		t.Fatal(stats)
	}
	for _, w := range a.FlushAll() {
		if len(w.DatabaseUsage) > 2 || !w.Incomplete {
			t.Fatal("usage map unbounded or incomplete omitted")
		}
	}
}

func TestDatabaseUsageTracksQueryShapeAndSurfacesCardinalityLoss(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	a := NewAggregator(Config{MaxKeysPerWindow: 2, MaxBytes: 8192})
	for i := 0; i < 3; i++ {
		e := coverageEvent("operation", "request", now)
		e.Tags["runtime_operation_kind"] = "database"
		e.Tags["runtime_outcome"] = "success"
		e.Tags["db_system"] = "postgres"
		e.Tags["db_name"] = "shop"
		e.Tags["db_principal"] = "reader"
		e.Tags["db_object"] = "orders"
		e.Tags["db_verb"] = "SELECT"
		e.Tags["db_statement_shape"] = strings.Repeat(string(rune('a'+i)), 64)
		e.Tags["db_rows_kind"] = "consumed"
		e.Tags["db_rows_known"] = "true"
		e.Tags["db_rows"] = "1"
		e.Tags["db_result_state"] = "complete"
		a.Observe(e)
	}
	windows := a.FlushAll()
	if len(windows) != 1 || len(windows[0].DatabaseUsage) != 2 || !windows[0].Incomplete {
		t.Fatalf("query shape cardinality was not bounded and marked incomplete: %+v", windows)
	}
	shapes := map[string]bool{}
	for _, usage := range windows[0].DatabaseUsage {
		if usage.Resource.StatementShape == "" {
			t.Fatal("database usage omitted the query shape")
		}
		shapes[usage.Resource.StatementShape] = true
	}
	if len(shapes) != 2 {
		t.Fatalf("shape-specific statistics collapsed: %v", shapes)
	}
	if a.Stats().MemoryBytes != 0 {
		t.Fatal("shape-specific usage reservations were not released")
	}
}

func TestFleetProjectionDoesNotExportLocalSemanticResourceIdentities(t *testing.T) {
	w := databaseWindow(time.Now().UTC().Truncate(time.Hour), 10)
	w.Syscalls = map[string]uint64{"runtime.adapter": 1, "runtime-database-v1:private-resource": 1, "runtime-secret-v1:private-secret": 1}
	copy := cohortWindows([]*Window{w})[0]
	if len(copy.Syscalls) != 1 || copy.Syscalls["runtime.adapter"] != 1 || copy.DatabaseUsage != nil || len(w.Syscalls) != 3 || len(w.DatabaseUsage) != 1 {
		t.Fatal("fleet projection leaked or mutated local resource data")
	}
}
