package baseline

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func fastDBEvent(at time.Time, sequence uint64, rows uint64) model.Event {
	e := model.NewEvent("runtime.adapter", model.SeverityInfo)
	e.Time, e.PID, e.CGroupID = at, 123, 9
	e.Image, e.Comm = "runtime-adapter:orders-go", "orders-go"
	e.Workload = &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "a", Application: "shop", DeploymentDigest: "release", Generation: 1, Role: "web", Signer: "deployer", ManifestHash: strings.Repeat("a", 64)}
	e.Execution = &model.ExecutionContext{Authenticated: true, LearningAllowed: true, Stage: "operation", Key: "request", Kind: "request", Workflow: "GET /orders", Module: "orders", Adapter: "go", Session: "session", Sequence: sequence, BootID: "boot", ProcessStartBootNS: 10, EventBootNS: 20, StartedAt: at.Add(-time.Minute), ReportHash: strings.Repeat("b", 63) + string(rune('0'+sequence%10))}
	e.Tags = map[string]string{"kind": "runtime_operation", "runtime_operation_kind": "database", "runtime_outcome": "success", "db_system": "postgres", "db_name": "shop", "db_principal": "orders_reader", "db_object": "orders", "db_verb": "SELECT", "db_rows_kind": "consumed", "db_rows_known": "true", "db_rows": fmtUint(rows), "db_bytes_known": "false", "db_result_state": "complete"}
	return e
}

func fmtUint(v uint64) string { return strconv.FormatUint(v, 10) }

func TestDatabaseFastPathScoresWithoutTrainingAndDeduplicates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	var track *databaseVolumeTrack
	for _, candidate := range d.state.Tracks {
		if candidate.Metric == "rows" {
			track = candidate
			break
		}
	}
	if track == nil {
		t.Fatal("missing trained rows track")
	}
	mean, m2, samples := track.Mean, track.M2, track.Samples
	at := now.Add(4*time.Hour + time.Minute)
	e := fastDBEvent(at, 1, 60)
	verdicts, err := d.ObserveRuntimeOperation(e, at)
	if err != nil || len(verdicts) != 1 {
		t.Fatalf("fast verdict: got %d, err %v", len(verdicts), err)
	}
	if verdicts[0].Granularity != "rolling_15m" || verdicts[0].Observed != 60 || verdicts[0].Expected != 25 {
		t.Fatalf("unexpected fast verdict: %+v", verdicts[0])
	}
	if track.Mean != mean || track.M2 != m2 || track.Samples != samples {
		t.Fatal("fast scoring mutated hourly training model")
	}
	if replay, err := d.ObserveRuntimeOperation(e, at); err != nil || len(replay) != 0 || d.Stats().FastDuplicates != 1 {
		t.Fatalf("duplicate replay was not ignored: %+v, %v", replay, err)
	}
	if !validDatabaseVerdict(verdicts[0]) {
		t.Fatal("fast outbox verdict does not validate")
	}
	if len(d.PendingAlerts(10)) != 1 {
		t.Fatal("fast verdict not persisted to outbox")
	}
}

func TestDatabaseFastPathPersistsWindowDedupeAcrossRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	at := now.Add(4*time.Hour + time.Minute)
	verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(at, 1, 60), at)
	if err != nil || len(verdicts) != 1 {
		t.Fatalf("fast verdict: %d %v", len(verdicts), err)
	}
	id := verdicts[0].DeliveryID()
	if err := d.AcknowledgeAlert(id); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := volumeDetector(t, cfg)
	if pending := reopened.PendingAlerts(10); len(pending) != 0 {
		t.Fatalf("acknowledged alert reappeared: %d", len(pending))
	}
	// New operations in the same stable 15-minute delivery window cannot
	// generate another alert after the first one was acknowledged.
	if repeated, err := reopened.ObserveRuntimeOperation(fastDBEvent(at.Add(time.Minute), 2, 80), at.Add(time.Minute)); err != nil || len(repeated) != 0 {
		t.Fatalf("same-window alert repeated: %d %v", len(repeated), err)
	}
}

func TestDatabaseFastPathUnknownValuesDoNotBecomeZeroEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 4, Sigma: 3, MinRows: 1})
	trainDatabaseVolume(t, d, now)
	e := fastDBEvent(now.Add(4*time.Hour+time.Minute), 1, 0)
	e.Tags["db_rows_known"] = "false"
	verdicts, err := d.ObserveRuntimeOperation(e, e.Time)
	if err != nil || len(verdicts) != 0 || len(d.fastTracks) != 0 {
		t.Fatalf("unknown rows contributed evidence: %d %v", len(verdicts), err)
	}
}

func TestDatabaseFastPathDoesNotExposeVerdictWhenCheckpointFails(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50})
	trainDatabaseVolume(t, d, now)
	d.checkpointWriter = func(string, []byte) error { return errors.New("simulated checkpoint failure") }
	at := now.Add(4*time.Hour + time.Minute)
	verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(at, 1, 60), at)
	if err == nil || len(verdicts) != 0 {
		t.Fatalf("uncommitted verdict escaped: %+v err=%v", verdicts, err)
	}
	if !d.Stats().Blocked || len(d.state.Pending) != 0 {
		t.Fatal("checkpoint failure did not block the detector cleanly")
	}
	for _, track := range d.state.Tracks {
		if !track.LastFastAlertWindow.IsZero() {
			t.Fatal("failed checkpoint persisted repeat-suppression marker in memory")
		}
	}
}

func TestDatabaseFastPathFailsClosedWithoutCheckpointPath(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	d := volumeDetector(t, DatabaseVolumeConfig{WarmupHours: 4, Sigma: 3, MinRows: 50})
	trainDatabaseVolume(t, d, now)
	at := now.Add(4*time.Hour + time.Minute)
	verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(at, 1, 60), at)
	if err == nil || len(verdicts) != 0 || !d.Stats().Blocked {
		t.Fatalf("pathless detector exposed a non-durable decision: verdicts=%d err=%v stats=%+v", len(verdicts), err, d.Stats())
	}
}
