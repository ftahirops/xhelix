package baseline

import (
	"encoding/json"
	"errors"
	"os"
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

func TestDatabaseFastPathSuppressesOverlappingWindowAlertsByElapsedTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	firstAt := now.Add(4*time.Hour + 14*time.Minute)
	if verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(firstAt, 1, 60), firstAt); err != nil || len(verdicts) != 1 {
		t.Fatalf("first fast verdict: %d %v", len(verdicts), err)
	}
	// This crosses an aligned 15-minute boundary only two minutes after the
	// first alert. The rolling window overlaps heavily, so it must be quiet.
	boundaryAt := firstAt.Add(2 * time.Minute)
	if verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(boundaryAt, 2, 80), boundaryAt); err != nil || len(verdicts) != 0 {
		t.Fatalf("overlapping-window duplicate escaped cooldown: %d %v", len(verdicts), err)
	}
	// Once a full rolling-span cooldown has elapsed, a still-abnormal window
	// can alert again.
	realertAt := firstAt.Add(databaseFastSpan + time.Second)
	if verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(realertAt, 3, 80), realertAt); err != nil || len(verdicts) != 1 {
		t.Fatalf("alert did not resume after cooldown: %d %v", len(verdicts), err)
	}
}

func TestDatabaseFastPathAccumulatorAndReplaySurviveRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	at := now.Add(4*time.Hour + time.Minute)
	first := fastDBEvent(at, 1, 30)
	if verdicts, err := d.ObserveRuntimeOperation(first, at); err != nil || len(verdicts) != 0 {
		t.Fatalf("initial sub-threshold observation: %d %v", len(verdicts), err)
	}
	if len(d.fastSeen) != 1 || countFastObservations(d.fastTracks) != 1 {
		t.Fatal("fast accumulator/replay identity was not checkpointed")
	}
	if info, err := os.Stat(cfg.Path + ".fastlog"); err != nil || info.Size() == 0 {
		t.Fatal("fast operation journal was not durably appended", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := volumeDetector(t, cfg)
	if replay, err := reopened.ObserveRuntimeOperation(first, at); err != nil || len(replay) != 0 {
		t.Fatalf("replayed operation after restart: %d %v", len(replay), err)
	}
	secondAt := at.Add(time.Minute)
	verdicts, err := reopened.ObserveRuntimeOperation(fastDBEvent(secondAt, 2, 30), secondAt)
	if err != nil || len(verdicts) != 1 || verdicts[0].Observed != 60 {
		t.Fatalf("restart lost or double-counted rolling observations: %+v %v", verdicts, err)
	}
}

func TestDatabaseFastPathUsesExactRollingCutoffAcrossRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	firstAt := now.Add(4*time.Hour + time.Minute)
	first := fastDBEvent(firstAt, 1, 40)
	if verdicts, err := d.ObserveRuntimeOperation(first, firstAt); err != nil || len(verdicts) != 0 {
		t.Fatalf("initial sub-threshold observation: %d %v", len(verdicts), err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := volumeDetector(t, cfg)
	secondAt := firstAt.Add(15 * time.Minute)
	verdicts, err := reopened.ObserveRuntimeOperation(fastDBEvent(secondAt, 2, 60), secondAt)
	if err != nil || len(verdicts) != 1 || verdicts[0].Observed != 100 {
		t.Fatalf("event exactly at rolling cutoff was lost or bucketed ambiguously: %+v %v", verdicts, err)
	}
}

func TestDatabaseVolumeV2MigrationWarmsFastWindowFailClosed(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Hour).Add(-4 * time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, base)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	legacy := d.state
	legacy.Version = 2
	legacy.FastTracks = nil
	legacy.FastSeen = nil
	legacy.FastNotBefore = time.Time{}
	legacy.Digest = databaseStateDigest(legacy)
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	migrated := volumeDetector(t, cfg)
	if migrated.state.Version != 4 || !migrated.state.FastNotBefore.After(time.Now().UTC()) {
		t.Fatalf("legacy checkpoint did not establish a conservative fast warmup: %+v", migrated.state)
	}
	at := time.Now().UTC()
	if verdicts, err := migrated.ObserveRuntimeOperation(fastDBEvent(at, 1, 5000), at); err != nil || len(verdicts) != 0 || len(migrated.fastSeen) != 1 {
		t.Fatalf("migration warmup exposed a verdict or failed to collect fresh coverage: %+v %v", verdicts, err)
	}
}

func TestDatabaseFastJournalAppendFailureBlocksWithoutAdmission(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	d.fastJournalWriter = func(string, []byte, int) (bool, error) { return false, errors.New("simulated append failure") }
	at := now.Add(4*time.Hour + time.Minute)
	e := fastDBEvent(at, 1, 10)
	if verdicts, err := d.ObserveRuntimeOperation(e, at); err == nil || len(verdicts) != 0 {
		t.Fatalf("failed journal append was accepted: %+v %v", verdicts, err)
	}
	if len(d.fastSeen) != 0 || countFastObservations(d.fastTracks) != 0 || !d.Stats().Blocked {
		t.Fatal("failed journal append changed authoritative fast state")
	}
}

func TestDatabaseFastJournalCapacityCompactsWithCurrentOperation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	d.fastJournalWriter = func(string, []byte, int) (bool, error) { return false, errDatabaseFastJournalFull }
	at := now.Add(4*time.Hour + time.Minute)
	e := fastDBEvent(at, 1, 10)
	if verdicts, err := d.ObserveRuntimeOperation(e, at); err != nil || len(verdicts) != 0 {
		t.Fatalf("full-journal compaction rejected operation: %+v %v", verdicts, err)
	}
	id := fastOperationID(e.Execution.Session, e.Execution.Sequence, e.Execution.ReportHash)
	if d.state.FastSequence != 1 || d.state.FastSeen[id].IsZero() || len(d.fastSeen) != 1 {
		t.Fatal("compaction checkpoint omitted the current operation")
	}
	info, err := os.Stat(cfg.Path + ".fastlog")
	if err != nil || info.Size() != 0 {
		t.Fatalf("fast journal was not compacted: %v %v", info, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := volumeDetector(t, cfg)
	if replay, err := reopened.ObserveRuntimeOperation(e, at); err != nil || len(replay) != 0 || reopened.Stats().FastDuplicates != 1 {
		t.Fatalf("compacted operation replayed: %+v %v", replay, err)
	}
}

func TestDatabaseFastJournalTornTailFailsClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 50}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	at := now.Add(4*time.Hour + time.Minute)
	if verdicts, err := d.ObserveRuntimeOperation(fastDBEvent(at, 1, 10), at); err != nil || len(verdicts) != 0 {
		t.Fatalf("journal seed operation: %+v %v", verdicts, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(cfg.Path+".fastlog", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("{truncated")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenDatabaseVolumeDetector(cfg); err == nil {
		opened.Close()
		t.Fatal("torn fast journal tail was silently accepted")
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
