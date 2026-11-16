//go:build linux

package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestDatabaseVolumeRestartAndCheckpointFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 100}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	if other, err := OpenDatabaseVolumeDetector(cfg); err == nil {
		other.Close()
		t.Fatal("second checkpoint owner admitted")
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := volumeDetector(t, cfg)
	alerts, err := restarted.Observe(databaseWindow(now.Add(4*time.Hour), 10000), true)
	if err != nil || len(alerts) != 1 {
		t.Fatal("restart forgot established volume expectation", alerts, err)
	}
	rev := restarted.Stats().Revision
	restarted.checkpointWriter = func(string, []byte) error { return fmt.Errorf("disk full") }
	alerts, err = restarted.Observe(databaseWindow(now.Add(5*time.Hour), 10000), true)
	if err == nil || len(alerts) != 1 || !restarted.Stats().Blocked || restarted.Stats().Revision != rev {
		t.Fatal("failed commit lost detection or changed authoritative state", alerts, err)
	}
	restarted.Close()
	recovered := volumeDetector(t, cfg)
	if recovered.Stats().Revision != rev {
		t.Fatal("failed write became committed")
	}
	recovered.Close()
	if err := os.Remove(cfg.Path); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenDatabaseVolumeDetector(cfg); err == nil {
		opened.Close()
		t.Fatal("missing initialized checkpoint silently reset expectations")
	}
}

func TestDatabaseVolumeAmbiguousCommitRequiresReopenAndCorruptionFailsClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 100}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	rev := d.Stats().Revision
	d.checkpointWriter = func(path string, raw []byte) error {
		if err := replaceDurable(path, raw); err != nil {
			return err
		}
		return ErrCheckpointAmbiguous
	}
	if alerts, err := d.Observe(databaseWindow(now.Add(4*time.Hour), 10000), true); err == nil || len(alerts) != 1 || !d.Stats().Blocked || d.Stats().Revision != rev {
		t.Fatal("ambiguous commit asserted success or hid detection", alerts, err)
	}
	d.Close()
	reopened := volumeDetector(t, cfg)
	if reopened.Stats().Revision != rev+1 {
		t.Fatal("reopen did not verify authoritative checkpoint")
	}
	reopened.Close()
	if err := os.WriteFile(cfg.Path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if d, err := OpenDatabaseVolumeDetector(cfg); err == nil {
		d.Close()
		t.Fatal("corrupt state silently reinitialized expectations")
	}
}

func TestDatabaseOutboxSurvivesDecisionCrashAndAcknowledgementFailure(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 100}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	verdicts, err := d.Observe(databaseWindow(now.Add(4*time.Hour), 10000), true)
	if err != nil || len(verdicts) != 1 {
		t.Fatal(verdicts, err)
	}
	id := verdicts[0].DeliveryID()
	before, _ := json.Marshal(verdicts[0].Alert())
	d.Close()
	reopened := volumeDetector(t, cfg)
	pending := reopened.PendingAlerts(100)
	if len(pending) != 1 || pending[0].DeliveryID() != id || reopened.Stats().Pending != 1 {
		t.Fatal("decision checkpoint lost undelivered alert", pending)
	}
	after, _ := json.Marshal(pending[0].Alert())
	if !bytes.Equal(before, after) {
		t.Fatal("restart changed alert ID/body")
	}
	// A replayed input must not retrain or create a second pending alert.
	rev := reopened.Stats().Revision
	if _, err := reopened.Observe(databaseWindow(now.Add(4*time.Hour), 10000), true); err != nil || reopened.Stats().Revision != rev {
		t.Fatal("replay changed decision checkpoint", err)
	}
	reopened.checkpointWriter = func(string, []byte) error { return fmt.Errorf("ack disk full") }
	if err := reopened.AcknowledgeAlert(id); err == nil || reopened.Stats().Pending != 1 {
		t.Fatal("failed acknowledgement erased outbox item")
	}
	reopened.Close()
	recovered := volumeDetector(t, cfg)
	if len(recovered.PendingAlerts(100)) != 1 {
		t.Fatal("failed acknowledgement survived as deletion")
	}
	if err := recovered.AcknowledgeAlert(id); err != nil {
		t.Fatal(err)
	}
	recovered.Close()
	final := volumeDetector(t, cfg)
	if final.Stats().Pending != 0 {
		t.Fatal("successful acknowledgement did not persist")
	}
}

func TestLegacyDatabaseModelRetainsExpectationAndAdoptsVersionedOutbox(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 100}
	d := volumeDetector(t, cfg)
	trainDatabaseVolume(t, d, now)
	legacy := d.state
	legacy.Version = 1
	legacy.Pending = nil
	legacy.Digest = databaseStateDigest(legacy)
	d.Close()
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceDurable(cfg.Path, raw); err != nil {
		t.Fatal(err)
	}
	reopened := volumeDetector(t, cfg)
	alerts, err := reopened.Observe(databaseWindow(now.Add(4*time.Hour), 10000), true)
	if err != nil || len(alerts) != 1 || reopened.Stats().Pending != 1 || reopened.state.Version != 3 {
		t.Fatal("legacy reference lost or outbox not adopted", alerts, err)
	}
}

func TestDatabaseAggregateExpectationSurvivesRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := DatabaseVolumeConfig{Path: filepath.Join(t.TempDir(), "volume.json"), WarmupHours: 4, Sigma: 3, MinRows: 140}
	window := func(hour time.Time, newObjects bool) *Window {
		w := databaseWindow(hour, 50)
		var base model.DatabaseMeasurement
		for _, u := range w.DatabaseUsage {
			base = u.Resource
		}
		audit := base
		audit.Object = "audit_events"
		w.DatabaseUsage[audit.ResourceKey()] = &DatabaseUsage{Resource: audit, Results: 1, Rows: 50, UnknownBytes: 1}
		if newObjects {
			for _, object := range []string{"customer_notes", "token_cache"} {
				resource := base
				resource.Object = object
				w.DatabaseUsage[resource.ResourceKey()] = &DatabaseUsage{Resource: resource, Results: 1, Rows: 40, UnknownBytes: 1}
			}
		}
		return w
	}
	d := volumeDetector(t, cfg)
	for i := 0; i < 4; i++ {
		if alerts, err := d.Observe(window(now.Add(time.Duration(i)*time.Hour), false), true); err != nil || len(alerts) != 0 {
			t.Fatal("aggregate warmup failed", alerts, err)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := volumeDetector(t, cfg)
	alerts, err := restarted.Observe(window(now.Add(4*time.Hour), true), false)
	if err != nil || len(alerts) != 1 || alerts[0].Resource.Scope != "database_aggregate_v1" || alerts[0].Observed != 180 {
		t.Fatal("restart lost the scoped aggregate reference", alerts, err)
	}
}
