package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestRateCheckpointRestartAndReplayProtection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate-detector.json")
	cfg := RateConfig{Alpha: 0.5, SigmaThreshold: 5, MinHistory: 3, MinAbsoluteEvents: 1, Path: path}
	d, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if v := d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i) * time.Hour), Events: 100}); v != nil {
			t.Fatalf("warmup alert: %+v", v)
		}
	}
	key := ProfileKey(&Window{Binary: "worker"})
	before := cloneRateTrack(d.tracks[key])
	probe := &Window{Binary: "worker", Hour: t0.Add(3 * time.Hour), Events: 500}
	expectedVerdict := d.ScoreOnly(probe)
	if expectedVerdict == nil {
		t.Fatal("test probe should score against the warm baseline")
	}
	revision := d.Stats().PersistenceRevision
	if revision != 3 {
		t.Fatalf("checkpoint revision=%d want 3", revision)
	}
	profilePath := filepath.Join(rateProfileDir(path), rateProfileFilename(key))
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := decodeRateProfile(raw)
	if err != nil {
		t.Fatal(err)
	}
	wireTrack := stored.Payload.Track
	if wireTrack.Mean != before.mean || wireTrack.Count != before.count || len(wireTrack.AllHist) != len(before.allHist) || wireTrack.Seasonal[seasonalSlot(t0)].Mean != 100 {
		t.Fatalf("checkpoint DTO omitted learned or seasonal state: %+v", wireTrack)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	loaded := restarted.tracks[key]
	if loaded == nil || loaded.mean != before.mean || loaded.referenceMean != before.referenceMean || loaded.count != before.count || !loaded.last.Equal(before.last) || restarted.Stats().PersistenceRevision != revision {
		t.Fatalf("checkpoint did not restore rate expectation: got=%+v prior=%+v stats=%+v", loaded, before, restarted.Stats())
	}
	if got := restarted.ScoreOnly(probe); !reflect.DeepEqual(got, expectedVerdict) {
		t.Fatalf("restart changed scoring output: before=%+v after=%+v", expectedVerdict, got)
	}
	if v := restarted.Observe(&Window{Binary: "worker", Hour: t0.Add(2 * time.Hour), Events: 1_000_000}); v != nil {
		t.Fatalf("reordered hour should be rejected before scoring after restart: %+v", v)
	}
	if v := restarted.Observe(&Window{Binary: "worker", Hour: t0.Add(2 * time.Hour), Events: 1_000_000}); v != nil {
		t.Fatalf("duplicate hour should be rejected before scoring after restart: %+v", v)
	}
	if got := restarted.Stats(); got.StaleWindows != 2 || got.WindowsObserved != 3 {
		t.Fatalf("restart replay diagnostics missing: %+v", got)
	}
	if got := restarted.tracks[key]; got.count != before.count || got.mean != before.mean || got.referenceMean != before.referenceMean {
		t.Fatalf("replayed input trained restored baseline: got=%+v prior=%+v", got, before)
	}
	if v := restarted.Observe(&Window{Binary: "worker", Hour: t0.Add(3 * time.Hour), Events: 100}); v != nil {
		t.Fatalf("clean next hour unexpectedly alerted: %+v", v)
	}
	if restarted.Stats().PersistenceRevision != revision+1 {
		t.Fatalf("new observation was not checkpointed: %+v", restarted.Stats())
	}
}

func TestRateCheckpointCorruptionFailsOpenAndLegacyConstructorBlocksLearning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate.json")
	cfg := RateConfig{MinHistory: 2, MinAbsoluteEvents: 1, Path: path}
	d, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker", Hour: t0, Events: 10})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(rateProfileDir(path), rateProfileFilename(ProfileKey(&Window{Binary: "worker"})))
	if err := os.WriteFile(profilePath, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRateDetector(cfg); err == nil {
		t.Fatal("corrupt checkpoint silently opened as an empty baseline")
	}
	compat := NewRateDetector(cfg)
	defer compat.Close()
	if !compat.Stats().PersistenceBlocked {
		t.Fatal("compatibility constructor concealed persistence corruption")
	}
	compat.Observe(&Window{Binary: "new-worker", Hour: t0.Add(time.Hour), Events: 10})
	if len(compat.tracks) != 0 {
		t.Fatal("failed persistent startup admitted a fresh learning profile")
	}
}

func TestRatePerProfileCheckpointWriteAmplificationBounded(t *testing.T) {
	newDetector := func(path string) *RateDetector {
		d, err := OpenRateDetector(RateConfig{MinHistory: 2, MinAbsoluteEvents: 1, Path: path})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	t0 := time.Date(2026, 9, 7, 0, 0, 0, 0, time.UTC)
	measure := func(profileCount int) int {
		d := newDetector(filepath.Join(t.TempDir(), "rate.json"))
		defer d.Close()
		var written int
		d.checkpointWriter = func(path string, raw []byte) error {
			written += len(raw)
			return replaceDurable(path, raw)
		}
		for i := 0; i < profileCount; i++ {
			d.Observe(&Window{Binary: fmt.Sprintf("worker-%04d", i), Hour: t0, Events: 10})
		}
		written = 0
		d.Observe(&Window{Binary: "worker-0000", Hour: t0.Add(time.Hour), Events: 10})
		return written
	}
	small, large := measure(1), measure(500)
	if small == 0 || large != small {
		t.Fatalf("one-profile update write grew with unrelated profile count: small=%d large=%d", small, large)
	}
}

func TestRateCheckpointRecoversUncommittedProfileOrphan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate.json")
	cfg := RateConfig{MinHistory: 2, MinAbsoluteEvents: 1, Path: path}
	d, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.checkpointWriter = func(path string, raw []byte) error {
		if err := replaceDurable(path, raw); err != nil {
			return err
		}
		return os.ErrPermission // emulate failure after the profile file, before registry commit
	}
	t0 := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker", Hour: t0, Events: 10})
	if d.Stats().Binaries != 0 || !d.Stats().PersistenceBlocked {
		t.Fatalf("failed pre-commit profile became active: %+v", d.Stats())
	}
	_ = d.Close()

	restarted, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatalf("unregistered orphan should be recoverable: %v", err)
	}
	defer restarted.Close()
	if restarted.Stats().Binaries != 0 {
		t.Fatalf("orphan profile was learned without registry commit: %+v", restarted.Stats())
	}
}

func TestRateCheckpointRecoversStaleMarkerAndIncompleteRegistryTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate.json")
	cfg := RateConfig{MinHistory: 2, MinAbsoluteEvents: 1, Path: path}
	d, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker", Hour: t0, Events: 10})
	_ = d.Close()
	registry, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Model a crash after the synced registry commit but before marker refresh.
	staleMarker, _ := json.Marshal(rateRegistryMarker{Version: rateRegistryMarkerVersion, Chain: rateRegistryGenesis()})
	if err := replaceDurable(path+".initialized", staleMarker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(append([]byte(nil), registry...), '"'), 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenRateDetector(cfg)
	if err != nil {
		t.Fatalf("stale marker plus incomplete tail should recover committed prefix: %v", err)
	}
	defer restarted.Close()
	if restarted.Stats().Binaries != 1 {
		t.Fatalf("recovery lost committed baseline: %+v", restarted.Stats())
	}
	cleaned, err := os.ReadFile(path)
	if err != nil || !reflect.DeepEqual(cleaned, registry) {
		t.Fatalf("incomplete registry tail was not safely truncated: raw=%q err=%v", cleaned, err)
	}
	markerRaw, err := os.ReadFile(path + ".initialized")
	if err != nil {
		t.Fatal(err)
	}
	var marker rateRegistryMarker
	if err := json.Unmarshal(markerRaw, &marker); err != nil || marker.Count != 1 || marker.Bytes != len(registry) {
		t.Fatalf("stale registry marker was not advanced: marker=%+v err=%v", marker, err)
	}
}

func TestRateCheckpointPersistenceFailureRestoresStateAndFreezesLearning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate.json")
	d, err := OpenRateDetector(RateConfig{MinHistory: 2, MinAbsoluteEvents: 1, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.checkpointWriter = func(string, []byte) error { return os.ErrPermission }
	t0 := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker", Hour: t0, Events: 10})
	if len(d.tracks) != 0 || !d.Stats().PersistenceBlocked || d.Stats().PersistenceErrors != 1 {
		t.Fatalf("failed checkpoint was admitted: profiles=%d stats=%+v", len(d.tracks), d.Stats())
	}
	d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Hour), Events: 10})
	if len(d.tracks) != 0 {
		t.Fatal("learning resumed after persistence failure")
	}
}

func TestRateCheckpointFailureRollsBackExistingTrack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate.json")
	d, err := OpenRateDetector(RateConfig{Alpha: 0.5, MinHistory: 4, MinAbsoluteEvents: 1, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	t0 := time.Date(2026, 9, 5, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker", Hour: t0, Events: 10})
	key := ProfileKey(&Window{Binary: "worker"})
	before := cloneRateTrack(d.tracks[key])
	d.checkpointWriter = func(string, []byte) error { return os.ErrPermission }
	d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Hour), Events: 20})
	if got := d.tracks[key]; got.mean != before.mean || got.count != before.count || !got.last.Equal(before.last) || d.Stats().PersistenceErrors != 1 {
		t.Fatalf("uncommitted update survived failed checkpoint: before=%+v after=%+v stats=%+v", before, got, d.Stats())
	}
	d.Observe(&Window{Binary: "worker", Hour: t0.Add(2 * time.Hour), Events: 30})
	if got := d.tracks[key]; got.mean != before.mean || got.count != before.count || !got.last.Equal(before.last) {
		t.Fatalf("learning resumed after failed persistence: before=%+v after=%+v", before, got)
	}
}

func TestNewRateDetectorEmptyPathKeepsInMemorySemantics(t *testing.T) {
	d := NewRateDetector(RateConfig{MinHistory: 2, MinAbsoluteEvents: 1})
	t0 := time.Date(2026, 9, 4, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker", Hour: t0, Events: 10})
	if got := d.Stats(); got.PersistenceBlocked || got.PersistenceRevision != 0 || got.Binaries != 1 {
		t.Fatalf("empty path changed legacy behavior: %+v", got)
	}
}
