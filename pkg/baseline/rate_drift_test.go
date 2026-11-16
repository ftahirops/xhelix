package baseline

import (
	"testing"
	"time"
)

func TestRateDetectorCatchesGradualDriftAgainstFrozenReference(t *testing.T) {
	d := NewRateDetector(RateConfig{Alpha: 0.5, SigmaThreshold: 5, MinHistory: 4, MinAbsoluteEvents: 1})
	t0 := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if verdict := d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i) * time.Hour), Events: 100}); verdict != nil {
			t.Fatalf("warmup unexpectedly alerted: %+v", verdict)
		}
	}
	key := ProfileKey(&Window{Binary: "worker"})
	track := d.tracks[key]
	if !track.referenceReady || track.referenceCount != 4 || track.referenceMean != 100 {
		t.Fatalf("initial statistical reference not sealed: %+v", track)
	}

	var drift *RateVerdict
	for i, events := range []uint64{101, 102, 103, 104, 105} {
		verdict := d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i+4) * time.Hour), Events: events})
		if events < 105 && verdict != nil {
			t.Fatalf("small incremental change fired early at %d: %+v", events, verdict)
		}
		if events == 105 {
			drift = verdict
		}
	}
	if drift == nil || !drift.ReferenceDrift || drift.ReferenceSigmaAbove < 5 || drift.SigmaAbove >= 5 {
		t.Fatalf("gradual drift was not isolated from current-window spike scoring: %+v", drift)
	}
	if drift.ReferenceMean != 100 || drift.ReferenceStdDev != 1 {
		t.Fatalf("drift verdict lost frozen reference: %+v", drift)
	}
	if track.mean != 103.0625 || len(track.allHist) != 8 {
		t.Fatalf("drifted observation trained moving expectations or p95 history: mean=%v history=%d", track.mean, len(track.allHist))
	}
	if verdict := d.Observe(&Window{Binary: "worker", Hour: t0.Add(9 * time.Hour), Events: 106}); verdict == nil || !verdict.ReferenceDrift {
		t.Fatalf("continued drift escaped frozen reference: %+v", verdict)
	}
	if track.mean != 103.0625 || len(track.allHist) != 8 {
		t.Fatalf("continued drift changed expectations: mean=%v history=%d", track.mean, len(track.allHist))
	}
}

func TestRateDetectorCatchesDownwardDriftAgainstFrozenReference(t *testing.T) {
	d := NewRateDetector(RateConfig{Alpha: 0.5, SigmaThreshold: 4, MinHistory: 4, MinAbsoluteEvents: 10, SeasonalMinHistory: 100})
	t0 := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if v := d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i) * time.Hour), Events: 100}); v != nil {
			t.Fatalf("warmup unexpectedly alerted: %+v", v)
		}
	}
	track := d.tracks[ProfileKey(&Window{Binary: "worker"})]
	priorCount, priorMean, priorHistory := track.count, track.mean, len(track.allHist)
	v := d.Observe(&Window{Binary: "worker", Hour: t0.Add(4 * time.Hour), Events: 0})
	if v == nil || !v.ReferenceDrift || v.ReferenceSigmaAbove >= -4 {
		t.Fatalf("large downward change was not reported against the frozen reference: %+v", v)
	}
	if v.ReferenceMean != 100 || track.referenceMean != 100 || track.mean != priorMean || track.count != priorCount || len(track.allHist) != priorHistory {
		t.Fatalf("downward anomaly changed learned expectations: verdict=%+v track=%+v", v, track)
	}
	// Repeated low windows remain anomalous; they do not become the new normal
	// merely by incrementing the readiness/sample count.
	v = d.Observe(&Window{Binary: "worker", Hour: t0.Add(5 * time.Hour), Events: 0})
	if v == nil || !v.ReferenceDrift || track.mean != priorMean || track.count != priorCount {
		t.Fatalf("repeated downward activity was learned as normal: verdict=%+v track=%+v", v, track)
	}
}

func TestIncompleteWindowCanBeScoredButCannotTrainRateReference(t *testing.T) {
	d := NewRateDetector(RateConfig{SigmaThreshold: 5, MinHistory: 3, MinAbsoluteEvents: 1})
	t0 := time.Date(2026, 7, 2, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i) * time.Hour), Events: 100})
	}
	track := d.tracks[ProfileKey(&Window{Binary: "worker"})]
	beforeCount, beforeMean, beforeReferenceCount := track.count, track.mean, track.referenceCount
	verdict := d.Observe(&Window{Binary: "worker", Hour: t0.Add(3 * time.Hour), Events: 1000, Incomplete: true})
	if verdict == nil {
		t.Fatal("incomplete feature evidence hid a measurable event-volume spike")
	}
	if track.count != beforeCount || track.mean != beforeMean || track.referenceCount != beforeReferenceCount {
		t.Fatalf("incomplete window altered statistical state: before=(%d,%v,%d) after=(%d,%v,%d)", beforeCount, beforeMean, beforeReferenceCount, track.count, track.mean, track.referenceCount)
	}
}

func TestRateDetectorScoresLowVolumeSeasonalDeviationWithoutLearningIt(t *testing.T) {
	d := NewRateDetector(RateConfig{Alpha: 0.5, SigmaThreshold: 5, SeasonalSigmaThreshold: 3, MinHistory: 24, MinAbsoluteEvents: 100, MinSeasonalDelta: 10, SeasonalMinHistory: 2})
	t0 := time.Date(2026, 7, 6, 0, 0, 0, 0, time.UTC) // Monday, UTC
	for i := 0; i < 3*7*24; i++ {
		count := uint64(100)
		if i%(7*24) == 0 {
			count = 1
		} // consistently quiet Monday midnight
		if v := d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i) * time.Hour), Events: count}); v != nil {
			t.Fatalf("seasonal warmup unexpectedly alerted at hour %d: %+v", i, v)
		}
	}
	track := d.tracks[ProfileKey(&Window{Binary: "worker"})]
	seasonal := &track.seasonal[seasonalSlot(t0)]
	if seasonal.count != 3 || seasonal.mean != 1 {
		t.Fatalf("seasonal baseline not established from clean slots: %+v", *seasonal)
	}
	before := *seasonal
	verdict := d.Observe(&Window{Binary: "worker", Hour: t0.Add(3 * 7 * 24 * time.Hour), Events: 50})
	if verdict == nil || !verdict.SeasonalDrift || verdict.SeasonalSigma < 3 || verdict.CurrentEvents >= 100 {
		t.Fatalf("low-volume seasonal deviation was not scored: %+v", verdict)
	}
	if got := *seasonal; got != before {
		t.Fatalf("seasonal anomaly contaminated its reference: before=%+v after=%+v", before, got)
	}
}

func TestRateDetectorRejectsDuplicateAndReorderedLearningWindows(t *testing.T) {
	d := NewRateDetector(RateConfig{MinHistory: 3, MinAbsoluteEvents: 1, SigmaThreshold: 3})
	t0 := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		d.Observe(&Window{Binary: "worker", Hour: t0.Add(time.Duration(i) * time.Hour), Events: 10})
	}
	track := d.tracks[ProfileKey(&Window{Binary: "worker"})]
	beforeCount, beforeMean, beforeHistory := track.count, track.mean, len(track.allHist)
	for _, hour := range []time.Time{t0.Add(2 * time.Hour), t0.Add(time.Hour)} {
		if v := d.Observe(&Window{Binary: "worker", Hour: hour, Events: 10000}); v != nil {
			t.Fatalf("stale duplicate should not be rescored or admitted: %+v", v)
		}
	}
	if track.count != beforeCount || track.mean != beforeMean || len(track.allHist) != beforeHistory {
		t.Fatalf("stale windows changed baseline: count=%d mean=%v history=%d", track.count, track.mean, len(track.allHist))
	}
	if got := d.Stats().StaleWindows; got != 2 {
		t.Fatalf("stale-window counter=%d, want 2", got)
	}
	if v := d.Observe(&Window{Binary: "worker", Hour: t0.Add(3 * time.Hour), Events: 10000}); v == nil {
		t.Fatal("fresh hour after stale inputs was not scored")
	}
}

func TestRateDetectorBoundsProfileCardinalityAndIdentitySize(t *testing.T) {
	d := NewRateDetector(RateConfig{MaxProfiles: 1, MinHistory: 2})
	t0 := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	d.Observe(&Window{Binary: "worker-a", Hour: t0, Events: 10})
	d.Observe(&Window{Binary: "worker-b", Hour: t0, Events: 10})
	if got := d.Stats(); got.Binaries != 1 || got.DroppedProfiles != 1 {
		t.Fatalf("profile cardinality was not bounded/accounted: %+v", got)
	}
	if verdict := d.Observe(&Window{Binary: "x" + string(make([]byte, 8192)), Hour: t0, Events: 10}); verdict != nil {
		t.Fatal("oversized identity should be rejected before profile-key construction")
	}
	if got := d.Stats(); got.Binaries != 1 || got.DroppedProfiles != 1 || got.RejectedWindows != 1 {
		t.Fatalf("oversized identity changed bounded profile state: %+v", got)
	}
	if verdict := d.Observe(&Window{Binary: "worker-a", Hour: t0.Add(time.Minute), Events: 1000}); verdict != nil {
		t.Fatalf("non-hour-aligned window unexpectedly scored: %+v", verdict)
	}
	if got := d.Stats(); got.RejectedWindows != 2 || got.Binaries != 1 {
		t.Fatalf("invalid time bucket was not rejected/accounted: %+v", got)
	}
}
