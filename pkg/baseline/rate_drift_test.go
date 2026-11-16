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
