package behaviorbench

import (
	"fmt"
	"testing"
	"time"
)

func TestEvaluateRunsXhelixBaselineScorer(t *testing.T) {
	t0 := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	cut := t0.Add(time.Hour)
	knownPeer := "peer=tcp://203.0.113.10:443"
	novelPeer := "peer=tcp://198.51.100.40:443"
	samples := []Sample{
		{EventID: "train", At: t0, Org: "o", Tenant: "t", App: "nginx", Version: "v1", Role: "web", Label: Normal, Evidence: Supported, Feature: knownPeer},
		{EventID: "normal", At: cut, Org: "o", Tenant: "t", App: "nginx", Version: "v1", Role: "web", Label: Normal, Evidence: Supported, Feature: knownPeer},
		{EventID: "c2-first", At: cut.Add(time.Hour), Org: "o", Tenant: "t", App: "nginx", Version: "v1", Role: "web", Label: Malicious, Evidence: Supported, Incident: "c2-1", Feature: novelPeer},
		{EventID: "c2-repeat", At: cut.Add(2 * time.Hour), Org: "o", Tenant: "t", App: "nginx", Version: "v1", Role: "web", Label: Malicious, Evidence: Supported, Incident: "c2-1", Feature: novelPeer},
	}
	exposure := []Exposure{{Org: "o", Tenant: "t", App: "nginx", Start: cut, End: cut.Add(3 * time.Hour)}}
	detector, err := NewXhelixScorerDetector()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := detector.Close(); err != nil {
			t.Errorf("close detector: %v", err)
		}
	})
	report, err := Evaluate(samples, Split{Cutoff: cut, Mode: Temporal}, exposure, detector)
	if err != nil {
		t.Fatal(err)
	}
	if report.TrainSamples != 1 || report.TrueNegative != 1 || report.FalseNegative != 1 || report.TruePositive != 1 {
		t.Fatalf("unexpected xhelix scorer evaluation: %+v", report)
	}
	if report.MeanDetectionLatency != time.Hour {
		t.Fatalf("expected one-hour set-diff hysteresis latency, got %s", report.MeanDetectionLatency)
	}
}

func TestXhelixScorerRejectsMultipleObservationsPerWorkloadHour(t *testing.T) {
	detector, err := NewXhelixScorerDetector()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = detector.Close() })
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	observations := []Observation{
		{At: at, Org: "o", Tenant: "t", App: "a", Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.10:443"},
		{At: at.Add(time.Minute), Org: "o", Tenant: "t", App: "a", Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.11:443"},
	}
	if err := detector.Train(observations); err != nil {
		t.Fatal(err)
	}
	if _, err := detector.Detect(Observation{At: at.Add(time.Hour), Org: "o", Tenant: "t", App: "a", Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.10:443"}); err != nil {
		t.Fatal(err)
	}
	if _, err := detector.Detect(Observation{At: at.Add(time.Hour + time.Minute), Org: "o", Tenant: "t", App: "a", Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.11:443"}); err == nil {
		t.Fatal("second event in same hourly workload window accepted")
	}
}

func TestXhelixScorerBoundsTrainingProfiles(t *testing.T) {
	detector, err := NewXhelixScorerDetector()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = detector.Close() })
	at := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	observations := make([]Observation, 0, MaxScorerProfiles+1)
	for i := 0; i <= MaxScorerProfiles; i++ {
		observations = append(observations, Observation{At: at, Org: "o", Tenant: "t", App: fmt.Sprintf("app-%d", i), Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.10:443"})
	}
	if err := detector.Train(observations); err == nil {
		t.Fatal("training accepted more workload profiles than its bound")
	}
}

func BenchmarkXhelixScorerDetectKnownPeer(b *testing.B) {
	detector, err := NewXhelixScorerDetector()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := detector.Close(); err != nil {
			b.Errorf("close detector: %v", err)
		}
	})
	base := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	if err := detector.Train([]Observation{{At: base, Org: "o", Tenant: "t", App: "nginx", Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.10:443"}}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		observation := Observation{At: base.Add(time.Duration(i+1) * time.Hour), Org: "o", Tenant: "t", App: "nginx", Version: "v1", Role: "web", Feature: "peer=tcp://203.0.113.10:443"}
		if _, err := detector.Detect(observation); err != nil {
			b.Fatal(err)
		}
	}
}
