package ml

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/tests/behaviorbench"
)

// Test-only adapter drives the production AnomalyDetector through the public
// Observe API while controlling its clock from labeled hourly trace samples.
// It does not exist in production builds and does not change detector behavior.
type behaviorBenchAdapter struct {
	detector *AnomalyDetector
	now      time.Time
	seen     map[string]struct{}
}

func newBehaviorBenchAdapter() *behaviorBenchAdapter {
	a := &behaviorBenchAdapter{detector: NewDetector(8, 3), seen: map[string]struct{}{}}
	a.detector.now = func() time.Time { return a.now }
	return a
}

func (a *behaviorBenchAdapter) Train(samples []behaviorbench.Observation) error {
	if a == nil || a.detector == nil || len(samples) == 0 {
		return fmt.Errorf("training trace required")
	}
	for _, sample := range samples {
		if _, err := a.apply(sample, false); err != nil {
			return err
		}
	}
	return nil
}

func (a *behaviorBenchAdapter) Detect(sample behaviorbench.Observation) (bool, error) {
	return a.apply(sample, true)
}

func (a *behaviorBenchAdapter) apply(sample behaviorbench.Observation, score bool) (bool, error) {
	if sample.At.IsZero() || sample.App == "" {
		return false, fmt.Errorf("hourly app observation required")
	}
	key := sample.Org + "\x00" + sample.Tenant + "\x00" + sample.App + "\x00" + sample.Version + "\x00" + sample.Role + "\x00" + sample.At.UTC().Format(time.RFC3339)
	if _, exists := a.seen[key]; exists {
		return false, fmt.Errorf("multiple behaviorbench samples in one workload/hour")
	}
	a.seen[key] = struct{}{}
	weight := sample.Weight
	if weight == 0 {
		weight = 1
	}
	a.now = sample.At
	var alert bool
	for i := uint32(0); i < weight; i++ {
		ev := model.NewEvent("behaviorbench.volume", model.SeverityInfo)
		ev.Comm = sample.App
		ev.UID = 0
		if a.detector.Observe(ev) && score {
			alert = true
		}
	}
	return alert, nil
}

type fixedVolumeDetector struct{ threshold uint32 }

func (d fixedVolumeDetector) Train([]behaviorbench.Observation) error { return nil }
func (d fixedVolumeDetector) Detect(sample behaviorbench.Observation) (bool, error) {
	return sample.Weight >= d.threshold, nil
}

func TestHeldOutVolumeComparisonProductionMLAgainstFixedThreshold(t *testing.T) {
	samples, split, exposure := behaviorbench.SyntheticVolumeFixture()
	comparison, err := behaviorbench.Compare(samples, split, exposure, []behaviorbench.Candidate{
		{Name: "xhelix-statistical-event-volume", Factory: func() (behaviorbench.Detector, func() error, error) {
			return newBehaviorBenchAdapter(), nil, nil
		}},
		{Name: "fixed-volume-threshold-250", Factory: func() (behaviorbench.Detector, func() error, error) {
			return fixedVolumeDetector{threshold: 250}, nil, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if comparison.SplitMode != behaviorbench.Temporal || len(comparison.Candidates) != 2 {
		t.Fatalf("comparison metadata incomplete: %+v", comparison)
	}
	statistical := comparison.Candidates[0].Report
	threshold := comparison.Candidates[1].Report
	if statistical.TruePositive != 2 || statistical.FalsePositive != 1 || statistical.FalseNegative != 0 || statistical.TrueNegative != 1 {
		t.Fatalf("unexpected production statistical-detector scores on synthetic fixture: %+v", statistical)
	}
	if threshold.TruePositive != 1 || threshold.FalsePositive != 0 || threshold.FalseNegative != 1 || threshold.TrueNegative != 2 {
		t.Fatalf("unexpected fixed-threshold scores on synthetic fixture: %+v", threshold)
	}
	if statistical.Recall <= threshold.Recall || statistical.Precision >= threshold.Precision {
		t.Fatalf("fixture should demonstrate the sensitivity/false-alert tradeoff, ml=%+v threshold=%+v", statistical, threshold)
	}
	encoded, err := json.Marshal(comparison)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SYNTHETIC HARNESS VALIDATION ONLY; not real-world efficacy evidence: %s", encoded)
}
