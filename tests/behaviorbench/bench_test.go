package behaviorbench

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type featureDetector struct {
	trained  []Observation
	trainErr error
	seen     []Observation
}

func (d *featureDetector) Train(observations []Observation) error {
	if d.trainErr != nil {
		return d.trainErr
	}
	d.trained = append([]Observation(nil), observations...)
	return nil
}
func (d *featureDetector) Detect(observation Observation) (bool, error) {
	d.seen = append(d.seen, observation)
	return observation.Feature == "peer=203.0.113.9", nil
}

func fixture() ([]Sample, Split, []Exposure) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cut := t0.Add(24 * time.Hour)
	sample := func(id string, at time.Time, version, feature string, label Label, evidence Evidence, incident string) Sample {
		return Sample{EventID: id, At: at, Org: "org", Tenant: "tenant", App: "web", Version: version, Role: "frontend", Feature: feature, Label: label, Evidence: evidence, Incident: incident}
	}
	samples := []Sample{
		sample("train-1", t0.Add(time.Hour), "v1", "request:read", Normal, Supported, ""),
		sample("train-amb", t0.Add(2*time.Hour), "v1", "request:uncertain", Normal, Ambiguous, ""),
		sample("train-threat", t0.Add(3*time.Hour), "v1", "peer=203.0.113.9", Malicious, Supported, "training-incident"),
		sample("test-normal", cut.Add(time.Hour), "v1", "request:read", Normal, Supported, ""),
		sample("incident-first", cut.Add(2*time.Hour), "v1", "operation=enumerate", Malicious, Supported, "incident-1"),
		sample("incident-alert", cut.Add(3*time.Hour), "v1", "peer=203.0.113.9", Malicious, Supported, "incident-1"),
		sample("false-alert", cut.Add(4*time.Hour), "v1", "peer=203.0.113.9", Normal, Supported, ""),
		sample("unsupported-threat", cut.Add(5*time.Hour), "v1", "operation=unknown", Malicious, Unsupported, "incident-2"),
		sample("ambiguous-threat", cut.Add(6*time.Hour), "v1", "operation=ambiguous", Malicious, Ambiguous, "incident-3"),
	}
	exposure := []Exposure{
		{Org: "org", Tenant: "tenant", App: "web", Start: cut, End: cut.Add(48 * time.Hour)},
		{Org: "org", Tenant: "tenant", App: "web", Start: cut.Add(12 * time.Hour), End: cut.Add(24 * time.Hour)}, // overlapping interval must not double count
	}
	return samples, Split{Cutoff: cut, Mode: Temporal}, exposure
}

func TestEvaluateMetricsAndEvidenceExclusions(t *testing.T) {
	samples, split, exposure := fixture()
	d := &featureDetector{}
	report, err := Evaluate(samples, split, exposure, d)
	if err != nil {
		t.Fatal(err)
	}
	if report.TrainSamples != 1 || report.TrainAmbiguous != 1 || report.TrainThreatsExcluded != 1 {
		t.Fatalf("training evidence was not gated: %+v", report)
	}
	if len(d.trained) != 1 || d.trained[0].Feature != "request:read" {
		t.Fatalf("unexpected training data: %+v", d.trained)
	}
	if report.TruePositive != 1 || report.FalsePositive != 1 || report.FalseNegative != 1 || report.TrueNegative != 1 {
		t.Fatalf("bad confusion matrix: %+v", report)
	}
	if report.Precision != .5 || report.Recall != .5 {
		t.Fatalf("bad precision/recall: %+v", report)
	}
	if report.Precision95Lower <= 0 || report.Precision95Upper >= 1 || report.Recall95Lower != report.Precision95Lower || report.Recall95Upper != report.Precision95Upper {
		t.Fatalf("bad nominal Wilson support bounds: %+v", report)
	}
	if report.UnsupportedSamples != 1 || report.AmbiguousSamples != 1 || report.UnsupportedThreats != 1 || report.AmbiguousThreats != 1 {
		t.Fatalf("unsupported/ambiguous evidence disappeared: %+v", report)
	}
	if report.DetectedIncidents != 1 || report.UndetectedIncidents != 0 || report.MeanDetectionLatency != time.Hour {
		t.Fatalf("bad incident latency: %+v", report)
	}
	if report.AppExposureDays != 2 || report.FalseAlertsPerAppDay != .5 {
		t.Fatalf("overlapping exposure distorted false-alert rate: %+v", report)
	}
	if report.ProcessingTime < report.MeanProcessingTime || report.ReplayWallTime < report.ProcessingTime || report.EventsPerSecond <= 0 {
		t.Fatalf("bad measured overhead fields: %+v", report)
	}
}

func TestReadJSONLRejectsExcessiveWeight(t *testing.T) {
	line := `{"event_id":"e1","at":"2026-01-01T00:00:00Z","org":"o","tenant":"t","app":"a","version":"v1","role":"web","label":"normal","evidence":"supported","feature":"read","weight":1000001}`
	if _, err := ReadJSONL(strings.NewReader(line)); err == nil || !strings.Contains(err.Error(), "count budget") {
		t.Fatalf("excessive sample weight accepted: %v", err)
	}
}

func TestSyntheticFixtureLabelsAreIndependentOfDetectorFeature(t *testing.T) {
	samples, split, _ := SyntheticVolumeFixture()
	train, test, err := SplitSamples(samples, split)
	if err != nil {
		t.Fatal(err)
	}
	feature := "activity=service"
	for _, sample := range append(train, test...) {
		if sample.Feature != feature {
			t.Fatalf("fixture encodes label in detector input: %+v", sample)
		}
	}
	for _, sample := range train {
		if !sample.At.Before(split.Cutoff) || sample.Label != Normal {
			t.Fatalf("non-benign or future sample entered training: %+v", sample)
		}
	}
	for _, sample := range test {
		if sample.At.Before(split.Cutoff) {
			t.Fatalf("pre-cutoff sample entered test: %+v", sample)
		}
	}
}

func TestCompareCreatesAndClosesFreshCandidateInstances(t *testing.T) {
	samples, split, exposure := SyntheticVolumeFixture()
	created, closed := 0, 0
	factory := func() (Detector, func() error, error) {
		created++
		return &featureDetector{}, func() error { closed++; return nil }, nil
	}
	_, err := Compare(samples, split, exposure, []Candidate{
		{Name: "one", Factory: factory}, {Name: "two", Factory: factory},
	})
	if err != nil {
		t.Fatal(err)
	}
	if created != 2 || closed != 2 {
		t.Fatalf("candidate state was reused or not closed: created=%d closed=%d", created, closed)
	}
}

func TestHoldoutAppPreventsSiblingVersionLeakage(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	cut := t0.Add(time.Hour)
	samples := []Sample{
		{EventID: "a-v1", At: t0, Org: "o", Tenant: "t", App: "a", Version: "v1", Role: "web", Feature: "normal", Label: Normal, Evidence: Supported},
		{EventID: "b-v1", At: t0, Org: "o", Tenant: "t", App: "b", Version: "v1", Role: "web", Feature: "normal", Label: Normal, Evidence: Supported},
		{EventID: "a-v2", At: cut, Org: "o", Tenant: "t", App: "a", Version: "v2", Role: "web", Feature: "peer=203.0.113.9", Label: Malicious, Evidence: Supported, Incident: "i"},
	}
	train, test, err := SplitSamples(samples, Split{Cutoff: cut, Mode: HoldoutApp})
	if err != nil {
		t.Fatal(err)
	}
	if len(train) != 1 || train[0].App != "b" || len(test) != 1 || test[0].Version != "v2" {
		t.Fatalf("workload/version leakage: train=%+v test=%+v", train, test)
	}
	cutoff := Split{Cutoff: cut, Mode: HoldoutApp}
	report, err := Evaluate(samples, cutoff, []Exposure{{Org: "o", Tenant: "t", App: "a", Start: cut, End: cut.Add(24 * time.Hour)}}, &featureDetector{})
	if err != nil {
		t.Fatal(err)
	}
	if report.SharedWorkloads != 0 {
		t.Fatalf("holdout workload leaked: %+v", report)
	}
}

func TestHoldoutAppPreventsCrossRoleLeakage(t *testing.T) {
	t0 := time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)
	cut := t0.Add(time.Hour)
	sample := func(id, app, role string, at time.Time, label Label, incident string) Sample {
		return Sample{EventID: id, At: at, Org: "o", Tenant: "t", App: app, Role: role, Version: "v1", Feature: "peer=203.0.113.20", Label: label, Evidence: Supported, Incident: incident}
	}
	samples := []Sample{
		sample("target-web-before", "target", "web", t0, Normal, ""),
		sample("target-worker-before", "target", "worker", t0.Add(time.Minute), Normal, ""),
		sample("other-before", "other", "web", t0.Add(2*time.Minute), Normal, ""),
		sample("target-web-test", "target", "web", cut, Malicious, "incident"),
	}
	train, test, err := SplitSamples(samples, Split{Cutoff: cut, Mode: HoldoutApp})
	if err != nil {
		t.Fatal(err)
	}
	if len(train) != 1 || train[0].App != "other" || len(test) != 1 || test[0].App != "target" {
		t.Fatalf("role sibling leaked across app holdout: train=%+v test=%+v", train, test)
	}
}

func TestTemporalCutoffKeepsFutureOutOfTraining(t *testing.T) {
	samples, split, _ := fixture()
	train, test, err := SplitSamples(samples, split)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range train {
		if !s.At.Before(split.Cutoff) {
			t.Fatalf("future sample in train: %+v", s)
		}
	}
	for _, s := range test {
		if s.At.Before(split.Cutoff) {
			t.Fatalf("past sample in test: %+v", s)
		}
	}
}

func TestEvaluateRequiresExposureForExactlyTestApps(t *testing.T) {
	samples, split, exposure := fixture()
	if _, err := Evaluate(samples, split, nil, &featureDetector{}); err == nil {
		t.Fatal("missing exposure denominator accepted")
	}
	wrong := append(exposure, Exposure{Org: "o", Tenant: "t", App: "not-in-test", Start: split.Cutoff, End: split.Cutoff.Add(time.Hour)})
	if _, err := Evaluate(samples, split, wrong, &featureDetector{}); err == nil {
		t.Fatal("unrelated app exposure diluted false-alert rate")
	}
}

func TestEvaluateRejectsSamplesOutsideExposureIntervals(t *testing.T) {
	samples, split, exposure := fixture()
	// The existing interval begins at the cutoff, but the first test event is
	// after it; move the interval so it no longer covers that scored event.
	exposure[0].Start = split.Cutoff.Add(2 * time.Hour)
	if _, err := Evaluate(samples, split, exposure, &featureDetector{}); err == nil || !strings.Contains(err.Error(), "falls outside") {
		t.Fatalf("sample outside declared exposure accepted: %v", err)
	}

	// Exposure ends are exclusive so a sample exactly at the end is uncovered.
	_, split, exposure = fixture()
	for i := range exposure {
		exposure[i].End = split.Cutoff.Add(time.Hour)
	}
	if _, err := Evaluate(samples, split, exposure, &featureDetector{}); err == nil || !strings.Contains(err.Error(), "falls outside") {
		t.Fatalf("sample at exclusive exposure end accepted: %v", err)
	}
}

func TestIncidentLatencyScopedByWorkload(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	cut := t0.Add(time.Hour)
	makeSample := func(id, app string, at time.Time, label Label, feature string) Sample {
		incident := ""
		if label == Malicious {
			incident = "same-incident-id"
		}
		return Sample{EventID: id, At: at, Org: "org", Tenant: "tenant", App: app, Version: "v1", Role: "web", Label: label, Evidence: Supported, Incident: incident, Feature: feature}
	}
	samples := []Sample{
		makeSample("train", "trainer", t0, Normal, "ordinary"),
		makeSample("a-first", "app-a", cut.Add(time.Minute), Malicious, "operation=enumerate"),
		makeSample("a-alert", "app-a", cut.Add(2*time.Minute), Malicious, "peer=203.0.113.9"),
		makeSample("b-first", "app-b", cut.Add(3*time.Minute), Malicious, "peer=203.0.113.9"),
	}
	exposure := []Exposure{
		{Org: "org", Tenant: "tenant", App: "app-a", Start: cut, End: cut.Add(time.Hour)},
		{Org: "org", Tenant: "tenant", App: "app-b", Start: cut, End: cut.Add(time.Hour)},
	}
	report, err := Evaluate(samples, Split{Cutoff: cut, Mode: Temporal}, exposure, &featureDetector{})
	if err != nil {
		t.Fatal(err)
	}
	if report.DetectedIncidents != 2 || report.UndetectedIncidents != 0 || report.DetectionLatencyCount != 2 || report.MeanDetectionLatency != 30*time.Second {
		t.Fatalf("incident IDs from separate workloads were merged: %+v", report)
	}
}

func TestReadJSONLStrictAndBounded(t *testing.T) {
	valid := `{"event_id":"e1","at":"2026-01-01T00:00:00Z","org":"o","tenant":"t","app":"a","version":"v1","role":"web","label":"normal","evidence":"supported","feature":"read"}`
	got, err := ReadJSONL(strings.NewReader(valid + "\n"))
	if err != nil || len(got) != 1 {
		t.Fatalf("load valid trace: samples=%v err=%v", got, err)
	}
	if _, err = ReadJSONL(strings.NewReader(valid + "\n" + valid)); err == nil {
		t.Fatal("duplicate event id accepted")
	}
	if _, err = ReadJSONL(strings.NewReader(strings.TrimSuffix(valid, "}") + `,"extra":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err = ReadJSONL(strings.NewReader(strings.Repeat("x", MaxTraceLine+1))); err == nil {
		t.Fatal("oversize line accepted")
	}
	if _, err = readJSONL(strings.NewReader(valid+"\n"), len(valid), MaxTraceSamples); err == nil || !strings.Contains(err.Error(), "byte budget") {
		t.Fatalf("aggregate trace byte budget not enforced: %v", err)
	}
	if _, err = readJSONL(strings.NewReader(valid+"\n"), MaxTraceBytes, 1); err != nil {
		t.Fatalf("single sample should fit sample budget: %v", err)
	}
}

func TestIncidentIdentifierBounds(t *testing.T) {
	samples, split, _ := fixture()
	for _, incident := range []string{strings.Repeat("x", 257), "bad\nincident", "bad\x00incident"} {
		bad := append([]Sample(nil), samples...)
		bad[4].Incident = incident
		if _, _, err := SplitSamples(bad, split); err == nil {
			t.Fatalf("invalid incident identifier accepted: %q", incident)
		}
	}
}

func TestSampleIdentityAndFeatureRejectControlSeparators(t *testing.T) {
	samples, split, _ := fixture()
	for name, mutate := range map[string]func(*Sample){
		"organization": func(s *Sample) { s.Org = "org\x00tenant" },
		"tenant":       func(s *Sample) { s.Tenant = "tenant\napp" },
		"app":          func(s *Sample) { s.App = "web\x00role" },
		"version":      func(s *Sample) { s.Version = "v1\rnext" },
		"role":         func(s *Sample) { s.Role = "frontend\x00version" },
		"feature":      func(s *Sample) { s.Feature = "peer=host\x00other" },
	} {
		bad := append([]Sample(nil), samples...)
		mutate(&bad[0])
		if _, _, err := SplitSamples(bad, split); err == nil {
			t.Errorf("%s control separator accepted", name)
		}
	}
}

func TestLatencySummary(t *testing.T) {
	mean, median, p95 := LatencySummary([]time.Duration{time.Second, 3 * time.Second, 2 * time.Second, 4 * time.Second})
	if mean != 2500*time.Millisecond || median != 2500*time.Millisecond || p95 != 4*time.Second {
		t.Fatalf("unexpected latency summary %v %v %v", mean, median, p95)
	}
	mean, median, p95 = LatencySummary(nil)
	if mean != 0 || median != 0 || p95 != 0 {
		t.Fatal("empty latency summary should be zero")
	}
}

func TestDetectorErrorsAreReturned(t *testing.T) {
	samples, split, exposure := fixture()
	d := &featureDetector{trainErr: errors.New("synthetic failure")}
	if _, err := Evaluate(samples, split, exposure, d); err == nil {
		t.Fatal("training failure hidden")
	}
}

func BenchmarkEvaluateSyntheticTrace(b *testing.B) {
	samples, split, exposure := fixture()
	for i := 0; i < 1000; i++ {
		s := samples[2].At.Add(time.Duration(i) * time.Second)
		entry := samples[2]
		entry.EventID = "normal-" + time.Duration(i).String()
		entry.At = s
		samples = append(samples, entry)
	}
	exposure = append([]Exposure(nil), exposure[:1]...)
	exposure[0].End = split.Cutoff.Add(72 * time.Hour)
	// Keep the incident sample identities unique only where their labels require
	// it; normal fixture IDs remain stable across benchmark iterations.
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Evaluate(samples, split, exposure, &featureDetector{}); err != nil {
			b.Fatal(err)
		}
	}
}
