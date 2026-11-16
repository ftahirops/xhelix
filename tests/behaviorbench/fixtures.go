package behaviorbench

import "time"

// SyntheticVolumeFixture is a deterministic software test fixture, not an
// observed xhelix trace. The independent scenario labels model a known benign
// startup/activity period, a benign volume surge, and two malicious extraction
// volumes. Values exist only to validate the evaluator and compare detector
// behavior under this explicit scenario.
func SyntheticVolumeFixture() (samples []Sample, split Split, exposure []Exposure) {
	start := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for hour := 0; hour < 8; hour++ {
		samples = append(samples, Sample{
			EventID: "train-" + time.Duration(hour).String(),
			At:      start.Add(time.Duration(hour) * time.Hour),
			Org:     "fixture-org", Tenant: "fixture-tenant", App: "fixture-web",
			Version: "fixture-v1", Role: "web", Label: Normal,
			Evidence: Supported, Feature: "activity=service", Weight: 100,
		})
	}
	cutoff := start.Add(8 * time.Hour)
	for i, sample := range []struct {
		label    Label
		weight   uint32
		incident string
	}{
		{Normal, 100, ""},
		{Normal, 180, ""}, // benign surge, independently labeled by scenario
		{Malicious, 220, "fixture-incident-low"},
		{Malicious, 300, "fixture-incident-high"},
	} {
		samples = append(samples, Sample{
			EventID: "test-" + time.Duration(i).String(),
			At:      cutoff.Add(time.Duration(i) * time.Hour),
			Org:     "fixture-org", Tenant: "fixture-tenant", App: "fixture-web",
			Version: "fixture-v1", Role: "web", Label: sample.label,
			Evidence: Supported, Incident: sample.incident,
			Feature: "activity=service", Weight: sample.weight,
		})
	}
	return samples, Split{Cutoff: cutoff, Mode: Temporal}, []Exposure{{
		Org: "fixture-org", Tenant: "fixture-tenant", App: "fixture-web",
		Start: cutoff, End: cutoff.Add(24 * time.Hour),
	}}
}
