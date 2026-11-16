// Package behaviorbench provides an offline evaluation harness for labeled
// behavior traces. Its metrics describe only the supplied data and detector;
// synthetic-fixture results are not security efficacy claims.
package behaviorbench

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"
)

const MaxTraceLine = 1 << 20
const MaxTraceBytes = 256 << 20
const MaxTraceSamples = 250_000
const MaxExposureIntervals = 100_000
const MaxSampleWeight = 1_000_000

type Label string

const (
	Normal    Label = "normal"
	Malicious Label = "malicious"
)

type Evidence string

const (
	Supported   Evidence = "supported"
	Unsupported Evidence = "unsupported"
	Ambiguous   Evidence = "ambiguous"
)

// Sample is evaluator-owned metadata plus a detector input. Detector
// implementations receive Observation only, so labels cannot be read by the
// model through this API.
type Sample struct {
	EventID  string    `json:"event_id"`
	At       time.Time `json:"at"`
	Org      string    `json:"org"`
	Tenant   string    `json:"tenant"`
	App      string    `json:"app"`
	Version  string    `json:"version"`
	Role     string    `json:"role"`
	Incident string    `json:"incident,omitempty"`
	Label    Label     `json:"label"`
	Evidence Evidence  `json:"evidence"`
	Feature  string    `json:"feature"`
	// Weight is the number of raw observations represented by this labeled
	// record (for example, one complete hourly count window). Zero means 1.
	Weight uint32 `json:"weight,omitempty"`
}

type Observation struct {
	At      time.Time
	Org     string
	Tenant  string
	App     string
	Version string
	Role    string
	Feature string
	Weight  uint32
}

type Detector interface {
	Train([]Observation) error
	Detect(Observation) (bool, error)
}

type SplitMode string

const (
	// Temporal allows earlier samples from the same workload into training.
	Temporal SplitMode = "temporal"
	// HoldoutApp removes every app represented in the test period from the
	// training set. This is the stronger cross-workload generalization test.
	HoldoutApp SplitMode = "holdout_app"
)

type Split struct {
	Cutoff time.Time
	Mode   SplitMode
}

type Exposure struct {
	Org, Tenant, App string
	Start, End       time.Time
}

type Report struct {
	TrainSamples           int           `json:"train_samples"`
	TrainThreatsExcluded   int           `json:"train_threats_excluded"`
	TrainUnsupported       int           `json:"train_unsupported"`
	TrainAmbiguous         int           `json:"train_ambiguous"`
	TestSamples            int           `json:"test_samples"`
	ScoredSamples          int           `json:"scored_samples"`
	UnsupportedSamples     int           `json:"unsupported_samples"`
	AmbiguousSamples       int           `json:"ambiguous_samples"`
	TruePositive           int           `json:"true_positive"`
	FalsePositive          int           `json:"false_positive"`
	FalseNegative          int           `json:"false_negative"`
	TrueNegative           int           `json:"true_negative"`
	UnsupportedThreats     int           `json:"unsupported_threats"`
	AmbiguousThreats       int           `json:"ambiguous_threats"`
	UndetectedIncidents    int           `json:"undetected_incidents"`
	DetectedIncidents      int           `json:"detected_incidents"`
	Precision              float64       `json:"precision"`
	Precision95Lower       float64       `json:"precision_95_lower_wilson"`
	Precision95Upper       float64       `json:"precision_95_upper_wilson"`
	Recall                 float64       `json:"recall"`
	Recall95Lower          float64       `json:"recall_95_lower_wilson"`
	Recall95Upper          float64       `json:"recall_95_upper_wilson"`
	FalseAlertsPerAppDay   float64       `json:"false_alerts_per_app_day"`
	AppExposureDays        float64       `json:"app_exposure_days"`
	MeanDetectionLatency   time.Duration `json:"mean_detection_latency"`
	MedianDetectionLatency time.Duration `json:"median_detection_latency"`
	P95DetectionLatency    time.Duration `json:"p95_detection_latency"`
	DetectionLatencyCount  int           `json:"detection_latency_count"`
	ProcessingTime         time.Duration `json:"processing_time"`
	ReplayWallTime         time.Duration `json:"replay_wall_time"`
	MeanProcessingTime     time.Duration `json:"mean_processing_time"`
	EventsPerSecond        float64       `json:"events_per_second"`
	TrainWorkloads         int           `json:"train_workloads"`
	TestWorkloads          int           `json:"test_workloads"`
	SharedWorkloads        int           `json:"shared_workloads"`
}

// ReadJSONL loads bounded, strict JSON Lines data. Unknown keys, duplicate
// event IDs, malformed labels, and timestamps without explicit timezone are
// rejected rather than silently omitted from metrics.
func ReadJSONL(r io.Reader) ([]Sample, error) {
	return readJSONL(r, MaxTraceBytes, MaxTraceSamples)
}

func readJSONL(r io.Reader, maxBytes, maxSamples int) ([]Sample, error) {
	if r == nil {
		return nil, errors.New("trace reader required")
	}
	if maxBytes < 1 || maxSamples < 1 {
		return nil, errors.New("positive trace budgets required")
	}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), MaxTraceLine)
	var out []Sample
	seen := map[string]struct{}{}
	line := 0
	traceBytes := 0
	for s.Scan() {
		line++
		traceBytes += len(s.Bytes()) + 1
		if traceBytes > maxBytes {
			return nil, errors.New("trace exceeds byte budget")
		}
		raw := bytes.TrimSpace(s.Bytes())
		if len(raw) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var sample Sample
		if err := dec.Decode(&sample); err != nil {
			return nil, fmt.Errorf("trace line %d: %w", line, err)
		}
		if dec.Decode(new(any)) != io.EOF {
			return nil, fmt.Errorf("trace line %d: trailing JSON data", line)
		}
		if err := validateSample(sample); err != nil {
			return nil, fmt.Errorf("trace line %d: %w", line, err)
		}
		if _, ok := seen[sample.EventID]; ok {
			return nil, fmt.Errorf("trace line %d: duplicate event_id", line)
		}
		seen[sample.EventID] = struct{}{}
		out = append(out, sample)
		if len(out) > maxSamples {
			return nil, errors.New("trace exceeds sample count budget")
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("read traces: %w", err)
	}
	return out, nil
}

func validateSample(s Sample) error {
	if s.EventID == "" || len(s.EventID) > 256 || s.At.IsZero() {
		return errors.New("event id and timestamp required")
	}
	if s.Org == "" || s.Tenant == "" || s.App == "" || s.Version == "" || s.Role == "" || s.Feature == "" {
		return errors.New("organization, tenant, app, version, role, and feature required")
	}
	for _, field := range []struct{ name, value string }{
		{"event id", s.EventID}, {"organization", s.Org}, {"tenant", s.Tenant},
		{"app", s.App}, {"version", s.Version}, {"role", s.Role}, {"feature", s.Feature},
	} {
		if strings.ContainsAny(field.value, "\x00\r\n") {
			return fmt.Errorf("%s contains a forbidden control character", field.name)
		}
	}
	if len(s.Org)+len(s.Tenant)+len(s.App)+len(s.Version)+len(s.Role)+len(s.Feature) > 8192 {
		return errors.New("sample fields exceed size budget")
	}
	if s.Label != Normal && s.Label != Malicious {
		return errors.New("label must be normal or malicious")
	}
	if s.Evidence != Supported && s.Evidence != Unsupported && s.Evidence != Ambiguous {
		return errors.New("evidence must be supported, unsupported, or ambiguous")
	}
	if len(s.Incident) > 256 || strings.ContainsAny(s.Incident, "\x00\r\n") {
		return errors.New("incident identifier exceeds scope or size constraints")
	}
	if s.Label == Malicious && s.Incident == "" {
		return errors.New("malicious sample requires incident id")
	}
	if s.Weight > MaxSampleWeight {
		return errors.New("sample weight exceeds count budget")
	}
	return nil
}

// SplitSamples enforces an explicit temporal cutoff. In HoldoutApp mode, any
// app line represented in the evaluation period is excluded from training,
// regardless of version, preventing sibling-version leakage.
func SplitSamples(samples []Sample, split Split) (train, test []Sample, err error) {
	if len(samples) > MaxTraceSamples {
		return nil, nil, errors.New("trace exceeds sample count budget")
	}
	if split.Cutoff.IsZero() {
		return nil, nil, errors.New("temporal cutoff required")
	}
	if split.Mode != Temporal && split.Mode != HoldoutApp {
		return nil, nil, fmt.Errorf("unsupported split mode %q", split.Mode)
	}
	seen := map[string]struct{}{}
	holdout := map[string]struct{}{}
	for _, sample := range samples {
		if err := validateSample(sample); err != nil {
			return nil, nil, err
		}
		if _, ok := seen[sample.EventID]; ok {
			return nil, nil, fmt.Errorf("duplicate event id %q", sample.EventID)
		}
		seen[sample.EventID] = struct{}{}
		if !sample.At.Before(split.Cutoff) {
			holdout[appKey(sample)] = struct{}{}
		}
	}
	for _, sample := range samples {
		if sample.At.Before(split.Cutoff) {
			if split.Mode == HoldoutApp {
				if _, held := holdout[appKey(sample)]; held {
					continue
				}
			}
			train = append(train, sample)
		} else {
			test = append(test, sample)
		}
	}
	if len(train) == 0 || len(test) == 0 {
		return nil, nil, errors.New("temporal split requires nonempty train and test windows")
	}
	return train, test, nil
}

// appKey intentionally omits role and version: HoldoutApp must not leak any
// sibling role or version of an application into training.
func appKey(s Sample) string      { return s.Org + "\x00" + s.Tenant + "\x00" + s.App }
func workloadKey(s Sample) string { return appKey(s) + "\x00" + s.Role + "\x00" + s.Version }
func incidentKey(s Sample) string {
	return workloadKey(s) + "\x00" + s.Incident
}
func observation(s Sample) Observation {
	weight := s.Weight
	if weight == 0 {
		weight = 1
	}
	return Observation{At: s.At, Org: s.Org, Tenant: s.Tenant, App: s.App, Version: s.Version, Role: s.Role, Feature: s.Feature, Weight: weight}
}

// Evaluate trains only with the training observations, then scores supported,
// attributable test samples. Ambiguous and unsupported evidence is separately
// counted and excluded from TP/FP/FN/TN so it cannot inflate apparent recall.
// Exposure intervals are required for false alerts per app-day; no uptime is
// guessed from sparse trace timestamps.
func Evaluate(samples []Sample, split Split, exposure []Exposure, detector Detector) (Report, error) {
	var report Report
	if detector == nil {
		return report, errors.New("detector required")
	}
	train, test, err := SplitSamples(samples, split)
	if err != nil {
		return report, err
	}
	sortSamples(train)
	sortSamples(test)
	trainObs := make([]Observation, 0, len(train))
	for _, sample := range train {
		if sample.Label == Malicious {
			report.TrainThreatsExcluded++
			continue
		}
		if sample.Evidence == Unsupported {
			report.TrainUnsupported++
			continue
		}
		if sample.Evidence == Ambiguous {
			report.TrainAmbiguous++
			continue
		}
		trainObs = append(trainObs, observation(sample))
	}
	if len(trainObs) == 0 {
		return report, errors.New("no supported attributable training observations")
	}
	if err := detector.Train(trainObs); err != nil {
		return report, fmt.Errorf("train detector: %w", err)
	}
	report.TrainSamples, report.TestSamples = len(trainObs), len(test)
	trainWorkloads, testWorkloads := map[string]struct{}{}, map[string]struct{}{}
	for _, s := range trainObs {
		trainWorkloads[workloadKey(Sample{Org: s.Org, Tenant: s.Tenant, App: s.App, Version: s.Version, Role: s.Role})] = struct{}{}
	}
	for _, s := range test {
		testWorkloads[workloadKey(s)] = struct{}{}
	}
	for key := range trainWorkloads {
		if _, shared := testWorkloads[key]; shared {
			report.SharedWorkloads++
		}
	}
	report.TrainWorkloads, report.TestWorkloads = len(trainWorkloads), len(testWorkloads)
	start := time.Now()
	seenIncident := map[string]time.Time{}
	firstDetection := map[string]time.Time{}
	var detectorTime time.Duration
	for _, sample := range test {
		if sample.Evidence != Supported {
			if sample.Evidence == Unsupported {
				report.UnsupportedSamples++
				if sample.Label == Malicious {
					report.UnsupportedThreats++
				}
			} else {
				report.AmbiguousSamples++
				if sample.Label == Malicious {
					report.AmbiguousThreats++
				}
			}
			continue
		}
		ob := observation(sample)
		before := time.Now()
		alert, err := detector.Detect(ob)
		spent := time.Since(before)
		if err != nil {
			return report, fmt.Errorf("detect event %s: %w", sample.EventID, err)
		}
		report.ScoredSamples++
		detectorTime += spent
		if sample.Label == Malicious {
			incident := incidentKey(sample)
			if first, exists := seenIncident[incident]; !exists || sample.At.Before(first) {
				seenIncident[incident] = sample.At
			}
			if alert {
				report.TruePositive++
				if first, exists := firstDetection[incident]; !exists || sample.At.Before(first) {
					firstDetection[incident] = sample.At
				}
			} else {
				report.FalseNegative++
			}
		} else if alert {
			report.FalsePositive++
		} else {
			report.TrueNegative++
		}
	}
	var latencies []time.Duration
	for incident, first := range seenIncident {
		if detected, ok := firstDetection[incident]; ok {
			if detected.Before(first) {
				return report, fmt.Errorf("incident %s alert precedes first malicious event", incident)
			}
			latencies = append(latencies, detected.Sub(first))
		} else {
			report.UndetectedIncidents++
		}
	}
	report.DetectedIncidents = len(latencies)
	report.DetectionLatencyCount = len(latencies)
	report.MeanDetectionLatency, report.MedianDetectionLatency, report.P95DetectionLatency = LatencySummary(latencies)
	report.ProcessingTime = detectorTime
	report.ReplayWallTime = time.Since(start)
	if report.ScoredSamples > 0 && report.ReplayWallTime > 0 {
		report.MeanProcessingTime = report.ProcessingTime / time.Duration(report.ScoredSamples)
		report.EventsPerSecond = float64(report.ScoredSamples) / report.ReplayWallTime.Seconds()
	}
	if split.Mode == HoldoutApp {
		trainApps := map[string]struct{}{}
		testApps := map[string]struct{}{}
		for _, s := range train {
			trainApps[appKey(s)] = struct{}{}
		}
		for _, s := range test {
			testApps[appKey(s)] = struct{}{}
		}
		for key := range testApps {
			if _, leaked := trainApps[key]; leaked {
				return report, fmt.Errorf("holdout app leakage")
			}
		}
	}
	testApps, exposedApps := map[string]struct{}{}, map[string]struct{}{}
	for _, sample := range test {
		testApps[sample.Org+"\x00"+sample.Tenant+"\x00"+sample.App] = struct{}{}
	}
	for _, item := range exposure {
		key := item.Org + "\x00" + item.Tenant + "\x00" + item.App
		if _, ok := testApps[key]; !ok {
			return report, errors.New("exposure supplied for app outside test sample population")
		}
		exposedApps[key] = struct{}{}
	}
	for key := range testApps {
		if _, ok := exposedApps[key]; !ok {
			return report, errors.New("every test app requires explicit exposure intervals")
		}
	}
	if err := validateExposureCoverage(test, exposure); err != nil {
		return report, err
	}
	days, err := exposureDays(exposure)
	if err != nil {
		return report, err
	}
	report.AppExposureDays = days
	if days == 0 {
		return report, errors.New("explicit test exposure intervals required")
	}
	if report.FalsePositive > 0 {
		report.FalseAlertsPerAppDay = float64(report.FalsePositive) / days
	}
	if report.TruePositive+report.FalsePositive > 0 {
		n := report.TruePositive + report.FalsePositive
		report.Precision = float64(report.TruePositive) / float64(n)
		report.Precision95Lower, report.Precision95Upper = wilson95(report.TruePositive, n)
	}
	if report.TruePositive+report.FalseNegative > 0 {
		n := report.TruePositive + report.FalseNegative
		report.Recall = float64(report.TruePositive) / float64(n)
		report.Recall95Lower, report.Recall95Upper = wilson95(report.TruePositive, n)
	}
	return report, nil
}

// wilson95 computes a nominal 95% Wilson score interval for a binomial rate.
// The interval summarizes finite sample support only; clustered events and
// repeated observations within one workload violate the independent-trial
// assumption, so workload-level confidence requires independent workloads.
func wilson95(successes, total int) (lower, upper float64) {
	if total <= 0 || successes < 0 || successes > total {
		return 0, 0
	}
	const z = 1.959963984540054
	n := float64(total)
	p := float64(successes) / n
	z2 := z * z
	denom := 1 + z2/n
	center := (p + z2/(2*n)) / denom
	half := z * math.Sqrt((p*(1-p)+z2/(4*n))/n) / denom
	return math.Max(0, center-half), math.Min(1, center+half)
}

// validateExposureCoverage ensures that every test event falls within the
// declared uptime intervals used to compute the false-alert denominator.
func validateExposureCoverage(samples []Sample, exposures []Exposure) error {
	byApp := make(map[string][]Exposure)
	for _, e := range exposures {
		key := e.Org + "\x00" + e.Tenant + "\x00" + e.App
		byApp[key] = append(byApp[key], e)
	}
	for _, sample := range samples {
		key := sample.Org + "\x00" + sample.Tenant + "\x00" + sample.App
		covered := false
		for _, interval := range byApp[key] {
			if !sample.At.Before(interval.Start) && sample.At.Before(interval.End) {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf("test event %s falls outside declared app exposure", sample.EventID)
		}
	}
	return nil
}

func sortSamples(samples []Sample) {
	sort.Slice(samples, func(i, j int) bool {
		if samples[i].At.Equal(samples[j].At) {
			return samples[i].EventID < samples[j].EventID
		}
		return samples[i].At.Before(samples[j].At)
	})
}

func exposureDays(exposures []Exposure) (float64, error) {
	if len(exposures) > MaxExposureIntervals {
		return 0, errors.New("exposure intervals exceed size budget")
	}
	byApp := map[string][]Exposure{}
	for _, e := range exposures {
		if e.Org == "" || e.Tenant == "" || e.App == "" || e.Start.IsZero() || e.End.IsZero() || !e.End.After(e.Start) {
			return 0, errors.New("valid app exposure interval required")
		}
		key := e.Org + "\x00" + e.Tenant + "\x00" + e.App
		byApp[key] = append(byApp[key], e)
	}
	totalSeconds := float64(0)
	for _, intervals := range byApp {
		sort.Slice(intervals, func(i, j int) bool { return intervals[i].Start.Before(intervals[j].Start) })
		start, end := intervals[0].Start, intervals[0].End
		for _, x := range intervals[1:] {
			if !x.Start.After(end) {
				if x.End.After(end) {
					end = x.End
				}
				continue
			}
			totalSeconds += end.Sub(start).Seconds()
			start, end = x.Start, x.End
		}
		totalSeconds += end.Sub(start).Seconds()
	}
	return totalSeconds / (24 * 60 * 60), nil
}

// LatencySummary reports distribution statistics for supplied event-time
// durations. It is exported so replay adapters can compute exact incident
// latency from their recorded alert timestamps without using wall-clock delay.
func LatencySummary(values []time.Duration) (mean, median, p95 time.Duration) {
	if len(values) == 0 {
		return 0, 0, 0
	}
	v := append([]time.Duration(nil), values...)
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	var sum float64
	for _, d := range v {
		sum += float64(d)
	}
	meanValue := sum / float64(len(v))
	if meanValue > float64(math.MaxInt64) {
		mean = time.Duration(math.MaxInt64)
	} else if meanValue < float64(math.MinInt64) {
		mean = time.Duration(math.MinInt64)
	} else {
		mean = time.Duration(meanValue)
	}
	if len(v)%2 == 1 {
		median = v[len(v)/2]
	} else {
		median = v[len(v)/2-1]/2 + v[len(v)/2]/2
	}
	i := int(math.Ceil(float64(len(v))*0.95)) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(v) {
		i = len(v) - 1
	}
	p95 = v[i]
	return
}
