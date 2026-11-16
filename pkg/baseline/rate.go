package baseline

import (
	"math"
	"sort"
	"sync"
	"time"
)

// RateDetector flags binaries whose hourly event rate spikes above the
// moving expectation or drifts far above a frozen initial reference.
// It uses bounded online statistics and no ML.
//
// This is the "binary suddenly doing 100× more work than it has all
// week" detector. Catches:
//
//   - exfil bursts (a normally-quiet daemon suddenly produces
//     thousands of events)
//   - log floods (which often mean an attacker is making a daemon
//     loop on errors)
//   - crypto miner installs (CPU-bound process suddenly very chatty)
//
// The EWMA adapts to admitted traffic. A separate reference computed from
// the initial clean warmup remains frozen, so gradual upward drift can be
// surfaced even when each individual step stays close to the moving mean.
// Neither signal expands an approved permission.
type RateDetector struct {
	cfg RateConfig

	mu     sync.Mutex
	tracks map[string]*rateTrack
}

// RateConfig tunes the detector.
type RateConfig struct {
	// Alpha is the EWMA smoothing factor for the mean and variance.
	// 0.1 = "remember roughly the last 10 windows". Default 0.1.
	Alpha float64
	// SigmaThreshold is how many standard deviations above the EWMA
	// mean a window must be to fire. Default 5 — set high; rate
	// alerts are easy false positives.
	SigmaThreshold float64
	// MinHistory is the number of warmup windows before scoring.
	// Default 24 (one full daily cycle).
	MinHistory int
	// MinAbsoluteEvents is a floor — windows with fewer than this many
	// events never fire even if statistically anomalous, because tiny
	// counts have noisy variance. Default 100.
	MinAbsoluteEvents uint64
}

type rateTrack struct {
	binary         string
	count          int     // windows seen
	mean           float64 // EWMA mean of events-per-window
	varEW          float64 // EWMA variance proxy
	referenceCount int     // clean initial windows retained in the frozen reference
	referenceMean  float64
	referenceM2    float64
	referenceReady bool
	last           time.Time
	allHist        []uint64 // bounded history of admitted values for percentile reporting
}

// RateVerdict is what the detector returns when a window crosses the
// sigma threshold. Reported numbers (current, mean, stddev) help the
// operator triage.
type RateVerdict struct {
	ProfileID           string    `json:"profile_id,omitempty"`
	Subject             *Subject  `json:"subject,omitempty"`
	Binary              string    `json:"binary"`
	Hour                time.Time `json:"hour"`
	CurrentEvents       uint64    `json:"current_events"`
	BaselineMean        float64   `json:"baseline_mean"`
	BaselineStdDev      float64   `json:"baseline_stddev"`
	SigmaAbove          float64   `json:"sigma_above"`
	ReferenceMean       float64   `json:"reference_mean,omitempty"`
	ReferenceStdDev     float64   `json:"reference_stddev,omitempty"`
	ReferenceSigmaAbove float64   `json:"reference_sigma_above,omitempty"`
	ReferenceReady      bool      `json:"reference_ready,omitempty"`
	ReferenceDrift      bool      `json:"reference_drift,omitempty"`
	HistoryWindows      int       `json:"history_windows"`
	P95                 uint64    `json:"p95,omitempty"`
}

// NewRateDetector returns a fresh detector with sane defaults.
func NewRateDetector(cfg RateConfig) *RateDetector {
	if cfg.Alpha <= 0 || cfg.Alpha > 1 {
		cfg.Alpha = 0.1
	}
	if cfg.SigmaThreshold <= 0 {
		cfg.SigmaThreshold = 5
	}
	if cfg.MinHistory <= 0 {
		cfg.MinHistory = 24
	}
	if cfg.MinAbsoluteEvents == 0 {
		cfg.MinAbsoluteEvents = 100
	}
	return &RateDetector{
		cfg:    cfg,
		tracks: map[string]*rateTrack{},
	}
}

// Observe folds a window's event count into the EWMA. Returns a
// non-nil RateVerdict when the window is more than SigmaThreshold
// stddevs above the mean, MinHistory has accumulated, and the
// MinAbsoluteEvents floor is met.
//
// Observe must be called once per (binary, hour) tuple.
func (d *RateDetector) Observe(w *Window) *RateVerdict { return d.observe(w, true) }

// ScoreOnly detects against established expectations without updating any
// statistical state. Incident activity must remain detectable while frozen.
func (d *RateDetector) ScoreOnly(w *Window) *RateVerdict { return d.observe(w, false) }

func (d *RateDetector) observe(w *Window, learn bool) *RateVerdict {
	if w == nil || w.Binary == "" {
		return nil
	}
	learn = learn && windowEvidenceEligible(w)
	d.mu.Lock()
	defer d.mu.Unlock()

	t, ok := d.tracks[ProfileKey(w)]
	if !ok {
		if !learn {
			return nil
		}
		t = &rateTrack{
			binary:         w.Binary,
			mean:           float64(w.Events),
			referenceCount: 1,
			referenceMean:  float64(w.Events),
			last:           w.Hour,
		}
		t.referenceReady = d.cfg.MinHistory <= 1
		d.tracks[ProfileKey(w)] = t
		t.count = 1
		t.allHist = append(t.allHist, w.Events)
		return nil // no baseline yet
	}
	priorCount := t.count
	x := float64(w.Events)

	// CRITICAL: compute sigmas BEFORE folding this observation into
	// the EWMA. Otherwise a 100x spike inflates the variance enough
	// that the same spike's z-score collapses to small. (This is a
	// classic online-stats footgun.)
	prevMean := t.mean
	prevStdDev := math.Sqrt(t.varEW)
	if prevStdDev < 1 {
		prevStdDev = 1 // avoid divide-by-zero on flat baselines
	}
	sigmas := (x - prevMean) / prevStdDev
	refStdDev := 0.0
	refSigmas := 0.0
	referenceDrift := false
	if t.referenceReady {
		if t.referenceCount > 1 {
			refStdDev = math.Sqrt(t.referenceM2 / float64(t.referenceCount-1))
		}
		if refStdDev < 1 {
			refStdDev = 1
		}
		refSigmas = (x - t.referenceMean) / refStdDev
		referenceDrift = priorCount >= d.cfg.MinHistory && w.Events >= d.cfg.MinAbsoluteEvents && refSigmas >= d.cfg.SigmaThreshold
	}

	// Do not train expectations on a volume already judged anomalous.
	// Repeated spikes must not inflate variance until they appear normal.
	abnormal := t.count >= d.cfg.MinHistory && w.Events >= d.cfg.MinAbsoluteEvents && sigmas >= d.cfg.SigmaThreshold
	// Now update the EWMA + variance proxy only for admitted observations.
	if learn && !abnormal && !referenceDrift {
		residual := x - t.mean
		t.mean += d.cfg.Alpha * residual
		t.varEW = (1 - d.cfg.Alpha) * (t.varEW + d.cfg.Alpha*residual*residual)
	}
	if learn {
		t.count++
		t.last = w.Hour
		if !abnormal && !referenceDrift {
			t.allHist = append(t.allHist, w.Events)
			if len(t.allHist) > 1024 {
				t.allHist = t.allHist[len(t.allHist)-1024:]
			}
			if !t.referenceReady {
				t.referenceCount++
				delta := x - t.referenceMean
				t.referenceMean += delta / float64(t.referenceCount)
				t.referenceM2 += delta * (x - t.referenceMean)
				if t.referenceCount >= d.cfg.MinHistory {
					t.referenceReady = true
				}
			}
		}
	}
	if priorCount < d.cfg.MinHistory {
		return nil
	}
	if w.Events < d.cfg.MinAbsoluteEvents {
		return nil
	}
	if sigmas < d.cfg.SigmaThreshold && !referenceDrift {
		return nil
	}
	v := &RateVerdict{
		ProfileID: ProfileKey(w), Subject: cloneSubject(w.Subject),
		Binary:              w.Binary,
		Hour:                w.Hour,
		CurrentEvents:       w.Events,
		BaselineMean:        prevMean,
		BaselineStdDev:      prevStdDev,
		SigmaAbove:          sigmas,
		ReferenceMean:       t.referenceMean,
		ReferenceStdDev:     refStdDev,
		ReferenceSigmaAbove: refSigmas,
		ReferenceReady:      t.referenceReady,
		ReferenceDrift:      referenceDrift,
		HistoryWindows:      priorCount,
	}
	v.P95 = percentile(t.allHist, 95)
	return v
}

// Stats reports per-binary state.
type RateDetectorStats struct {
	Binaries int
	Warmed   int
}

func (d *RateDetector) Stats() RateDetectorStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := RateDetectorStats{Binaries: len(d.tracks)}
	for _, t := range d.tracks {
		if t.count >= d.cfg.MinHistory {
			out.Warmed++
		}
	}
	return out
}

// percentile returns the requested percentile from a slice (sorted
// internally; original is not mutated). Cheap because the buffer is
// bounded to 1024.
func percentile(vals []uint64, p int) uint64 {
	if len(vals) == 0 {
		return 0
	}
	cpy := make([]uint64, len(vals))
	copy(cpy, vals)
	sort.Slice(cpy, func(i, j int) bool { return cpy[i] < cpy[j] })
	idx := (p * len(cpy)) / 100
	if idx >= len(cpy) {
		idx = len(cpy) - 1
	}
	return cpy[idx]
}
