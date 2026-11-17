package baseline

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

// RateDetector flags binaries whose hourly event rate spikes away from the
// moving expectation or drifts far from a frozen initial reference.
// It uses bounded online statistics and no ML.
//
// This is the "binary suddenly doing 100× more work than it has all
// week" detector. Catches:
//
//   - exfil bursts (a normally-quiet daemon suddenly produces
//     thousands of events)
//   - unexplained loss of expected work (for example, a security
//     worker or request path stops performing its normal activity)
//   - log floods (which often mean an attacker is making a daemon
//     loop on errors)
//   - crypto miner installs (CPU-bound process suddenly very chatty)
//
// The EWMA adapts to admitted traffic. A separate reference computed from
// the initial clean warmup remains frozen, so gradual upward drift can be
// surfaced even when each individual step stays close to the moving mean.
// Frozen-reference comparisons are two-sided, so sustained unexpected drops
// are visible as well as increases.
// Neither signal expands an approved permission.
type RateDetector struct {
	cfg RateConfig

	mu                       sync.Mutex
	tracks                   map[string]*rateTrack
	staleWindows             uint64
	observedWindows          atomic.Uint64
	droppedProfiles          uint64
	rejectedWindows          uint64
	persistencePath          string
	persistenceMaxBytes      int
	persistenceRevision      uint64
	persistenceInitialized   bool
	persistenceBlocked       error
	persistenceErrors        uint64
	persistenceUnlock        func()
	persistenceClosed        bool
	checkpointWriter         func(string, []byte) error
	persistenceRegistry      map[string]struct{}
	persistenceSizes         map[string]int
	persistenceBytes         int
	persistenceRegistryCount int
	persistenceRegistryHash  string
	inventory                *budget.Inventory
	inventoryBytes           int64
	inventoryProfiles        uint64
	inventoryErr             error
}

// RateConfig tunes the detector.
type RateConfig struct {
	// Inventory optionally accounts retained expectation profiles against
	// shared process-wide budgets. Nil preserves standalone behavior.
	Inventory *budget.Inventory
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
	// SeasonalMinHistory is the number of admitted samples required for an
	// hour-of-week expectation. The model is fixed at 168 slots per profile.
	SeasonalMinHistory int
	// SeasonalSigmaThreshold scores supported slots in both directions. Zero
	// inherits SigmaThreshold.
	SeasonalSigmaThreshold float64
	// MinSeasonalDelta is the minimum absolute difference from a seasonal
	// expectation. Zero inherits MinAbsoluteEvents.
	MinSeasonalDelta uint64
	// MaxProfiles bounds attacker-influenced identity cardinality. Defaults
	// to 4096 and is capped at 8192.
	MaxProfiles int
	// Path opts the detector into a durable checkpoint. Empty preserves the
	// legacy in-memory-only constructor behavior.
	Path string
	// MaxBytes bounds the serialized durable checkpoint. Defaults to 64 MiB.
	MaxBytes int
}

type rateTrack struct {
	binary             string
	count              int     // windows seen
	mean               float64 // EWMA mean of events-per-window
	varEW              float64 // EWMA variance proxy
	referenceCount     int     // clean initial windows retained in the frozen reference
	referenceMean      float64
	referenceM2        float64
	referenceReady     bool
	seasonal           [168]seasonalRate
	last               time.Time
	checkpointRevision uint64
	allHist            []uint64 // bounded history of admitted values for percentile reporting
}

type seasonalRate struct {
	count uint32
	mean  float64
	varEW float64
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
	SeasonalExpected    float64   `json:"seasonal_expected,omitempty"`
	SeasonalStdDev      float64   `json:"seasonal_stddev,omitempty"`
	SeasonalSigma       float64   `json:"seasonal_sigma,omitempty"`
	SeasonalDrift       bool      `json:"seasonal_drift,omitempty"`
	HistoryWindows      int       `json:"history_windows"`
	P95                 uint64    `json:"p95,omitempty"`
}

// NewRateDetector returns a fresh detector with sane defaults.
func NewRateDetector(cfg RateConfig) *RateDetector {
	if cfg.Path != "" {
		d, err := OpenRateDetector(cfg)
		if err == nil {
			return d
		}
		// This compatibility constructor cannot return an error. On startup
		// failure, preserve scoring-only behavior while permanently blocking
		// learning; use OpenRateDetector when the caller needs the error.
		cfg.Path = ""
		d = newRateDetector(cfg)
		d.persistencePath = ""
		d.persistenceBlocked = err
		d.persistenceErrors = 1
		return d
	}
	return newRateDetector(cfg)
}

func newRateDetector(cfg RateConfig) *RateDetector {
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
	if cfg.SeasonalMinHistory <= 0 {
		cfg.SeasonalMinHistory = 2
	}
	if cfg.SeasonalSigmaThreshold <= 0 {
		cfg.SeasonalSigmaThreshold = cfg.SigmaThreshold
	}
	if cfg.MinSeasonalDelta == 0 {
		cfg.MinSeasonalDelta = cfg.MinAbsoluteEvents
	}
	if cfg.MaxProfiles <= 0 {
		cfg.MaxProfiles = 4096
	} else if cfg.MaxProfiles > 8192 {
		cfg.MaxProfiles = 8192
	}
	d := &RateDetector{
		cfg:       cfg,
		tracks:    map[string]*rateTrack{},
		inventory: cfg.Inventory,
	}
	if err := d.initRateInventory(); err != nil {
		d.inventoryErr = err
	}
	return d
}

// Observe folds a clean window's event count into the EWMA. Returns a
// non-nil RateVerdict when the window materially deviates from the EWMA,
// frozen reference, or supported seasonal expectation after MinHistory.
//
// Observe must be called once per (binary, hour) tuple.
func (d *RateDetector) Observe(w *Window) *RateVerdict { return d.observe(w, true) }

// ScoreOnly detects against established expectations without updating any
// statistical state. Incident activity must remain detectable while frozen.
func (d *RateDetector) ScoreOnly(w *Window) *RateVerdict { return d.observe(w, false) }

func (d *RateDetector) observe(w *Window, learn bool) *RateVerdict {
	if w == nil {
		return nil
	}
	d.observedWindows.Add(1)
	if w.Binary == "" || !rateIdentityWithinBounds(w) || !w.Hour.After(time.Unix(0, 0)) || !w.Hour.Equal(w.Hour.Truncate(time.Hour)) {
		d.mu.Lock()
		d.rejectedWindows++
		d.mu.Unlock()
		return nil
	}
	profileKey := ProfileKey(w)
	if len(profileKey) > 16<<10 {
		d.mu.Lock()
		d.rejectedWindows++
		d.mu.Unlock()
		return nil
	}
	learn = learn && windowEvidenceEligible(w)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inventoryErr != nil {
		learn = false
	}
	if d.persistenceBlocked != nil || d.persistenceClosed {
		learn = false
	}

	t, ok := d.tracks[profileKey]
	if !ok {
		if !learn {
			return nil
		}
		if len(d.tracks) >= d.cfg.MaxProfiles {
			d.droppedProfiles++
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
		t.seasonal[seasonalSlot(w.Hour)] = seasonalRate{count: 1, mean: float64(w.Events)}
		if err := d.adjustRateInventoryLocked(rateTrackInventoryBytes(profileKey, t), 1); err != nil {
			d.droppedProfiles++
			return nil
		}
		d.tracks[ProfileKey(w)] = t
		t.count = 1
		t.allHist = append(t.allHist, w.Events)
		if learn && d.persistencePath != "" {
			if err := d.persistMutationLocked(profileKey, true); err != nil {
				delete(d.tracks, profileKey)
				if releaseErr := d.adjustRateInventoryLocked(-rateTrackInventoryBytes(profileKey, t), -1); releaseErr != nil {
					d.inventoryErr = fmt.Errorf("rate profile rollback accounting failed: %w", releaseErr)
				}
				d.blockPersistenceLocked(err)
			}
		}
		return nil // no baseline yet
	}
	// Each learned profile/hour is one sample. Duplicate or reordered windows
	// must not warm the detector or repeatedly train the same observation.
	if learn && !w.Hour.IsZero() && !t.last.IsZero() && !w.Hour.After(t.last) {
		d.staleWindows++
		return nil
	}
	var previous *rateTrack
	if learn && d.persistencePath != "" {
		previous = cloneRateTrack(t)
	}
	priorCount := t.count
	x := float64(w.Events)
	seasonal := &t.seasonal[seasonalSlot(w.Hour)]
	seasonalSupported := int(seasonal.count) >= d.cfg.SeasonalMinHistory
	seasonalMean, seasonalStdDev, seasonalSigma := seasonal.mean, 0.0, 0.0
	seasonalDrift := false
	if seasonalSupported {
		seasonalStdDev = math.Sqrt(seasonal.varEW)
		if seasonalStdDev < 1 {
			seasonalStdDev = 1
		}
		seasonalSigma = (x - seasonalMean) / seasonalStdDev
		seasonalDrift = math.Abs(x-seasonalMean) >= float64(d.cfg.MinSeasonalDelta) && math.Abs(seasonalSigma) >= d.cfg.SeasonalSigmaThreshold
	}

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
		// A drop in activity can indicate sensor impairment, disabled security
		// work, or an execution path that has stopped performing expected checks.
		// Compare against a meaningful frozen baseline and a meaningful absolute
		// difference; do not require the current value to remain above the floor.
		delta := math.Abs(x - t.referenceMean)
		referenceDrift = priorCount >= d.cfg.MinHistory && t.referenceMean >= float64(d.cfg.MinAbsoluteEvents) && delta >= float64(d.cfg.MinAbsoluteEvents) && math.Abs(refSigmas) >= d.cfg.SigmaThreshold && !seasonalSupported
	}

	// Do not train expectations on a volume already judged anomalous. Both
	// unexpectedly high and unexpectedly low rates can be meaningful; the
	// baseline floor avoids treating tiny-count noise as a downward incident.
	abnormal := t.count >= d.cfg.MinHistory && t.mean >= float64(d.cfg.MinAbsoluteEvents) && math.Abs(x-t.mean) >= float64(d.cfg.MinAbsoluteEvents) && math.Abs(sigmas) >= d.cfg.SigmaThreshold && !seasonalSupported
	// Now update the EWMA + variance proxy only for admitted observations.
	if learn && !abnormal && !referenceDrift && !seasonalDrift {
		residual := x - t.mean
		t.mean += d.cfg.Alpha * residual
		t.varEW = (1 - d.cfg.Alpha) * (t.varEW + d.cfg.Alpha*residual*residual)
	}
	if learn {
		t.last = w.Hour
		if !abnormal && !referenceDrift && !seasonalDrift {
			t.count++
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
			updateSeasonal(seasonal, x, d.cfg.Alpha)
		}
	}
	if learn && d.persistencePath != "" {
		if err := d.persistMutationLocked(profileKey, false); err != nil {
			d.tracks[profileKey] = previous
			t = previous
			d.blockPersistenceLocked(err)
		}
	}
	if priorCount < d.cfg.MinHistory {
		return nil
	}
	if w.Events < d.cfg.MinAbsoluteEvents && !seasonalDrift && !referenceDrift {
		return nil
	}
	if sigmas < d.cfg.SigmaThreshold && !referenceDrift && !seasonalDrift {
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
		SeasonalExpected:    seasonalMean,
		SeasonalStdDev:      seasonalStdDev,
		SeasonalSigma:       seasonalSigma,
		SeasonalDrift:       seasonalDrift,
		HistoryWindows:      priorCount,
	}
	v.P95 = percentile(t.allHist, 95)
	return v
}

func seasonalSlot(t time.Time) int {
	t = t.UTC()
	return int(t.Weekday())*24 + t.Hour()
}

func updateSeasonal(s *seasonalRate, x, alpha float64) {
	if s.count == 0 {
		s.count, s.mean = 1, x
		return
	}
	residual := x - s.mean
	s.mean += alpha * residual
	s.varEW = (1 - alpha) * (s.varEW + alpha*residual*residual)
	if s.count < 1<<30 {
		s.count++
	}
}

// Stats reports per-binary state.
type RateDetectorStats struct {
	Binaries            int
	Warmed              int
	WindowsObserved     uint64
	StaleWindows        uint64
	DroppedProfiles     uint64
	RejectedWindows     uint64
	PersistenceBlocked  bool
	PersistenceErrors   uint64
	PersistenceRevision uint64
	SharedBudgetBlocked bool
}

func (d *RateDetector) Stats() RateDetectorStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := RateDetectorStats{Binaries: len(d.tracks), WindowsObserved: d.observedWindows.Load(), StaleWindows: d.staleWindows, DroppedProfiles: d.droppedProfiles, RejectedWindows: d.rejectedWindows, PersistenceBlocked: d.persistenceBlocked != nil, PersistenceErrors: d.persistenceErrors, PersistenceRevision: d.persistenceRevision, SharedBudgetBlocked: d.inventoryErr != nil}
	for _, t := range d.tracks {
		if t.count >= d.cfg.MinHistory {
			out.Warmed++
		}
	}
	return out
}

// rateIdentityWithinBounds caps strings used to derive the per-profile map key
// before JSON/base64 canonicalization can allocate a large attacker-controlled
// key. The profile-key cap below also bounds the encoded representation.
func rateIdentityWithinBounds(w *Window) bool {
	if len(w.Binary) > 8192 {
		return false
	}
	if w.Subject == nil {
		return true
	}
	s := w.Subject
	total := len(s.AttributionConfidence) + len(s.Module) + len(s.Fidelity) + len(s.Organization) + len(s.Role) + len(s.BindingRole) + len(s.Application) + len(s.Tenant) + len(s.Version) + len(s.Phase) + len(s.Workflow) + len(s.IdentitySource)
	return total <= 12<<10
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
