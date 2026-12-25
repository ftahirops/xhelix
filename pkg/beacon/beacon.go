// Package beacon detects periodic outbound network connections that
// look like a command-and-control callback.
//
// Why this catches elite operators when nothing else does: every C2
// framework — Cobalt Strike, Sliver, Mythic, Brute Ratel, custom Go
// implants — has the same shape. The implant calls home on a
// schedule. Sleep + jitter are configurable, but the resulting
// inter-arrival distribution still has telltale statistics:
//
//   - count over a window: many calls to the same destination
//   - tight clustering: the coefficient of variation (stddev/mean) of
//     inter-arrival times is small for a beacon (typically < 0.3)
//     compared to a normal interactive process (>1)
//   - persistence: a beacon survives over hours, not seconds
//
// We don't try to decode TLS or fingerprint payloads; we just observe
// the rhythm. That works against domain-fronted CDN-fronted fully-
// encrypted custom protocols. As long as the implant talks home on a
// schedule, this catches it.
//
// Inputs are simple "outbound connect" events: pid, comm, dst_ip,
// dst_port, timestamp. Sources: pkg/sensors/ebpf (tcp_connect kprobe)
// or sensors/netids/afpacket. The detector keeps a sliding window
// per (pid, dst_ip, dst_port) tuple and emits an alert when the
// statistics cross thresholds.
//
// State is in-memory only. A daemon restart loses learning, which is
// fine: a real beacon will resume its schedule and we'll re-learn
// within a window.
package beacon

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

const (
	maxTrackedKeys    = 8192
	maxVerdictRecords = 8192
	// maxTracksPerGroup: no one workload (or, ungrouped, process) may hold
	// more than a quarter of the track table, so a flood of distinct
	// destinations from one app cannot make every other app's new tracks be
	// rejected. A quarter leaves room for three such floods and still 25%.
	maxTracksPerGroup   = maxTrackedKeys / 4
	maxGroupStats       = 512
	maxSamplesPerTrack  = 256
	maxDestinationBytes = 64
	maxCommandBytes     = 128
	trackBaseStateBytes = 512
	gapSampleStateBytes = 8
	verdictStateBytes   = 512
	trackResource       = "beacon.tracks"
	gapSampleResource   = "beacon.gap_samples"
	verdictResource     = "beacon.verdicts"
)

// Event is one observed outbound connect.
type Event struct {
	PID     uint32
	Comm    string
	DstIP   string
	DstPort uint16
	At      time.Time
	// Group is the workload the process belongs to ("" = none: the process
	// is then its own group). Used only for fair track admission and loss
	// accounting; it is not part of the track key.
	Group string
}

type groupKey struct {
	name string
	pid  uint32 // only when name == ""
}

func (g groupKey) String() string {
	if g.name != "" {
		return g.name
	}
	return fmt.Sprintf("pid:%d", g.pid)
}

type groupCount struct {
	tracks   int
	attempts uint64
	rejected uint64
}

// GroupStats is one group's admission accounting.
type GroupStats struct {
	Group    string `json:"group"`
	Tracks   int    `json:"tracks"`
	Attempts uint64 `json:"attempts"`
	Rejected uint64 `json:"rejected"`
}

// Verdict is what the detector returns when it spots a beacon.
type Verdict struct {
	Key      Key
	Count    int
	MeanGap  time.Duration
	JitterCV float64 // stddev / mean (lower = tighter)
	First    time.Time
	Last     time.Time
	Comm     string
}

// Key identifies a (pid, dst) tuple. We deliberately key on PID, not
// just dst, so the alert names the offending process — multiple
// processes hitting the same destination with different schedules
// each get their own track.
type Key struct {
	PID     uint32
	DstIP   string
	DstPort uint16
}

// Config tunes the detector.
type Config struct {
	// MinSamples is the minimum count before we emit a verdict.
	// Lower catches faster-beaconing implants; higher reduces FPs
	// for legitimate periodic services (NTP, monitoring agents).
	// Default: 8.
	MinSamples int
	// MaxJitterCV is the upper bound on stddev/mean. A scheduler
	// running every 60s ± 15s has CV ≈ 0.25; an interactive process
	// has CV ≫ 1. Default: 0.35.
	MaxJitterCV float64
	// MinSpan is the minimum elapsed time between First and Last
	// before we trust the verdict. Filters out short bursts that
	// happen to look periodic. Default: 5 minutes.
	MinSpan time.Duration
	// MaxSamples bounds memory per track. Default: 64.
	MaxSamples int
	// IdleTTL purges tracks that haven't seen an event recently.
	// Default: 1 hour.
	IdleTTL time.Duration
	// AllowList of dst IPs / hostnames that always pass — NTP, the
	// org's monitoring SaaS, etc. Match by exact IP string.
	AllowList map[string]bool
}

// Detector keeps per-key sliding windows.
type Detector struct {
	cfg                      Config
	mu                       sync.Mutex
	tracks                   map[Key]*track
	verdicts                 map[Key]time.Time // last-emitted, for de-dup
	inventory                *budget.Inventory
	maxTracks                int
	maxVerdicts              int
	maxSamples               int
	observed                 uint64
	trackAdmissionAttempts   uint64
	trackAdmissionRejected   uint64
	malformedDestinations    uint64
	truncatedCommands        uint64
	verdictAdmissionRejected uint64
	groups                   map[groupKey]*groupCount
}

type track struct {
	grp   groupKey
	key   Key
	gaps  []time.Duration
	first time.Time
	last  time.Time
	comm  string
}

// Stats reports bounded detector state and admission coverage.
type Stats struct {
	Tracks                   int    `json:"tracks"`
	TrackCapacity            int    `json:"track_capacity"`
	GapSamples               int    `json:"gap_samples"`
	GapSampleCapacity        int    `json:"gap_sample_capacity"`
	VerdictRecords           int    `json:"verdict_records"`
	VerdictCapacity          int    `json:"verdict_capacity"`
	Observed                 uint64 `json:"observed"`
	TrackAdmissionAttempts   uint64 `json:"track_admission_attempts"`
	TrackAdmissionRejected   uint64 `json:"track_admission_rejected"`
	MalformedDestinations    uint64 `json:"malformed_destinations"`
	TruncatedCommands        uint64 `json:"truncated_commands"`
	VerdictAdmissionRejected uint64 `json:"verdict_admission_rejected"`
	// Groups: per-workload (or per-process) admission accounting, busiest
	// rejecters first, at most 16 entries.
	Groups []GroupStats `json:"groups,omitempty"`
}

// New builds a detector with sane defaults filled in.
func New(cfg Config) *Detector {
	if cfg.MinSamples == 0 {
		cfg.MinSamples = 8
	}
	if cfg.MaxJitterCV == 0 {
		cfg.MaxJitterCV = 0.35
	}
	if cfg.MinSpan == 0 {
		cfg.MinSpan = 5 * time.Minute
	}
	if cfg.MaxSamples <= 0 {
		cfg.MaxSamples = 64
	}
	if cfg.MaxSamples > maxSamplesPerTrack {
		cfg.MaxSamples = maxSamplesPerTrack
	}
	if cfg.IdleTTL == 0 {
		cfg.IdleTTL = time.Hour
	}
	return &Detector{
		cfg:       cfg,
		tracks:    map[Key]*track{},
		verdicts:  map[Key]time.Time{},
		groups:    map[groupKey]*groupCount{},
		maxTracks: maxTrackedKeys, maxVerdicts: maxVerdictRecords, maxSamples: cfg.MaxSamples,
	}
}

// NewWithInventory creates a detector whose track windows and verdict
// dedupe state are bounded and charged to the shared engine inventory.
func NewWithInventory(cfg Config, inventory *budget.Inventory) (*Detector, error) {
	if inventory == nil {
		return nil, errors.New("beacon: resource inventory required")
	}
	if cfg.MaxJitterCV < 0 || cfg.MinSpan < 0 || cfg.IdleTTL < 0 || math.IsNaN(cfg.MaxJitterCV) || math.IsInf(cfg.MaxJitterCV, 0) {
		return nil, errors.New("beacon: invalid jitter, span, or idle TTL")
	}
	if cfg.MaxSamples < 0 || cfg.MaxSamples > maxSamplesPerTrack {
		return nil, fmt.Errorf("beacon: max_samples must be between 1 and %d", maxSamplesPerTrack)
	}
	d := New(cfg)
	if d.cfg.MaxSamples < 1 || d.cfg.MaxSamples > maxSamplesPerTrack {
		return nil, fmt.Errorf("beacon: max_samples must be between 1 and %d", maxSamplesPerTrack)
	}
	if d.cfg.MinSamples < 1 || d.cfg.MinSamples > d.cfg.MaxSamples {
		return nil, fmt.Errorf("beacon: min_samples must be between 1 and max_samples (%d)", d.cfg.MaxSamples)
	}
	registrations := []struct {
		name  string
		unit  string
		limit uint64
	}{
		{budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes},
		{trackResource, "entries", maxTrackedKeys},
		{gapSampleResource, "entries", uint64(maxTrackedKeys * d.cfg.MaxSamples)},
		{verdictResource, "entries", maxVerdictRecords},
	}
	for _, registration := range registrations {
		if err := inventory.RegisterCeiling(registration.name, registration.unit, registration.limit); err != nil {
			return nil, err
		}
	}
	d.inventory = inventory
	return d, nil
}

func (d *Detector) Stats() Stats {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Stats{
		Tracks: len(d.tracks), TrackCapacity: d.maxTracks,
		VerdictRecords: len(d.verdicts), VerdictCapacity: d.maxVerdicts,
		Observed: d.observed, TrackAdmissionAttempts: d.trackAdmissionAttempts,
		TrackAdmissionRejected:   d.trackAdmissionRejected,
		MalformedDestinations:    d.malformedDestinations,
		TruncatedCommands:        d.truncatedCommands,
		VerdictAdmissionRejected: d.verdictAdmissionRejected,
	}
	for _, t := range d.tracks {
		s.GapSamples += len(t.gaps)
	}
	for g, c := range d.groups {
		s.Groups = append(s.Groups, GroupStats{Group: g.String(), Tracks: c.tracks, Attempts: c.attempts, Rejected: c.rejected})
	}
	sort.Slice(s.Groups, func(i, j int) bool {
		if s.Groups[i].Rejected != s.Groups[j].Rejected {
			return s.Groups[i].Rejected > s.Groups[j].Rejected
		}
		return s.Groups[i].Group < s.Groups[j].Group
	})
	if len(s.Groups) > 16 {
		s.Groups = s.Groups[:16]
	}
	s.GapSampleCapacity = d.maxTracks * d.maxSamples
	return s
}

// Observe records an outbound connect. If, with this event, the track
// crosses the beacon thresholds, returns a non-nil Verdict; otherwise
// returns nil.
//
// The detector debounces: once a verdict fires for a key, we suppress
// further verdicts for that key for cfg.IdleTTL. The caller can rely
// on a non-nil return being a fresh detection worth alerting on.
func (d *Detector) Observe(e Event) *Verdict {
	if e.DstIP == "" || len(e.DstIP) > maxDestinationBytes {
		d.mu.Lock()
		d.malformedDestinations++
		d.mu.Unlock()
		return nil
	}
	if d.cfg.AllowList != nil && d.cfg.AllowList[e.DstIP] {
		return nil
	}
	if len(e.Comm) > maxCommandBytes {
		e.Comm = e.Comm[:maxCommandBytes]
		d.mu.Lock()
		d.truncatedCommands++
		d.mu.Unlock()
	}
	k := Key{PID: e.PID, DstIP: e.DstIP, DstPort: e.DstPort}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.observed++

	t, ok := d.tracks[k]
	if !ok {
		d.trackAdmissionAttempts++
		gk := groupKey{name: e.Group}
		if gk.name == "" {
			gk.pid = e.PID
		}
		gk, gc := d.groupLocked(gk)
		gc.attempts++
		if len(d.tracks) >= d.maxTracks || gc.tracks >= maxTracksPerGroup {
			gc.rejected++
			d.rejectTrackAdmissionLocked()
			return nil
		}
		if d.inventory != nil {
			if err := d.inventory.Acquire(map[string]uint64{
				budget.EngineEstimatedBytesResource: d.trackReservationBytes(),
				trackResource:                       1,
				gapSampleResource:                   uint64(d.maxSamples),
			}); err != nil {
				d.trackAdmissionRejected++
				return nil
			}
		}
		k.DstIP = strings.Clone(e.DstIP)
		e.Comm = strings.Clone(e.Comm)
		t = &track{key: k, gaps: make([]time.Duration, 0, d.maxSamples), first: e.At, last: e.At, comm: e.Comm}
		t.grp = gk
		gc.tracks++
		d.tracks[k] = t
		return nil
	}
	k = t.key
	gap := e.At.Sub(t.last)
	t.last = e.At
	if e.Comm != "" {
		t.comm = strings.Clone(e.Comm)
	}
	if len(t.gaps) >= d.maxSamples {
		copy(t.gaps, t.gaps[1:])
		t.gaps[len(t.gaps)-1] = gap
	} else {
		t.gaps = append(t.gaps, gap)
	}

	if len(t.gaps) < d.cfg.MinSamples {
		return nil
	}
	if t.last.Sub(t.first) < d.cfg.MinSpan {
		return nil
	}
	mean, cv := stats(t.gaps)
	if cv > d.cfg.MaxJitterCV {
		return nil
	}
	// De-dup: don't re-emit for the same key within IdleTTL.
	if last, ok := d.verdicts[k]; ok && e.At.Sub(last) < d.cfg.IdleTTL {
		return nil
	}
	if _, ok := d.verdicts[k]; !ok {
		if len(d.verdicts) >= d.maxVerdicts {
			d.verdictAdmissionRejected++
		} else if d.inventory != nil {
			if err := d.inventory.Acquire(map[string]uint64{budget.EngineEstimatedBytesResource: verdictStateBytes, verdictResource: 1}); err != nil {
				d.verdictAdmissionRejected++
			} else {
				d.verdicts[k] = e.At
			}
		} else {
			d.verdicts[k] = e.At
		}
	} else {
		d.verdicts[k] = e.At
	}
	return &Verdict{
		Key:      k,
		Count:    len(t.gaps) + 1, // gaps = N samples ⇒ N+1 events
		MeanGap:  mean,
		JitterCV: cv,
		First:    t.first,
		Last:     t.last,
		Comm:     t.comm,
	}
}

// Sweep purges idle tracks. Run on a 1-min ticker.
func (d *Detector) Sweep(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var expiredTracks uint64
	var staleTracks []Key
	for k, t := range d.tracks {
		if now.Sub(t.last) > d.cfg.IdleTTL {
			staleTracks = append(staleTracks, k)
			expiredTracks++
		}
	}
	if expiredTracks > 0 && d.inventory != nil {
		if err := d.inventory.Adjust(map[string]uint64{
			budget.EngineEstimatedBytesResource: expiredTracks * d.trackReservationBytes(),
			trackResource:                       expiredTracks,
			gapSampleResource:                   expiredTracks * uint64(d.maxSamples),
		}, nil); err != nil {
			return
		}
	}
	for _, k := range staleTracks {
		if t := d.tracks[k]; t != nil {
			if gc := d.groups[t.grp]; gc != nil {
				gc.tracks--
				if gc.tracks <= 0 && gc.rejected == 0 {
					delete(d.groups, t.grp)
				}
			}
		}
		delete(d.tracks, k)
	}
	var expiredVerdicts uint64
	var staleVerdicts []Key
	for k, ts := range d.verdicts {
		if now.Sub(ts) > d.cfg.IdleTTL {
			staleVerdicts = append(staleVerdicts, k)
			expiredVerdicts++
		}
	}
	if expiredVerdicts > 0 && d.inventory != nil {
		if err := d.inventory.Adjust(map[string]uint64{budget.EngineEstimatedBytesResource: expiredVerdicts * verdictStateBytes, verdictResource: expiredVerdicts}, nil); err != nil {
			return
		}
	}
	for _, k := range staleVerdicts {
		delete(d.verdicts, k)
	}
}

// groupLocked returns the group's counters; past maxGroupStats groups, new
// ones share the "(other)" bucket so the map stays bounded.
func (d *Detector) groupLocked(gk groupKey) (groupKey, *groupCount) {
	if gc := d.groups[gk]; gc != nil {
		return gk, gc
	}
	if len(d.groups) >= maxGroupStats {
		gk = groupKey{name: "(other)"}
		if gc := d.groups[gk]; gc != nil {
			return gk, gc
		}
	}
	gc := &groupCount{}
	d.groups[gk] = gc
	return gk, gc
}

func (d *Detector) rejectTrackAdmissionLocked() {
	d.trackAdmissionRejected++
	if d.inventory != nil {
		_ = d.inventory.Acquire(map[string]uint64{
			budget.EngineEstimatedBytesResource: d.trackReservationBytes(),
			trackResource:                       1,
			gapSampleResource:                   uint64(d.maxSamples),
		})
	}
}

func (d *Detector) trackReservationBytes() uint64 {
	return trackBaseStateBytes + uint64(d.maxSamples)*gapSampleStateBytes
}

// Snapshot returns a copy of current tracks for the dashboard.
type TrackView struct {
	Key      Key
	Comm     string
	Samples  int
	MeanGap  time.Duration
	JitterCV float64
	Span     time.Duration
}

// Tracks returns a sorted view of the current sliding-window state,
// useful for the doctor / dashboard "in-flight beacons" panel.
func (d *Detector) Tracks() []TrackView {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]TrackView, 0, len(d.tracks))
	for k, t := range d.tracks {
		if len(t.gaps) < 2 {
			continue
		}
		mean, cv := stats(t.gaps)
		out = append(out, TrackView{
			Key:      k,
			Comm:     t.comm,
			Samples:  len(t.gaps) + 1,
			MeanGap:  mean,
			JitterCV: cv,
			Span:     t.last.Sub(t.first),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].JitterCV < out[j].JitterCV })
	return out
}

// stats returns mean and coefficient-of-variation of a duration slice.
// Returns (0,0) on empty / single-sample / zero-mean input.
//
// Uses the Bessel-corrected sample variance (denominator n-1) so the
// CV is statistically correct on small samples — the prior population
// formula halved CV at n=2 and could fire false positives when callers
// configured a low MinSamples.
func stats(gaps []time.Duration) (time.Duration, float64) {
	if len(gaps) < 2 {
		return 0, 0
	}
	var sum int64
	for _, g := range gaps {
		sum += int64(g)
	}
	mean := sum / int64(len(gaps))
	if mean == 0 {
		return 0, 0
	}
	var ssd float64
	for _, g := range gaps {
		d := float64(int64(g) - mean)
		ssd += d * d
	}
	stddev := math.Sqrt(ssd / float64(len(gaps)-1))
	return time.Duration(mean), stddev / float64(mean)
}
