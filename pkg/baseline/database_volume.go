package baseline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

type DatabaseVolumeConfig struct {
	Path         string
	WarmupHours  int
	RollingHours int
	Sigma        float64
	MinRows      uint64
	MinBytes     uint64
	MaxProfiles  int
	MaxBytes     int
}
type databaseCalibration struct {
	WarmupHours, RollingHours int
	Sigma                     float64
	MinRows, MinBytes         uint64
}
type databaseBucket struct {
	Hour       time.Time
	Value      uint64
	LowerBound bool
}
type databaseVolumeTrack struct {
	ProfileID   string
	Binary      string
	Subject     *Subject
	Resource    model.DatabaseMeasurement
	ResourceKey string
	Metric      string
	Samples     int
	Mean, M2    float64
	LastHour    time.Time
	// LastFastAlertWindow is the timestamp of the most recent durable
	// operation-level alert. It anchors a 15-minute cooldown after the outbox
	// item has been acknowledged, without changing the hourly reference.
	LastFastAlertWindow time.Time `json:"last_fast_alert_window,omitempty"`
	Buckets             []databaseBucket
}
type databaseVolumeState struct {
	Version         int
	Calibration     databaseCalibration
	Revision        uint64
	Tracks          map[string]*databaseVolumeTrack
	Digest          string
	Pending         map[string]DatabaseVolumeVerdict  `json:",omitempty"`
	FastTracks      map[string]*databaseFastTrack     `json:"fast_tracks,omitempty"`
	FastSeen        map[string]time.Time              `json:"fast_seen,omitempty"`
	FastNotBefore   time.Time                         `json:"fast_not_before,omitempty"`
	FastSequence    uint64                            `json:"fast_sequence,omitempty"`
	ShapeReferences map[string]databaseShapeReference `json:"shape_references,omitempty"`
	ShapeAlerts     map[string]databaseShapeReference `json:"shape_alerts,omitempty"`
}
type DatabaseVolumeDetector struct {
	mu                   sync.Mutex
	cfg                  DatabaseVolumeConfig
	state                databaseVolumeState
	unlock               func()
	blocked              error
	dropped              uint64
	closed               bool
	stateBytes           int
	initialized          bool
	checkpointWriter     func(string, []byte) error
	fastJournalWriter    func(string, []byte, int) (bool, error)
	fastJournalReset     func(string) error
	fastTracks           map[string]*databaseFastTrack
	fastObservationCount int
	fastSequence         uint64
	fastSeen             map[string]time.Time
	fastSeenOrder        []databaseFastSeen
	fastSeenHead         int
	fastDropped          uint64
	fastRejected         uint64
	fastDuplicates       uint64
	fastDegraded         bool
}

const (
	databaseFastSpan           = 15 * time.Minute
	databaseFastRetention      = 2 * databaseFastSpan
	databaseFastSeenCap        = 65536
	databaseFastObservationCap = 262144
)

type databaseFastObservation struct {
	TrackKey string
	Metric   string
	At       time.Time
	Value    uint64
	Lower    bool
}

type databaseFastTrack struct {
	Observations []databaseFastObservation
	LastEvent    time.Time
}

type databaseFastSeen struct {
	ID string
	At time.Time
}
type DatabaseVolumeVerdict struct {
	Detection   string `json:"detection,omitempty"`
	ProfileID   string
	Binary      string
	Subject     *Subject
	Resource    model.DatabaseMeasurement
	Metric      string
	Hour        time.Time
	Observed    float64
	Expected    float64
	SigmaAbove  float64
	Hours       int
	Samples     int
	LowerBound  bool
	Granularity string    `json:"granularity,omitempty"`
	WindowStart time.Time `json:"window_start,omitempty"`
	ObservedAt  time.Time `json:"observed_at,omitempty"`
}
type DatabaseVolumeStats struct {
	Profiles, Warmed int
	Pending          int
	ShapeReferences  int
	ShapeAlerts      int
	Dropped          uint64
	FastProfiles     int
	FastDropped      uint64
	FastRejected     uint64
	FastDuplicates   uint64
	FastDegraded     bool
	Blocked          bool
	Revision         uint64
}

func OpenDatabaseVolumeDetector(cfg DatabaseVolumeConfig) (*DatabaseVolumeDetector, error) {
	if cfg.WarmupHours <= 0 {
		cfg.WarmupHours = 24
	}
	if cfg.RollingHours <= 0 {
		cfg.RollingHours = 24
	}
	if cfg.Sigma == 0 {
		cfg.Sigma = 5
	}
	if cfg.MinRows == 0 {
		cfg.MinRows = 1000
	}
	if cfg.MinBytes == 0 {
		cfg.MinBytes = 1 << 20
	}
	if cfg.MaxProfiles <= 0 {
		cfg.MaxProfiles = 4096
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 32 << 20
	}
	if cfg.WarmupHours > 168 || cfg.RollingHours > 168 || cfg.MaxProfiles > 8192 || cfg.MaxBytes > 64<<20 || cfg.Sigma <= 0 || math.IsNaN(cfg.Sigma) || math.IsInf(cfg.Sigma, 0) {
		return nil, fmt.Errorf("invalid database-volume configuration")
	}
	d := &DatabaseVolumeDetector{cfg: cfg, state: databaseVolumeState{Version: 4, Calibration: databaseCalibration{cfg.WarmupHours, cfg.RollingHours, cfg.Sigma, cfg.MinRows, cfg.MinBytes}, Tracks: map[string]*databaseVolumeTrack{}, FastTracks: map[string]*databaseFastTrack{}, FastSeen: map[string]time.Time{}, ShapeReferences: map[string]databaseShapeReference{}, ShapeAlerts: map[string]databaseShapeReference{}}, fastTracks: map[string]*databaseFastTrack{}, fastSeen: map[string]time.Time{}}
	d.stateBytes = 1024
	if cfg.Path == "" {
		return d, nil
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Path), 0700); err != nil {
		return nil, err
	}
	unlock, err := lockDatabaseVolume(cfg.Path + ".lock")
	if err != nil {
		return nil, err
	}
	d.unlock = unlock
	marker, markerErr := readDatabaseVolume(cfg.Path+".initialized", 64)
	if markerErr != nil && !os.IsNotExist(markerErr) {
		unlock()
		return nil, markerErr
	}
	if markerErr == nil {
		if string(marker) != databaseVolumeMarker {
			unlock()
			return nil, fmt.Errorf("invalid database-volume initialization marker")
		}
		d.initialized = true
	}
	raw, err := readDatabaseVolume(cfg.Path, cfg.MaxBytes)
	if os.IsNotExist(err) {
		if d.initialized {
			unlock()
			return nil, fmt.Errorf("initialized database-volume checkpoint missing")
		}
		journal, journalErr := readDatabaseFastJournal(cfg.Path + ".fastlog")
		if journalErr != nil || len(journal) != 0 {
			unlock()
			if journalErr != nil {
				return nil, journalErr
			}
			return nil, fmt.Errorf("fast journal exists without base checkpoint")
		}
		return d, nil
	}
	if err != nil {
		unlock()
		return nil, err
	}
	var loaded databaseVolumeState
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&loaded); err != nil {
		unlock()
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		unlock()
		return nil, fmt.Errorf("trailing database-volume checkpoint data")
	}
	if err := d.validateState(loaded); err != nil {
		unlock()
		return nil, err
	}
	if loaded.Version < 3 {
		if loaded.Revision == ^uint64(0) {
			unlock()
			return nil, fmt.Errorf("database-volume revision exhausted during fast-state migration")
		}
		loaded.Version = 3
		loaded.FastTracks = map[string]*databaseFastTrack{}
		loaded.FastSeen = map[string]time.Time{}
		// Pre-v3 checkpoints did not retain operation-level buckets or replay
		// identities. Suppress fast verdicts for one complete window after the
		// upgrade so reports replayed from the prior daemon cannot retrigger.
		loaded.FastNotBefore = time.Now().UTC().Add(databaseFastSpan)
		loaded.Revision++
		loaded.Digest = databaseStateDigest(loaded)
		migrated, marshalErr := json.Marshal(loaded)
		if marshalErr != nil || len(migrated) > cfg.MaxBytes {
			unlock()
			if marshalErr != nil {
				return nil, marshalErr
			}
			return nil, fmt.Errorf("database-volume fast-state migration exceeds byte budget")
		}
		if err := replaceDurable(cfg.Path, migrated); err != nil {
			unlock()
			return nil, err
		}
		raw = migrated
	}
	if loaded.Version < 4 {
		if loaded.Revision == ^uint64(0) {
			unlock()
			return nil, fmt.Errorf("database-volume revision exhausted during shape-state migration")
		}
		loaded.ShapeReferences = map[string]databaseShapeReference{}
		loaded.ShapeAlerts = map[string]databaseShapeReference{}
		for _, track := range loaded.Tracks {
			if track.Resource.StatementShape == "" || track.Resource.Scope != "" {
				continue
			}
			ref := databaseShapeReference{ProfileID: track.ProfileID, Binary: track.Binary, Subject: cloneSubject(track.Subject), Resource: track.Resource}
			loaded.ShapeReferences[databaseShapeReferenceKey(ref.ProfileID, ref.Resource)] = ref
		}
		if len(loaded.ShapeReferences) > cfg.MaxProfiles {
			unlock()
			return nil, fmt.Errorf("database-volume shape migration exceeds profile capacity")
		}
		loaded.Version = 4
		loaded.Revision++
		loaded.Digest = databaseStateDigest(loaded)
		migrated, marshalErr := json.Marshal(loaded)
		if marshalErr != nil || len(migrated) > cfg.MaxBytes {
			unlock()
			if marshalErr != nil {
				return nil, marshalErr
			}
			return nil, fmt.Errorf("database-volume shape-state migration exceeds byte budget")
		}
		if err := replaceDurable(cfg.Path, migrated); err != nil {
			unlock()
			return nil, err
		}
		raw = migrated
	}
	if loaded.FastTracks == nil {
		loaded.FastTracks = map[string]*databaseFastTrack{}
	}
	if loaded.FastSeen == nil {
		loaded.FastSeen = map[string]time.Time{}
	}
	if loaded.ShapeReferences == nil {
		loaded.ShapeReferences = map[string]databaseShapeReference{}
	}
	if loaded.ShapeAlerts == nil {
		loaded.ShapeAlerts = map[string]databaseShapeReference{}
	}
	if !d.initialized {
		if err := replaceDurable(cfg.Path+".initialized", []byte(databaseVolumeMarker)); err != nil {
			unlock()
			return nil, err
		}
		d.initialized = true
	}
	d.state = loaded
	d.stateBytes = len(raw)
	d.fastTracks = cloneFastTracks(loaded.FastTracks)
	d.fastObservationCount = countFastObservations(d.fastTracks)
	d.fastSequence = loaded.FastSequence
	d.fastSeen = cloneFastSeen(loaded.FastSeen)
	for id, at := range d.fastSeen {
		d.fastSeenOrder = append(d.fastSeenOrder, databaseFastSeen{ID: id, At: at})
	}
	sort.Slice(d.fastSeenOrder, func(i, j int) bool { return d.fastSeenOrder[i].At.Before(d.fastSeenOrder[j].At) })
	if err := d.replayFastJournalLocked(time.Now().UTC()); err != nil {
		unlock()
		return nil, err
	}
	return d, nil
}
func databaseStateDigest(state databaseVolumeState) string {
	state.Digest = ""
	var raw []byte
	if state.Version < 3 {
		// Preserve the original checkpoint wire shape so v1/v2 digests remain
		// verifiable before their conservative fast-state migration.
		legacy := struct {
			Version     int
			Calibration databaseCalibration
			Revision    uint64
			Tracks      map[string]*databaseVolumeTrack
			Digest      string
			Pending     map[string]DatabaseVolumeVerdict `json:",omitempty"`
		}{state.Version, state.Calibration, state.Revision, state.Tracks, "", state.Pending}
		raw, _ = json.Marshal(legacy)
	} else {
		raw, _ = json.Marshal(state)
	}
	h := sha256.Sum256(append([]byte("xhelix.database-volume.state.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}
func databaseTrackKey(profile, resource, metric string) string {
	raw, _ := json.Marshal([]string{profile, resource, metric})
	h := sha256.Sum256(append([]byte("xhelix.database-volume.profile.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}
func validDatabaseResource(r model.DatabaseMeasurement) bool {
	for _, v := range []string{r.System, r.Database, r.Principal, r.Object, r.Verb} {
		if v == "" || len(v) > 512 {
			return false
		}
	}
	if r.Scope != "" && r.Scope != "database_aggregate_v1" {
		return false
	}
	if r.StatementShape != "" {
		if len(r.StatementShape) != 64 {
			return false
		}
		if _, err := hex.DecodeString(r.StatementShape); err != nil {
			return false
		}
	}
	return r.RowsKind == "" || r.RowsKind == "consumed" || r.RowsKind == "affected"
}
func (d *DatabaseVolumeDetector) validateState(s databaseVolumeState) error {
	if (s.Version < 1 || s.Version > 4) || (s.Version == 1 && len(s.Pending) != 0) || len(s.Pending) > 4096 || s.Calibration != d.state.Calibration || s.Revision == 0 || s.Digest != databaseStateDigest(s) || s.Tracks == nil || len(s.Tracks) > d.cfg.MaxProfiles {
		return fmt.Errorf("invalid database-volume checkpoint")
	}
	if s.Version >= 3 {
		if len(s.FastTracks) > d.cfg.MaxProfiles || len(s.FastSeen) > databaseFastSeenCap || !validFastNotBefore(s.FastNotBefore) {
			return fmt.Errorf("invalid database-volume fast checkpoint")
		}
		observationCount := 0
		for key, fast := range s.FastTracks {
			if key == "" || len(key) > 128 || fast == nil || fast.LastEvent.IsZero() || len(fast.Observations) > databaseFastObservationCap || s.Tracks[key] == nil {
				return fmt.Errorf("invalid database-volume fast profile")
			}
			observationCount += len(fast.Observations)
			for _, observation := range fast.Observations {
				if observation.At.IsZero() || observation.At.After(fast.LastEvent) || observation.TrackKey != key || observation.Metric != s.Tracks[key].Metric || observation.Metric != "rows" && observation.Metric != "bytes" {
					return fmt.Errorf("invalid database-volume fast observation")
				}
			}
		}
		if observationCount > databaseFastObservationCap {
			return fmt.Errorf("database-volume fast observation cap exceeded")
		}
		for id, at := range s.FastSeen {
			if len(id) != 64 || at.IsZero() || !validFastOperationID(id) {
				return fmt.Errorf("invalid database-volume fast replay checkpoint")
			}
		}
	}
	if s.Version >= 4 {
		if len(s.ShapeReferences) > d.cfg.MaxProfiles || len(s.ShapeAlerts) > d.cfg.MaxProfiles {
			return fmt.Errorf("invalid database query-shape checkpoint capacity")
		}
		for key, ref := range s.ShapeReferences {
			if !validDatabaseShapeReference(key, ref) {
				return fmt.Errorf("invalid database query-shape reference")
			}
		}
		for key, ref := range s.ShapeAlerts {
			if _, ok := s.ShapeReferences[key]; ok || !validDatabaseShapeReference(key, ref) {
				return fmt.Errorf("invalid database query-shape alert dedupe state")
			}
		}
	}
	for key, t := range s.Tracks {
		if t == nil || !qualifiedDatabaseSubject(t.Subject) || !validDatabaseResource(t.Resource) || t.ResourceKey != t.Resource.ResourceKey() || t.Binary == "" || len(t.Binary) > 8192 || len(t.ProfileID) > 16384 || len(t.ResourceKey) > 4096 || t.ProfileID != ProfileKey(&Window{Binary: t.Binary, Subject: t.Subject}) || key != databaseTrackKey(t.ProfileID, t.ResourceKey, t.Metric) || t.Samples < 1 || t.Samples > d.cfg.WarmupHours || t.Mean < 0 || t.M2 < 0 || math.IsNaN(t.Mean) || math.IsNaN(t.M2) || math.IsInf(t.Mean, 0) || math.IsInf(t.M2, 0) || len(t.Buckets) == 0 || len(t.Buckets) > d.cfg.RollingHours || t.LastHour.IsZero() || !t.LastHour.Equal(t.LastHour.Truncate(time.Hour)) {
			return fmt.Errorf("invalid database-volume profile")
		}
		if t.Metric != "rows" && t.Metric != "bytes" {
			return fmt.Errorf("invalid database-volume metric")
		}
		var last time.Time
		for _, b := range t.Buckets {
			if !b.Hour.Equal(b.Hour.Truncate(time.Hour)) || (!last.IsZero() && !last.Before(b.Hour)) || b.Hour.After(t.LastHour) || b.Hour.Before(t.LastHour.Add(-time.Duration(d.cfg.RollingHours-1)*time.Hour)) {
				return fmt.Errorf("invalid database-volume bucket")
			}
			last = b.Hour
		}
		if !last.Equal(t.LastHour) {
			return fmt.Errorf("database-volume last observation mismatch")
		}
	}
	for id, v := range s.Pending {
		if id != v.DeliveryID() || !validDatabaseVerdict(v) {
			return fmt.Errorf("invalid database-volume outbox")
		}
	}
	return nil
}

// Observe scores raw known lower bounds even while learning is frozen. Only
// clean, complete, source-admitted distinct hours can establish expectations.
// Established expectations are anchored until an explicit model migration.
func (d *DatabaseVolumeDetector) Observe(w *Window, allowLearning bool) ([]DatabaseVolumeVerdict, error) {
	if w == nil || len(w.DatabaseUsage) == 0 {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, fmt.Errorf("database-volume detector closed")
	}
	if d.blocked != nil {
		return nil, d.blocked
	}
	if !qualifiedDatabaseSubject(w.Subject) || len(w.DatabaseUsage) > 4096 || len(ProfileKey(w)) > 16384 || !w.Hour.After(time.Unix(0, 0)) || !w.Hour.Equal(w.Hour.Truncate(time.Hour)) {
		return nil, fmt.Errorf("qualified database observation required")
	}
	canLearn := allowLearning && windowEvidenceEligible(w) && d.blocked == nil
	next := d.state
	next.Version = 4
	next.FastSequence = d.fastSequence
	next.FastTracks = cloneFastTracks(d.fastTracks)
	next.FastSeen = cloneFastSeen(d.fastSeen)
	next.Pending = make(map[string]DatabaseVolumeVerdict, len(d.state.Pending))
	for id, v := range d.state.Pending {
		next.Pending[id] = v
	}
	next.Tracks = make(map[string]*databaseVolumeTrack, len(d.state.Tracks))
	for key, t := range d.state.Tracks {
		next.Tracks[key] = t
	}
	next.ShapeReferences = cloneDatabaseShapeReferences(d.state.ShapeReferences)
	next.ShapeAlerts = cloneDatabaseShapeReferences(d.state.ShapeAlerts)
	var verdicts []DatabaseVolumeVerdict
	// Add one derived database/principal/verb aggregate alongside exact object
	// resources. This catches extraction distributed across many individually
	// low-volume tables without merging tenants, modules, principals, or verbs.
	// It is a detector-only statistic; it never becomes an access permission.
	usage := make(map[string]*DatabaseUsage, len(w.DatabaseUsage)*2)
	type aggregateKey struct{ system, database, principal, verb, rowsKind string }
	aggregates := make(map[aggregateKey]*DatabaseUsage)
	aggregateObjects := make(map[aggregateKey]map[string]struct{})
	aggregateOverflow := false
	for key, u := range w.DatabaseUsage {
		usage[key] = u
		if u == nil || u.Resource.Scope != "" {
			return nil, fmt.Errorf("invalid caller-supplied database scope")
		}
		g := aggregateKey{u.Resource.System, u.Resource.Database, u.Resource.Principal, u.Resource.Verb, u.Resource.RowsKind}
		if aggregateObjects[g] == nil {
			aggregateObjects[g] = make(map[string]struct{})
		}
		aggregateObjects[g][u.Resource.Object] = struct{}{}
		agg := aggregates[g]
		if agg == nil {
			resource := u.Resource
			resource.Object = "<all-objects>"
			resource.Scope = "database_aggregate_v1"
			resource.StatementShape = "" // retain the cross-query extraction aggregate
			agg = &DatabaseUsage{Resource: resource}
			aggregates[g] = agg
		}
		add := func(dst *uint64, value uint64) {
			if math.MaxUint64-*dst < value {
				*dst = math.MaxUint64
				aggregateOverflow = true
			} else {
				*dst += value
			}
		}
		add(&agg.Results, u.Results)
		add(&agg.Rows, u.Rows)
		add(&agg.Bytes, u.Bytes)
		add(&agg.UnknownRows, u.UnknownRows)
		add(&agg.UnknownBytes, u.UnknownBytes)
		add(&agg.PartialResults, u.PartialResults)
		add(&agg.ErrorResults, u.ErrorResults)
	}
	if aggregateOverflow {
		return nil, fmt.Errorf("database aggregate counter overflow")
	}
	for _, agg := range aggregates {
		g := aggregateKey{agg.Resource.System, agg.Resource.Database, agg.Resource.Principal, agg.Resource.Verb, agg.Resource.RowsKind}
		if len(aggregateObjects[g]) >= 2 {
			usage[agg.Resource.ResourceKey()] = agg
		}
	}
	keys := make([]string, 0, len(usage))
	for key := range usage {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	changed := false
	nextBytes := d.stateBytes + 64
	for _, resourceKey := range keys {
		u := usage[resourceKey]
		if u == nil || u.Results == 0 || !validDatabaseResource(u.Resource) || resourceKey != u.Resource.ResourceKey() || len(resourceKey) > 4096 || u.UnknownRows > u.Results || u.UnknownBytes > u.Results || u.PartialResults > u.Results || u.ErrorResults > u.Results {
			return nil, fmt.Errorf("invalid database usage")
		}
		if u.Resource.Scope == "" && u.Resource.StatementShape != "" {
			shapeKey := databaseShapeReferenceKey(ProfileKey(w), u.Resource)
			if _, known := next.ShapeReferences[shapeKey]; !known {
				ref := databaseShapeReference{ProfileID: ProfileKey(w), Binary: w.Binary, Subject: cloneSubject(w.Subject), Resource: u.Resource}
				if canLearn && u.PartialResults == 0 && u.ErrorResults == 0 {
					if len(next.ShapeReferences) >= d.cfg.MaxProfiles {
						d.dropped++
						d.blocked = fmt.Errorf("database query-shape reference capacity exceeded")
						return verdicts, d.blocked
					}
					next.ShapeReferences[shapeKey] = ref
					delete(next.ShapeAlerts, shapeKey)
					changed = true
				} else if databaseShapeParentKnown(next, ref.ProfileID, ref.Resource) {
					if _, alerted := next.ShapeAlerts[shapeKey]; !alerted {
						if len(next.ShapeAlerts) >= d.cfg.MaxProfiles {
							d.dropped++
							d.blocked = fmt.Errorf("database query-shape alert dedup capacity exceeded")
							return verdicts, d.blocked
						}
						next.ShapeAlerts[shapeKey] = ref
						verdicts = append(verdicts, newDatabaseShapeVerdict(ref.ProfileID, ref.Binary, ref.Subject, ref.Resource, w.Hour))
						changed = true
					}
				}
			}
		}
		for _, metric := range []string{"rows", "bytes"} {
			if metric == "rows" && u.Resource.RowsKind == "" {
				continue
			}
			value, unknown, floor := u.Rows, u.UnknownRows, d.cfg.MinRows
			if metric == "bytes" {
				value, unknown, floor = u.Bytes, u.UnknownBytes, d.cfg.MinBytes
			}
			if unknown == u.Results {
				continue
			}
			learn := canLearn && unknown == 0 && u.PartialResults == 0 && u.ErrorResults == 0
			profile := ProfileKey(w)
			key := databaseTrackKey(profile, resourceKey, metric)
			old := next.Tracks[key]
			wasNew := old == nil
			if old == nil {
				if !learn {
					continue
				}
				if len(next.Tracks) >= d.cfg.MaxProfiles {
					d.dropped++
					continue
				}
				old = &databaseVolumeTrack{ProfileID: profile, Binary: w.Binary, Subject: cloneSubject(w.Subject), Resource: u.Resource, ResourceKey: resourceKey, Metric: metric}
			}
			if !old.LastHour.IsZero() && !w.Hour.After(old.LastHour) {
				continue
			} // no replay/out-of-order training
			t := *old
			t.Buckets = append([]databaseBucket(nil), old.Buckets...)
			cutoff := w.Hour.Add(-time.Duration(d.cfg.RollingHours-1) * time.Hour)
			kept := t.Buckets[:0]
			for _, b := range t.Buckets {
				if !b.Hour.Before(cutoff) {
					kept = append(kept, b)
				}
			}
			t.Buckets = kept
			lower := unknown != 0 || u.PartialResults != 0 || u.ErrorResults != 0 || w.Incomplete || !windowEvidenceEligible(w)
			t.Buckets = append(t.Buckets, databaseBucket{Hour: w.Hour, Value: value, LowerBound: lower})
			t.LastHour = w.Hour
			if t.Samples >= d.cfg.WarmupHours {
				variance := 0.0
				if t.Samples > 1 {
					variance = t.M2 / float64(t.Samples-1)
				}
				if variance < 1 {
					variance = 1
				}
				// Examine all observed suffixes, including one-hour spikes and accumulated
				// smaller deviations. Missing hours remain unknown; no zeros are invented.
				sum := 0.0
				anyLower := false
				bestSigma := 0.0
				var best DatabaseVolumeVerdict
				for i := len(t.Buckets) - 1; i >= 0; i-- {
					b := t.Buckets[i]
					sum += float64(b.Value)
					anyLower = anyLower || b.LowerBound
					n := len(t.Buckets) - i
					expected := float64(n) * t.Mean
					z := (sum - expected) / math.Sqrt(float64(n)*variance)
					if sum >= float64(floor) && z >= d.cfg.Sigma && z > bestSigma {
						bestSigma = z
						best = DatabaseVolumeVerdict{ProfileID: profile, Binary: w.Binary, Subject: cloneSubject(w.Subject), Resource: u.Resource, Metric: metric, Hour: w.Hour, Observed: sum, Expected: expected, SigmaAbove: z, Hours: n, Samples: t.Samples, LowerBound: anyLower}
					}
				}
				if bestSigma > 0 {
					verdicts = append(verdicts, best)
				}
			} else if learn {
				t.Samples++
				delta := float64(value) - t.Mean
				t.Mean += delta / float64(t.Samples)
				t.M2 += delta * (float64(value) - t.Mean)
			}
			newRaw, marshalErr := json.Marshal(&t)
			if marshalErr != nil {
				d.blocked = marshalErr
				return verdicts, marshalErr
			}
			delta := len(newRaw)
			if wasNew {
				delta += len(key) + 6
			} else {
				oldRaw, _ := json.Marshal(old)
				delta -= len(oldRaw)
			}
			if nextBytes+delta > d.cfg.MaxBytes {
				d.dropped++
				d.blocked = fmt.Errorf("database-volume checkpoint admission budget exceeded")
				return verdicts, d.blocked
			}
			nextBytes += delta
			next.Tracks[key] = &t
			changed = true
		}
	}
	for _, verdict := range verdicts {
		id := verdict.DeliveryID()
		if _, exists := next.Pending[id]; exists {
			continue
		}
		if len(next.Pending) >= 4096 {
			d.dropped++
			d.blocked = fmt.Errorf("database-volume alert outbox full")
			return verdicts, d.blocked
		}
		outboxRaw, _ := json.Marshal(verdict)
		nextBytes += len(id) + len(outboxRaw) + 6
		if nextBytes > d.cfg.MaxBytes {
			d.dropped++
			d.blocked = fmt.Errorf("database-volume alert outbox byte budget exceeded")
			return verdicts, d.blocked
		}
		next.Pending[id] = cloneDatabaseVerdict(verdict)
		changed = true
	}
	if d.blocked != nil {
		return verdicts, d.blocked
	}
	if !changed {
		return verdicts, nil
	}
	if next.Revision == ^uint64(0) {
		d.blocked = fmt.Errorf("database-volume revision exhausted")
		return verdicts, d.blocked
	}
	next.Revision++
	next.Digest = databaseStateDigest(next)
	raw, err := json.Marshal(next)
	if err == nil && len(raw) > d.cfg.MaxBytes {
		d.dropped++
		err = fmt.Errorf("database-volume checkpoint exceeds byte budget")
	}
	if err == nil && d.cfg.Path != "" {
		writer := d.checkpointWriter
		if writer == nil {
			writer = replaceDurable
		}
		err = writer(d.cfg.Path, raw)
		if err == nil && !d.initialized {
			err = replaceDurable(d.cfg.Path+".initialized", []byte(databaseVolumeMarker))
			if err == nil {
				d.initialized = true
			}
		}
	}
	if err != nil {
		d.blocked = err
		return verdicts, err
	}
	d.state = next
	d.stateBytes = len(raw)
	if d.cfg.Path != "" {
		if err := d.resetFastJournalLocked(); err != nil {
			d.blocked = err
			return verdicts, err
		}
	}
	return verdicts, nil
}
func (d *DatabaseVolumeDetector) Stats() DatabaseVolumeStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := DatabaseVolumeStats{Profiles: len(d.state.Tracks), Pending: len(d.state.Pending), ShapeReferences: len(d.state.ShapeReferences), ShapeAlerts: len(d.state.ShapeAlerts), Dropped: d.dropped, FastProfiles: len(d.fastTracks), FastDropped: d.fastDropped, FastRejected: d.fastRejected, FastDuplicates: d.fastDuplicates, FastDegraded: d.fastDegraded, Blocked: d.blocked != nil, Revision: d.state.Revision}
	for _, t := range d.state.Tracks {
		if t.Samples >= d.cfg.WarmupHours {
			s.Warmed++
		}
	}
	return s
}
func (d *DatabaseVolumeDetector) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return d.blocked
	}
	d.closed = true
	if d.unlock != nil {
		d.unlock()
	}
	return d.blocked
}

const databaseVolumeMarker = "xhelix.database-volume.initialized.v1\n"

func qualifiedDatabaseSubject(s *Subject) bool {
	return s != nil && s.AuthenticatedIntent && s.Generation > 0 && s.Fidelity == "adapter_reported" && s.Organization != "" && s.Tenant != "" && s.Application != "" && s.Version != "" && s.Module != "" && s.Workflow != ""
}
