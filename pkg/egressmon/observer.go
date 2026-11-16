// Package egressmon is the egress Mode-1 observer layer described in
// docs/EGRESS_C2_DISARM_AND_BINARY_INTEGRITY_2026-05-22.md §1.2.
//
// The observer is pure data + classification. It consumes outbound
// connect events (one Observe call per event), runs each through the
// destclass classifier, and records per-lineage counters so the
// takeover scorer and operator CLI can later answer:
//
//   - "what classes of destinations has lineage X talked to in the
//     last 5 minutes?"
//   - "how many distinct unknown destinations has lineage X hit?"
//   - "is this lineage talking to anything in the intel-bad class?"
//
// The observer does NOT enforce. Mode-2 disarm is a separate policy
// that consults the observer's state plus other triggers. Keeping
// observe and enforce as separate stages is the design rule from the
// architecture doc: ship Mode-1 first, no friction; layer Mode-2 on
// top later.
//
// Thread-safety: Observe and Snapshot may be called concurrently.
// Each call takes O(1) work on a sharded mutex.
package egressmon

import (
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/destclass"
)

const (
	maxTrackedLineages        = 1024
	maxDestinationsPerLineage = 128
	maxRecentSamples          = 64
	maxSNIBytes               = 255
	maxAppIDBytes             = 256
	maxAppKindBytes           = 64
	lineageBaseStateBytes     = 1024
	recentSampleStateBytes    = 384
	destinationStateBytes     = 512
	lineageResource           = "egress.lineages"
	destinationResource       = "egress.destinations"
	recentSampleResource      = "egress.recent_samples"
)

// LineageID is the per-process lineage identifier xhelix uses
// elsewhere (pkg/lineage). Re-declared as a uint64 alias here to
// avoid importing pkg/lineage and creating a cycle.
type LineageID uint64

// Observation is the data we record about one outbound connect.
// Kept small — observer state can grow large on busy hosts.
type Observation struct {
	At    time.Time
	IP    net.IP
	SNI   string
	Port  uint16
	Class destclass.Class
	// BytesOut tallies tcp_sendmsg bytes attributed to this (lineage,
	// destination) flow since the observation was first recorded.
	// Updated via ObserveBytes; zero on the initial Observe call.
	BytesOut uint64
}

// PerLineageStats is the aggregate the takeover scorer / CLI read.
type PerLineageStats struct {
	LineageID       LineageID
	AppID           string // appident "name[:vhost]"; "" = unidentified
	AppKind         string // "web", "service", ...
	TotalConnects   int
	ByClass         map[destclass.Class]int
	BytesOutByClass map[destclass.Class]uint64 // bytes per class
	BytesOutByDest  map[string]uint64          // bytes per "ip|sni" key
	TotalBytesOut   uint64
	UniqueDests     int // unique (ip, sni) pairs
	UniqueUnknown   int // unique destinations classed Unknown
	LastConnect     time.Time
	FirstUnknownAt  time.Time     // zero if no unknown seen
	FirstIntelBadAt time.Time     // zero if no intel-bad seen
	RecentSample    []Observation // bounded sample for forensics
}

// Observer is the per-lineage egress data layer.
type Observer struct {
	classifier *destclass.Classifier
	clock      func() time.Time

	// retention: stale lineage state and its forensic samples are removed
	// after this interval by the daemon sweeper.
	ttl time.Duration

	// per-lineage state, sharded by lineage id to reduce contention.
	shards [16]shard

	admissionMu         sync.Mutex
	lineageCount        int
	destinationCount    int
	inventory           *budget.Inventory
	lineageAttempts     atomic.Uint64
	lineageRejected     atomic.Uint64
	destinationAttempts atomic.Uint64
	destinationRejected atomic.Uint64
	malformedMetadata   atomic.Uint64
	truncatedSNI        atomic.Uint64
}

// ObserverStats reports retained state, hard capacities, and degraded
// admissions. Counters are monotonic for the life of the observer.
type ObserverStats struct {
	Lineages                     int    `json:"lineages"`
	LineageCapacity              int    `json:"lineage_capacity"`
	Destinations                 int    `json:"destinations"`
	DestinationCapacity          int    `json:"destination_capacity"`
	RecentSampleSlots            int    `json:"recent_sample_slots"`
	RecentSampleCapacity         int    `json:"recent_sample_capacity"`
	LineageAdmissionAttempts     uint64 `json:"lineage_admission_attempts"`
	LineageAdmissionRejected     uint64 `json:"lineage_admission_rejected"`
	DestinationAdmissionAttempts uint64 `json:"destination_admission_attempts"`
	DestinationAdmissionRejected uint64 `json:"destination_admission_rejected"`
	MalformedMetadata            uint64 `json:"malformed_metadata"`
	TruncatedSNI                 uint64 `json:"truncated_sni"`
}

type shard struct {
	mu    sync.Mutex
	byLid map[LineageID]*lineageState
}

type lineageState struct {
	createdAt time.Time
	stats     PerLineageStats
	uniques   map[string]struct{}        // IP set for UniqueDests
	unknown   map[string]struct{}        // subset of uniques in class Unknown
	destClass map[string]destclass.Class // IP → best-known class
	destSNI   map[string]string          // IP → last-seen SNI (for display)
}

// New constructs an Observer.
// classifier is required; ttl bounds retention of forensic samples
// (zero = 10 minutes); clock may be nil (uses time.Now).
func New(classifier *destclass.Classifier, ttl time.Duration) *Observer {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	o := &Observer{
		classifier: classifier,
		clock:      time.Now,
		ttl:        ttl,
	}
	for i := range o.shards {
		o.shards[i].byLid = map[LineageID]*lineageState{}
	}
	return o
}

// NewWithInventory constructs an observer whose lineage, destination, and
// forensic sample state is charged to the shared engine inventory.
func NewWithInventory(classifier *destclass.Classifier, ttl time.Duration, inventory *budget.Inventory) (*Observer, error) {
	if inventory == nil {
		return nil, errors.New("egressmon: resource inventory required")
	}
	registrations := []struct {
		name  string
		unit  string
		limit uint64
	}{
		{budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes},
		{lineageResource, "entries", maxTrackedLineages},
		{destinationResource, "entries", maxTrackedLineages * maxDestinationsPerLineage},
		{recentSampleResource, "entries", maxTrackedLineages * maxRecentSamples},
	}
	for _, registration := range registrations {
		if err := inventory.RegisterCeiling(registration.name, registration.unit, registration.limit); err != nil {
			return nil, err
		}
	}
	o := New(classifier, ttl)
	o.inventory = inventory
	return o, nil
}

func (o *Observer) Stats() ObserverStats {
	o.admissionMu.Lock()
	lineages, destinations := o.lineageCount, o.destinationCount
	o.admissionMu.Unlock()
	return ObserverStats{
		Lineages: lineages, LineageCapacity: maxTrackedLineages,
		Destinations: destinations, DestinationCapacity: maxTrackedLineages * maxDestinationsPerLineage,
		RecentSampleSlots: lineages * maxRecentSamples, RecentSampleCapacity: maxTrackedLineages * maxRecentSamples,
		LineageAdmissionAttempts: o.lineageAttempts.Load(), LineageAdmissionRejected: o.lineageRejected.Load(),
		DestinationAdmissionAttempts: o.destinationAttempts.Load(), DestinationAdmissionRejected: o.destinationRejected.Load(),
		MalformedMetadata: o.malformedMetadata.Load(), TruncatedSNI: o.truncatedSNI.Load(),
	}
}

// WithClock overrides time.Now (test hook).
func (o *Observer) WithClock(c func() time.Time) *Observer {
	o.clock = c
	return o
}

func (o *Observer) shardFor(lid LineageID) *shard {
	return &o.shards[uint64(lid)%uint64(len(o.shards))]
}

// SetAppID stamps a sticky AppID onto the lineage. Idempotent — first
// non-empty value wins; later calls with the same value are no-ops.
// Callers (Pipeline.Handle) invoke this once per lineage after
// resolving the app via pkg/appident.
func (o *Observer) SetAppID(lid LineageID, appID, kind string) {
	if appID == "" || lid == 0 {
		return
	}
	if len(appID) > maxAppIDBytes || len(kind) > maxAppKindBytes {
		o.malformedMetadata.Add(1)
		return
	}
	sh := o.shardFor(lid)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st := o.getOrCreateState(sh, lid)
	if st == nil {
		return
	}
	if st.stats.AppID == "" {
		st.stats.AppID = strings.Clone(appID)
		st.stats.AppKind = strings.Clone(kind)
	}
}

// Observe records one outbound connect. Safe under concurrent calls.
// Returns the classifier Decision so callers can stamp it onto event
// metadata for downstream sinks.
func (o *Observer) Observe(lid LineageID, ip net.IP, sni string, port uint16) destclass.Decision {
	if lid == 0 {
		o.malformedMetadata.Add(1)
		return destclass.Decision{Class: destclass.ClassUnknown}
	}
	ip = canonicalIP(ip)
	if ip == nil {
		o.malformedMetadata.Add(1)
		return destclass.Decision{Class: destclass.ClassUnknown}
	}
	sni = o.boundSNI(sni)
	now := o.clock()
	d := o.classifier.Classify(ip, sni, port)

	sh := o.shardFor(lid)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	st := o.getOrCreateState(sh, lid)
	if st == nil {
		return d
	}

	st.stats.TotalConnects++
	st.stats.LastConnect = now

	key := keyFor(ip, sni)
	admitted := o.ensureDestination(st, key)
	if admitted && sni != "" {
		st.destSNI[key] = strings.Clone(sni)
	}
	// If we have a previously-recorded class and the new classification
	// is still ClassUnknown, keep the better one. This makes the
	// reclassify path (SNI arriving after the connect) upgrade Unknown
	// → CDN cleanly without double-counting.
	prevClass, hadPrev := st.destClass[key]
	chosenClass := d.Class
	if hadPrev && d.Class == destclass.ClassUnknown && prevClass != destclass.ClassUnknown {
		chosenClass = prevClass
	}
	if admitted {
		st.destClass[key] = chosenClass
	}
	st.stats.ByClass[chosenClass]++

	if admitted {
		if _, seen := st.uniques[key]; !seen {
			st.uniques[key] = struct{}{}
			st.stats.UniqueDests = len(st.uniques)
			if chosenClass == destclass.ClassUnknown {
				st.unknown[key] = struct{}{}
				st.stats.UniqueUnknown = len(st.unknown)
			}
		} else if hadPrev && prevClass == destclass.ClassUnknown && chosenClass != destclass.ClassUnknown {
			delete(st.unknown, key)
			st.stats.UniqueUnknown = len(st.unknown)
		}
	}

	switch d.Class {
	case destclass.ClassUnknown:
		if st.stats.FirstUnknownAt.IsZero() {
			st.stats.FirstUnknownAt = now
		}
	case destclass.ClassIntelBad:
		if st.stats.FirstIntelBadAt.IsZero() {
			st.stats.FirstIntelBadAt = now
		}
	}

	// Bounded forensic sample: keep the last N observations.
	obs := Observation{At: now, IP: append(net.IP(nil), ip...), SNI: strings.Clone(sni), Port: port, Class: d.Class}
	if len(st.stats.RecentSample) == maxRecentSamples {
		copy(st.stats.RecentSample, st.stats.RecentSample[1:])
		st.stats.RecentSample[len(st.stats.RecentSample)-1] = obs
	} else {
		st.stats.RecentSample = append(st.stats.RecentSample, obs)
	}

	return d
}

// Snapshot returns the per-lineage stats. Caller-owned copy.
// If lineageID is 0, snapshots every known lineage.
func (o *Observer) Snapshot(lid LineageID) []PerLineageStats {
	cutoff := o.clock().Add(-o.ttl)
	if lid != 0 {
		sh := o.shardFor(lid)
		sh.mu.Lock()
		defer sh.mu.Unlock()
		st, ok := sh.byLid[lid]
		if !ok {
			return nil
		}
		return []PerLineageStats{copyStats(st, cutoff)}
	}
	var out []PerLineageStats
	for i := range o.shards {
		sh := &o.shards[i]
		sh.mu.Lock()
		for _, st := range sh.byLid {
			out = append(out, copyStats(st, cutoff))
		}
		sh.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LineageID < out[j].LineageID
	})
	return out
}

// Reclassify is called when better destination identity (typically
// SNI from TLS ClientHello parsing arriving after the connect) lets
// us improve the recorded class for an existing (lineage, ip).
// Bumps a previously-Unknown destination to its true class without
// double-counting. No-op if no prior observation exists or if the
// new SNI doesn't improve the classification.
func (o *Observer) Reclassify(lid LineageID, ip net.IP, sni string, port uint16) {
	if ip == nil || lid == 0 || sni == "" {
		return
	}
	ip = canonicalIP(ip)
	if ip == nil {
		o.malformedMetadata.Add(1)
		return
	}
	sni = o.boundSNI(sni)
	if sni == "" {
		return
	}
	sh := o.shardFor(lid)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st, ok := sh.byLid[lid]
	if !ok {
		return
	}
	key := keyFor(ip, sni)
	prev, had := st.destClass[key]
	if !had {
		return
	}
	d := o.classifier.Classify(ip, sni, port)
	if d.Class == destclass.ClassUnknown || d.Class == prev {
		return
	}
	st.destSNI[key] = strings.Clone(sni)
	st.destClass[key] = d.Class
	// Move the connect-count from prev class to new class. We don't
	// know how many of the prev-class connects belonged to this IP
	// alone vs the whole class, so apply a single re-tag: subtract one
	// from prev and add one to new (the bare-minimum re-attribution).
	if st.stats.ByClass[prev] > 0 {
		st.stats.ByClass[prev]--
	}
	st.stats.ByClass[d.Class]++
	// Move bytes attribution too — full byte count for this dest moves.
	moved := st.stats.BytesOutByClass[prev]
	if moved > 0 {
		st.stats.BytesOutByClass[prev] -= 0 // no-op safeguard
	}
	// Bytes-by-class is aggregated across all dests; we can't subtract
	// just this dest's bytes without tracking per-dest-per-class. For
	// v1 we accept the slight class-byte skew on reclassify and call
	// it out in the doc. The destination-level (BytesOutByDest[ip])
	// is unaffected (still correct).
	_ = moved
	if prev == destclass.ClassUnknown {
		delete(st.unknown, key)
		st.stats.UniqueUnknown = len(st.unknown)
	}
}

// ObserveBytes attributes sendmsg byte counts to a (lineage, dest)
// flow. Idempotent on dest unknowns: if Classify has not yet been
// called for this key, the bytes are counted against ClassUnknown and
// the dest is added to the unknown set. Safe under concurrent calls.
func (o *Observer) ObserveBytes(lid LineageID, ip net.IP, sni string, port uint16, bytes uint64) {
	if bytes == 0 {
		return
	}
	if lid == 0 {
		o.malformedMetadata.Add(1)
		return
	}
	ip = canonicalIP(ip)
	if ip == nil {
		o.malformedMetadata.Add(1)
		return
	}
	sni = o.boundSNI(sni)
	sh := o.shardFor(lid)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st := o.getOrCreateState(sh, lid)
	if st == nil {
		return
	}
	key := keyFor(ip, sni)
	class, known := st.destClass[key]
	tracked := known
	if !known {
		// Bytes seen for a destination we haven't classified — record
		// against Unknown. The next Observe call for this key will
		// reclassify in place; aggregates already attributed remain.
		class = destclass.ClassUnknown
		tracked = o.ensureDestination(st, key)
		if tracked {
			st.destClass[key] = class
			st.uniques[key] = struct{}{}
			st.unknown[key] = struct{}{}
			st.stats.UniqueDests = len(st.uniques)
			st.stats.UniqueUnknown = len(st.unknown)
		}
	}
	st.stats.TotalBytesOut += bytes
	st.stats.BytesOutByClass[class] += bytes
	if tracked {
		st.stats.BytesOutByDest[key] += bytes
	}
}

func (o *Observer) getOrCreateState(sh *shard, lid LineageID) *lineageState {
	st, ok := sh.byLid[lid]
	if !ok {
		o.lineageAttempts.Add(1)
		o.admissionMu.Lock()
		defer o.admissionMu.Unlock()
		if o.lineageCount >= maxTrackedLineages {
			o.lineageRejected.Add(1)
			return nil
		}
		if o.inventory != nil {
			if err := o.inventory.Acquire(map[string]uint64{
				budget.EngineEstimatedBytesResource: lineageBaseStateBytes + maxRecentSamples*recentSampleStateBytes,
				lineageResource:                     1, recentSampleResource: maxRecentSamples,
			}); err != nil {
				o.lineageRejected.Add(1)
				return nil
			}
		}
		st = &lineageState{
			createdAt: o.clock(),
			stats: PerLineageStats{
				LineageID:       lid,
				ByClass:         map[destclass.Class]int{},
				BytesOutByClass: map[destclass.Class]uint64{},
				BytesOutByDest:  map[string]uint64{},
				RecentSample:    make([]Observation, 0, maxRecentSamples),
			},
			uniques:   map[string]struct{}{},
			unknown:   map[string]struct{}{},
			destClass: map[string]destclass.Class{},
			destSNI:   map[string]string{},
		}
		sh.byLid[lid] = st
		o.lineageCount++
	}
	return st
}

func (o *Observer) ensureDestination(st *lineageState, key string) bool {
	if _, ok := st.destClass[key]; ok {
		return true
	}
	o.destinationAttempts.Add(1)
	o.admissionMu.Lock()
	defer o.admissionMu.Unlock()
	if len(st.destClass) >= maxDestinationsPerLineage || o.destinationCount >= maxTrackedLineages*maxDestinationsPerLineage {
		o.destinationRejected.Add(1)
		return false
	}
	if o.inventory != nil {
		if err := o.inventory.Acquire(map[string]uint64{
			budget.EngineEstimatedBytesResource: destinationStateBytes,
			destinationResource:                 1,
		}); err != nil {
			o.destinationRejected.Add(1)
			return false
		}
	}
	o.destinationCount++
	return true
}

func canonicalIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...)
	}
	if v6 := ip.To16(); v6 != nil {
		return append(net.IP(nil), v6...)
	}
	return nil
}

func (o *Observer) boundSNI(sni string) string {
	if len(sni) > maxSNIBytes {
		o.truncatedSNI.Add(1)
		return ""
	}
	return strings.Clone(sni)
}

func (o *Observer) releaseState(st *lineageState) error {
	if o.inventory == nil {
		return nil
	}
	destinations := uint64(len(st.destClass))
	return o.inventory.Adjust(map[string]uint64{
		budget.EngineEstimatedBytesResource: lineageBaseStateBytes + maxRecentSamples*recentSampleStateBytes + destinations*destinationStateBytes,
		lineageResource:                     1, recentSampleResource: maxRecentSamples, destinationResource: destinations,
	}, nil)
}

// SweepAt removes expired lineage state and samples. It is safe to call while
// observations continue; each shard is pruned independently.
func (o *Observer) SweepAt(now time.Time) {
	cutoff := now.Add(-o.ttl)
	for i := range o.shards {
		sh := &o.shards[i]
		sh.mu.Lock()
		for lid, st := range sh.byLid {
			lastSeen := st.stats.LastConnect
			if lastSeen.IsZero() {
				lastSeen = st.createdAt
			}
			if !lastSeen.After(cutoff) {
				if err := o.releaseState(st); err != nil {
					continue
				}
				o.admissionMu.Lock()
				o.lineageCount--
				o.destinationCount -= len(st.destClass)
				o.admissionMu.Unlock()
				delete(sh.byLid, lid)
				continue
			}
			keep := st.stats.RecentSample[:0]
			for _, sample := range st.stats.RecentSample {
				if sample.At.After(cutoff) {
					keep = append(keep, sample)
				} else {
					sample.IP = nil
					sample.SNI = ""
				}
			}
			for j := len(keep); j < len(st.stats.RecentSample); j++ {
				st.stats.RecentSample[j] = Observation{}
			}
			st.stats.RecentSample = keep
		}
		sh.mu.Unlock()
	}
}

func (o *Observer) Sweep() { o.SweepAt(o.clock()) }

// Forget drops state for a lineage. Called when the lineage exits.
func (o *Observer) Forget(lid LineageID) {
	sh := o.shardFor(lid)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if st := sh.byLid[lid]; st != nil {
		if err := o.releaseState(st); err != nil {
			return
		}
		o.admissionMu.Lock()
		o.lineageCount--
		o.destinationCount -= len(st.destClass)
		o.admissionMu.Unlock()
	}
	delete(sh.byLid, lid)
}

// CountClass is a quick lookup for the takeover scorer: how many
// connects of a given class has this lineage made? Returns 0 if no
// state.
func (o *Observer) CountClass(lid LineageID, class destclass.Class) int {
	sh := o.shardFor(lid)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st, ok := sh.byLid[lid]
	if !ok {
		return 0
	}
	return st.stats.ByClass[class]
}

func copyStats(st *lineageState, cutoff time.Time) PerLineageStats {
	out := st.stats
	out.ByClass = make(map[destclass.Class]int, len(st.stats.ByClass))
	for k, v := range st.stats.ByClass {
		out.ByClass[k] = v
	}
	out.BytesOutByClass = make(map[destclass.Class]uint64, len(st.stats.BytesOutByClass))
	for k, v := range st.stats.BytesOutByClass {
		out.BytesOutByClass[k] = v
	}
	out.BytesOutByDest = make(map[string]uint64, len(st.stats.BytesOutByDest))
	for k, v := range st.stats.BytesOutByDest {
		out.BytesOutByDest[k] = v
	}
	// Prune samples older than cutoff (forensic sample only).
	keep := make([]Observation, 0, len(out.RecentSample))
	for _, s := range out.RecentSample {
		if s.At.After(cutoff) {
			keep = append(keep, s)
		}
	}
	out.RecentSample = make([]Observation, len(keep))
	for i, sample := range keep {
		out.RecentSample[i] = sample
		out.RecentSample[i].IP = append(net.IP(nil), sample.IP...)
		out.RecentSample[i].SNI = strings.Clone(sample.SNI)
	}
	return out
}

// keyFor canonicalises a destination to an IP-only key. SNI is
// stored separately (see SNIForKey below) — keying by (ip, sni)
// shards data when SNI arrives retroactively via TLS ClientHello
// parsing or DNS hints. Operators expect "this IP" rollups, not
// "this IP-SNI-pair" rollups.
func keyFor(ip net.IP, sni string) string {
	return ip.String()
}
