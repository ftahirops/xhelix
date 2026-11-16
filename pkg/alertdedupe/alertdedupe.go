// Package alertdedupe collapses related alerts into clusters
// and computes a time-decayed composite score per cluster.
//
// Why it exists: every working EDR has this, most OSS does not.
// Without dedupe, a single noisy beacon-pattern misclassification
// can fire 1000 alerts in an hour and analyst attention dies.
//
// Cluster key by default: (rule_id, exe_sha, dst_ip). Operators
// can configure to widen (just rule_id+exe) or narrow (add pid).
// Each rule has a weight; the cluster score is the time-decayed
// sum of its members' weights. A cluster crosses Threshold when
// the operator should be paged.
//
// Pure-Go, no I/O, no goroutines. Caller drives Observe() and
// reads back via Promote() / Buckets() at convenient cadences.
package alertdedupe

import (
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/budget"
)

// Severity classifies a cluster's promoted state.
type Severity uint8

const (
	SeverityNone     Severity = 0
	SeverityInfo     Severity = 1
	SeverityNotice   Severity = 2
	SeverityWarn     Severity = 3
	SeverityHigh     Severity = 4
	SeverityCritical Severity = 5
)

// String returns a stable lowercase token.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityNotice:
		return "notice"
	case SeverityWarn:
		return "warn"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	}
	return "none"
}

// Alert is the input — one rule firing.
type Alert struct {
	At      time.Time
	RuleID  string
	Weight  float64 // intrinsic rule weight; if 0, Engine.DefaultWeight
	PID     uint32
	Exe     string
	ExeSHA  string
	DstIP   string
	DstPort uint16
	Reason  string
	Tags    map[string]string
}

// Cluster is an aggregated group of related alerts.
type Cluster struct {
	Key       string
	RuleID    string
	Exe       string
	ExeSHA    string
	DstIP     string
	DstPort   uint16
	FirstSeen time.Time
	LastSeen  time.Time
	Count     int
	Score     float64
	Severity  Severity
	// Sample reasons up to N most recent (kept for the UI hover).
	Reasons []string
}

// Engine is the dedupe + scoring core.
type Engine struct {
	// DecayHalfLife — how long for one alert's contribution to
	// halve. <=0 selects 5 minutes.
	DecayHalfLife time.Duration

	// WindowDrop — discard clusters with no new alerts older than
	// this. <=0 selects 1 hour.
	WindowDrop time.Duration

	// MaxReasons — bounded sample. <=0 selects 5.
	MaxReasons int

	// MaxClusters bounds unique alert-key state, up to the hard default maximum.
	// One slot is reserved for an overflow summary so saturation remains
	// visible without discarding all evidence silently. Set before first use;
	// values <= 0 use the safe default.
	MaxClusters int

	// DefaultWeight when Alert.Weight is 0. <=0 selects 1.0.
	DefaultWeight float64

	// Thresholds maps the cluster Score → Severity. Sorted by
	// Score ascending. Default: 1→info, 5→notice, 15→warn,
	// 40→high, 80→critical.
	Thresholds []Threshold

	// KeyFunc lets operators override the cluster-key recipe.
	// Default: rule_id + exe_sha + dst_ip.
	KeyFunc func(Alert) string

	mu                sync.Mutex
	clusters          map[string]*Cluster
	uniqueKeys        uint64
	overflowed        uint64
	now               func() time.Time
	inventory         *budget.Inventory
	inventoryBytes    int64
	inventoryClusters uint64 // includes the pre-reserved overflow summary slot
	inventoryErr      error
	inventoryRejected uint64
}

const (
	defaultMaxClusters = 8192
	overflowClusterKey = "\x00xhelix.alertdedupe.capacity-overflow"
)

// Stats reports bounded-state health. NewKeyObservations counts key misses
// that attempted to allocate a cluster, and OverflowedObservations counts
// those observations routed to the summary after capacity was reached. Those
// alerts are still delivered through the normal alert bus.
type Stats struct {
	Clusters               int
	MaxClusters            int
	NewKeyObservations     uint64
	OverflowedObservations uint64
	Degraded               bool
	InventoryBlocked       bool
	InventoryRejected      uint64
}

// Threshold pairs a Score cutoff with the Severity bucket.
type Threshold struct {
	Score    float64
	Severity Severity
}

// NewEngine builds an Engine with default tuning. Field overrides
// are applied to the returned pointer; defaults fill in zero values.
func NewEngine() *Engine {
	return &Engine{
		DecayHalfLife: 5 * time.Minute,
		WindowDrop:    time.Hour,
		MaxReasons:    5,
		MaxClusters:   defaultMaxClusters,
		DefaultWeight: 1.0,
		Thresholds: []Threshold{
			{1, SeverityInfo},
			{5, SeverityNotice},
			{15, SeverityWarn},
			{40, SeverityHigh},
			{80, SeverityCritical},
		},
		clusters: make(map[string]*Cluster, 128),
		now:      time.Now,
	}
}

const (
	clusterInventoryResource = "alertdedupe.clusters"
	clusterInventoryLimit    = uint64(defaultMaxClusters)
	maxInventoryIdentityPart = 4096
	maxInventoryClusterKey   = 16 << 10
	maxInventoryReason       = 4096
	maxInventoryReasons      = 16
	clusterBaseBytes         = int64(256)
)

// NewEngineWithInventory constructs a dedupe engine that reserves shared
// state before retaining clusters. One cluster slot and its bytes remain
// reserved for the overflow summary so pressure stays observable.
func NewEngineWithInventory(inventory *budget.Inventory) (*Engine, error) {
	if inventory == nil {
		return nil, errors.New("alert dedupe inventory unavailable")
	}
	e := NewEngine()
	e.inventory = inventory
	if err := e.initInventory(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) initInventory() error {
	if err := inventoryCeiling(e.inventory, budget.EngineEstimatedBytesResource, "bytes", budget.DefaultEngineEstimatedBytes); err != nil {
		return err
	}
	if err := inventoryCeiling(e.inventory, clusterInventoryResource, "clusters", clusterInventoryLimit); err != nil {
		return err
	}
	reserve := overflowClusterEstimate()
	if err := e.adjustInventoryLocked(reserve, 1); err != nil {
		return err
	}
	return nil
}

func inventoryCeiling(inventory *budget.Inventory, name, unit string, limit uint64) error {
	if err := inventory.RegisterCeiling(name, unit, limit); err != nil {
		return errors.New("register alert dedupe inventory ceiling: " + err.Error())
	}
	return nil
}

func overflowClusterEstimate() int64 {
	reasons := make([]string, maxInventoryReasons)
	for i := range reasons {
		reasons[i] = "alert cluster capacity reached; individual clusters omitted"
	}
	return clusterEstimate(&Cluster{Key: overflowClusterKey, RuleID: "alertdedupe.capacity", Exe: "multiple", Reasons: reasons})
}

func clusterEstimate(c *Cluster) int64 {
	if c == nil {
		return 0
	}
	n := clusterBaseBytes + int64(len(c.Key)+len(c.RuleID)+len(c.Exe)+len(c.ExeSHA)+len(c.DstIP))
	for _, reason := range c.Reasons {
		n += 32 + int64(len(reason))
	}
	return n
}

func (e *Engine) adjustInventoryLocked(byteDelta int64, clusterDelta int64) error {
	if e.inventory == nil {
		return nil
	}
	if e.inventoryErr != nil {
		return e.inventoryErr
	}
	nextBytes := e.inventoryBytes + byteDelta
	nextClusters := int64(e.inventoryClusters) + clusterDelta
	if nextBytes < 0 || nextClusters < 1 {
		e.inventoryErr = errors.New("alert dedupe inventory accounting underflow")
		return e.inventoryErr
	}
	oldAmounts := dedupeInventoryAmounts(e.inventoryBytes, e.inventoryClusters)
	newAmounts := dedupeInventoryAmounts(nextBytes, uint64(nextClusters))
	if err := e.inventory.Adjust(oldAmounts, newAmounts); err != nil {
		if errors.Is(err, budget.ErrCapacityExceeded) {
			e.inventoryRejected++
			return err
		}
		e.inventoryErr = errors.New("alert dedupe shared inventory accounting failed: " + err.Error())
		return e.inventoryErr
	}
	e.inventoryBytes = nextBytes
	e.inventoryClusters = uint64(nextClusters)
	return nil
}

func dedupeInventoryAmounts(bytes int64, clusters uint64) map[string]uint64 {
	a := make(map[string]uint64, 2)
	if bytes > 0 {
		a[budget.EngineEstimatedBytesResource] = uint64(bytes)
	}
	if clusters > 0 {
		a[clusterInventoryResource] = clusters
	}
	return a
}

func alertWithinInventoryBounds(a Alert) bool {
	return len(a.RuleID) <= maxInventoryIdentityPart && len(a.Exe) <= maxInventoryIdentityPart && len(a.ExeSHA) <= maxInventoryIdentityPart && len(a.DstIP) <= maxInventoryIdentityPart && len(a.Reason) <= maxInventoryReason
}

// Observe ingests one alert and returns the cluster it landed in
// (always non-nil, fields up to date as of `now`).
func (e *Engine) Observe(a Alert) *Cluster {
	e.mu.Lock()
	defer e.mu.Unlock()

	if a.At.IsZero() {
		a.At = e.nowFn()()
	}
	if e.inventory != nil && !alertWithinInventoryBounds(a) {
		e.inventoryRejected++
		e.overflowed++
		return e.observeOverflowLocked(a)
	}
	w := a.Weight
	if w <= 0 {
		w = e.DefaultWeight
		if w <= 0 {
			w = 1.0
		}
	}
	keyFn := e.KeyFunc
	if keyFn == nil {
		keyFn = defaultKey
	}
	key := keyFn(a)
	if e.inventory != nil && len(key) > maxInventoryClusterKey {
		e.inventoryRejected++
		e.overflowed++
		return e.observeOverflowLocked(a)
	}
	if key == overflowClusterKey {
		// Reserve the internal capacity summary key even when a custom key
		// function happens to return the same string.
		key = "\x00xhelix.alertdedupe.user:" + key
	}

	if e.inventoryErr != nil {
		e.overflowed++
		return e.observeOverflowLocked(a)
	}
	c, ok := e.clusters[key]
	if !ok {
		if e.uniqueKeys < ^uint64(0) {
			e.uniqueKeys++
		}
		maxClusters := e.maxClusters()
		// Opportunistically expire stale entries on insertion too. Without
		// this, a long-running process that receives alerts but whose UI never
		// calls Promote could retain every historical key indefinitely.
		e.dropStaleLocked(a.At)
		if e.inventoryErr != nil {
			e.overflowed++
			return e.observeOverflowLocked(a)
		}
		if len(e.clusters) >= maxClusters-1 {
			if e.overflowed < ^uint64(0) {
				e.overflowed++
			}
			return e.observeOverflowLocked(a)
		}
		c = &Cluster{
			Key:       key,
			RuleID:    a.RuleID,
			Exe:       a.Exe,
			ExeSHA:    a.ExeSHA,
			DstIP:     a.DstIP,
			DstPort:   a.DstPort,
			FirstSeen: a.At,
		}
		if e.inventory != nil {
			if err := e.adjustInventoryLocked(clusterEstimate(c), 1); err != nil {
				e.overflowed++
				return e.observeOverflowLocked(a)
			}
		}
		e.clusters[key] = c
	}

	// Build a candidate so reason retention is charged before it mutates the
	// live cluster. Score/count still advance if only the bounded reason sample
	// cannot be admitted.
	oldCost := clusterEstimate(c)
	candidate := *c
	candidate.Reasons = append([]string(nil), c.Reasons...)
	candidate.Score = decay(candidate.Score, candidate.LastSeen, a.At, e.halflife()) + w
	candidate.LastSeen = a.At
	candidate.Count++
	candidate.Severity = e.severityFor(candidate.Score)
	if a.Reason != "" {
		maxR := e.maxReasons()
		// Keep last-N — prepend, trim tail.
		candidate.Reasons = append([]string{a.Reason}, candidate.Reasons...)
		if len(candidate.Reasons) > maxR {
			candidate.Reasons = candidate.Reasons[:maxR]
		}
	}
	if e.inventory != nil {
		if err := e.adjustInventoryLocked(clusterEstimate(&candidate)-oldCost, 0); err != nil {
			candidate.Reasons = append([]string(nil), c.Reasons...)
		}
	}
	*c = candidate
	cp := *c
	return &cp
}

// StateStats returns a snapshot of the dedupe working set and capacity loss.
func (e *Engine) StateStats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return Stats{Clusters: len(e.clusters), MaxClusters: e.maxClusters(), NewKeyObservations: e.uniqueKeys, OverflowedObservations: e.overflowed, Degraded: e.overflowed > 0 || e.inventoryRejected > 0 || e.inventoryErr != nil, InventoryBlocked: e.inventoryErr != nil, InventoryRejected: e.inventoryRejected}
}

func (e *Engine) observeOverflowLocked(a Alert) *Cluster {
	c := e.clusters[overflowClusterKey]
	if c == nil {
		c = &Cluster{Key: overflowClusterKey, RuleID: "alertdedupe.capacity", Exe: "multiple", FirstSeen: a.At, LastSeen: a.At}
		e.clusters[overflowClusterKey] = c
	}
	c.Score = decay(c.Score, c.LastSeen, a.At, e.halflife())
	c.Count++
	c.LastSeen = a.At
	w := a.Weight
	if w <= 0 {
		w = e.DefaultWeight
	}
	if w <= 0 {
		w = 1
	}
	c.Score += w
	c.Severity = e.severityFor(c.Score)
	if len(c.Reasons) < e.maxReasons() {
		c.Reasons = append(c.Reasons, "alert cluster capacity reached; individual clusters omitted")
	}
	cp := *c
	return &cp
}

func (e *Engine) maxClusters() int {
	if e.MaxClusters > 0 && e.MaxClusters < defaultMaxClusters {
		return e.MaxClusters
	}
	return defaultMaxClusters
}

func (e *Engine) maxReasons() int {
	if e.inventory != nil && e.MaxReasons > maxInventoryReasons {
		return maxInventoryReasons
	}
	if e.MaxReasons > 0 {
		return e.MaxReasons
	}
	return 5
}

// Promote returns all clusters whose current decayed Score puts
// them at severity >= min. Clusters older than WindowDrop are
// dropped first.
func (e *Engine) Promote(now time.Time, min Severity) []Cluster {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.IsZero() {
		now = e.nowFn()()
	}
	e.dropStaleLocked(now)

	out := make([]Cluster, 0, len(e.clusters))
	for _, c := range e.clusters {
		dec := decay(c.Score, c.LastSeen, now, e.halflife())
		sev := e.severityFor(dec)
		if sev >= min {
			cp := *c
			cp.Score = dec
			cp.Severity = sev
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// Buckets returns clusters grouped by Severity. Useful for UI.
func (e *Engine) Buckets(now time.Time) map[Severity][]Cluster {
	out := map[Severity][]Cluster{}
	for _, c := range e.Promote(now, SeverityNone) {
		out[c.Severity] = append(out[c.Severity], c)
	}
	return out
}

// Reset clears all clusters. Mostly useful in tests.
func (e *Engine) Reset() {
	e.mu.Lock()
	if e.inventory != nil {
		var bytes int64
		var clusters int64
		for key, c := range e.clusters {
			if key == overflowClusterKey {
				continue // the summary slot remains reserved
			}
			bytes += clusterEstimate(c)
			clusters++
		}
		if err := e.adjustInventoryLocked(-bytes, -clusters); err != nil {
			e.mu.Unlock()
			return
		}
	}
	e.clusters = make(map[string]*Cluster, 128)
	e.uniqueKeys = 0
	e.overflowed = 0
	e.inventoryRejected = 0
	e.mu.Unlock()
}

// ── internals ──────────────────────────────────────────────────

func (e *Engine) halflife() time.Duration {
	if e.DecayHalfLife > 0 {
		return e.DecayHalfLife
	}
	return 5 * time.Minute
}

func (e *Engine) severityFor(score float64) Severity {
	sev := SeverityNone
	for _, t := range e.Thresholds {
		if score >= t.Score {
			sev = t.Severity
		}
	}
	return sev
}

func (e *Engine) dropStaleLocked(now time.Time) {
	w := e.WindowDrop
	if w <= 0 {
		w = time.Hour
	}
	for k, c := range e.clusters {
		if now.Sub(c.LastSeen) > w {
			if e.inventory != nil && k != overflowClusterKey {
				if err := e.adjustInventoryLocked(-clusterEstimate(c), -1); err != nil {
					e.inventoryErr = errors.New("alert dedupe stale-cluster release failed: " + err.Error())
					continue
				}
			}
			delete(e.clusters, k)
		}
	}
}

func (e *Engine) nowFn() func() time.Time {
	if e.now != nil {
		return e.now
	}
	return time.Now
}

// defaultKey: rule_id|exe_sha|dst_ip.
func defaultKey(a Alert) string {
	sha := a.ExeSHA
	if sha == "" {
		sha = a.Exe
	}
	return a.RuleID + "|" + sha + "|" + a.DstIP
}

// decay halves score every half-life. Pure-arithmetic
// implementation avoids math.Exp for stable cross-platform output.
func decay(score float64, lastSeen, now time.Time, halflife time.Duration) float64 {
	if score == 0 || lastSeen.IsZero() {
		return score
	}
	dt := now.Sub(lastSeen)
	if dt <= 0 || halflife <= 0 {
		return score
	}
	// Half-life formula: score * 0.5^(dt/halflife).
	// We approximate via successive halvings + linear remainder,
	// adequate for alert scoring.
	halves := dt / halflife
	remainder := dt - halves*halflife
	out := score
	for i := time.Duration(0); i < halves && out > 0; i++ {
		out *= 0.5
	}
	if remainder > 0 && halflife > 0 {
		out *= (1.0 - 0.5*float64(remainder)/float64(halflife))
	}
	if out < 0 {
		out = 0
	}
	return out
}
