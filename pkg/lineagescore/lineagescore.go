// Package lineagescore accumulates per-process-lineage evidence and emits
// a single incident Verdict when a lineage crosses a score threshold.
// Deterministic and single-goroutine by contract (called from the
// dispatch loop). No fleet, no ML — local chain scoring only.
//
// NOTE: distinct from pkg/verdict, which is the egress per-connection
// decision engine. This package scores process lineages for incident
// alerting.
package lineagescore

import (
	"container/list"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bounds (P2b-H). Chain keys are per request/session, so the state table now
// grows with traffic: it is swept and capped, and every eviction is counted.
const (
	defaultMaxStates = 20000
	maxEntriesPerKey = 512
	maxSteps         = 50
	sweepEvery       = 256
	// Eviction is BATCHED: nothing is evicted until the table is over
	// cap + cap/evictSlackDiv, then it is cut back to cap*evictLowNum/evictLowDen.
	evictSlackDiv = 10
	evictLowNum   = 9
	evictLowDen   = 10
	// Duplicate-signal suppression (same connect seen by two kernel hooks).
	dupWindow = 2 * time.Second
	maxDups   = 8192
	// Per-sensor fallback buckets (identity-less alerts): bounded set.
	maxSensorBuckets = 64
	sensorOverflow   = "s:_other"
	// A rule id contributes at most defaultRuleRepeatCap x its heaviest single
	// weight to ONE key's score: one weak rule repeated N times cannot alone
	// reach the threshold.
	defaultRuleRepeatCap = 3
	maxLinkedFrom        = 4
	defaultClockSkew     = 5 * time.Minute
	// Campaign level (anti-evasion): defaults, see CampaignOpts.
	defaultCampaignThreshold = 120
	defaultCampaignWindow    = 6 * time.Hour
	defaultCampaignChains    = 3
	defaultCampaignSharedMin = 2
	defaultCampaignRules     = 3
	defaultCampaignIPWeight  = 50
	maxCampaigns             = 4096
	maxCampaignEntries       = 512
)

// Context is the sanitised, bounded context an incident reports (the caller
// builds it from kernel-derived tags only; never raw attacker strings).
type Context struct {
	ChainID   string
	RootType  string
	Phase     string
	RequestID string
	Ingress   string // ip:port of the verified ingress connection, "" if none
	Session   string
}

func (c *Context) fill(o Context) {
	if c.ChainID == "" {
		c.ChainID = o.ChainID
	}
	if c.RootType == "" {
		c.RootType = o.RootType
	}
	if c.Phase == "" {
		c.Phase = o.Phase
	}
	if c.RequestID == "" {
		c.RequestID = o.RequestID
	}
	if c.Ingress == "" {
		c.Ingress = o.Ingress
	}
	if c.Session == "" {
		c.Session = o.Session
	}
}

// Signal is one piece of evidence for a process.
type Signal struct {
	PID    uint32
	RuleID string
	Weight int
	At     time.Time
	Reason string

	// P2b-H. Key (when non-empty) is the incident key from pkg/chainkey; the
	// engine buckets by it and LineageOf/PID are not consulted. KeyKind labels
	// it. Linked/Merged mirror chainkey.Result. Campaign is the campaign key
	// ("" = none). Sensor/Kind/PIDGen describe the step for the narrative.
	Key      string
	KeyKind  string
	Linked   bool
	Merged   bool
	Campaign string
	Sensor   string
	Kind     string
	PIDGen   string
	Ctx      Context
	// Conn is "dst_ip:dst_port" for a connect signal ("" = not a connect):
	// together with (key, rule, pid generation) it identifies ONE connect that
	// two kernel hooks may both have reported.
	Conn string
	// Inherited: the key came through an inherited dropped taint.
	Inherited bool
	// LinkedFrom: a writer chain this signal is related to by a dropped fact
	// while keeping its own key (read-only side reference).
	LinkedFrom string
	// Sensitive / PublicDst are pipeline-stamped booleans kept on the narrative
	// step ONLY (read-only per-chain combo evidence, chaincombo.go); they never
	// influence scoring. Sensitive: sensitive asset_class or touched secret_taint.
	// PublicDst: a connect whose dst_ip is a public unicast address.
	Sensitive bool
	PublicDst bool
}

// Contributor records one signal that fed a verdict.
type Contributor struct {
	RuleID string
	Weight int
	At     time.Time
	Reason string
}

// Step is one ordered narrative step of an incident (bounded, sanitised).
type Step struct {
	At     time.Time
	Sensor string
	Kind   string
	RuleID string
	Weight int
	PIDGen string
	// Sensitive / PublicDst: see Signal. Evidence for per-chain combos only.
	Sensitive bool `json:"Sensitive,omitempty"`
	PublicDst bool `json:"PublicDst,omitempty"`
}

// Verdict is emitted when a lineage (or, for Campaign, a campaign) crosses the
// threshold.
type Verdict struct {
	LineageRoot  uint32
	Score        int
	Tier         string
	Contributors []Contributor
	At           time.Time

	// P2b-H
	Key      string
	KeyKind  string
	Ctx      Context
	Steps    []Step // ordered by time, at most maxSteps (newest kept)
	Signals  int    // scored signals in the window
	PIDGens  int    // distinct process generations among the steps
	Campaign bool   // true: a campaign verdict (Members lists chain keys)
	Members  []string
	// LinkedFrom: writer chains related to this incident by a dropped fact whose
	// events kept this incident's own (precise) key. Side reference, not a merge.
	LinkedFrom []string
}

// CampaignOpts configures the second (anti-evasion) aggregation level.
// A campaign fires only when >= MinChains distinct chains EACH contributed a
// scored (weak-signal-or-higher) signal under one campaign key, >= MinRules
// distinct rule ids are present, and the sum over distinct rule ids (each at
// its max weight) reaches Threshold inside Window. Chains with no scored
// signal never contribute, so a shared NAT with benign chains cannot create
// a campaign.
//
// P2b-H review: MinChains counts distinct chains that have NOT already fired as
// their own incident (default 3); a campaign whose key is a shared dropped
// ORIGIN (orig:...) needs only MinChainsShared (default 2) because the shared
// kernel-verified writer is itself the link. An IP campaign (ip:...) carries
// NAT / office / CDN false-merge risk, so it additionally needs one member
// signal of weight >= IPMinWeight (default 50). Session (ses:...) and orig
// campaigns have no IP-sharing risk.
type CampaignOpts struct {
	Threshold       int
	Window          time.Duration
	MinChains       int
	MinChainsShared int
	MinRules        int
	IPMinWeight     int
}

// Opts configures the engine.
type Opts struct {
	Threshold int
	Window    time.Duration
	Cooldown  time.Duration
	LineageOf func(pid uint32) uint32
	Campaign  CampaignOpts

	// MaxStates caps live states (default 20000).
	MaxStates int
	// RuleRepeatCap: a rule id's contribution to one key is at most
	// RuleRepeatCap x its heaviest single weight (default 3).
	RuleRepeatCap int
	// SensorThreshold is the (higher) threshold of the per-sensor fallback
	// buckets (default 2 x Threshold): they merge unrelated identity-less
	// alerts, so they need more evidence.
	SensorThreshold int
	// Now enables the clock-skew guard: signal times are clamped to
	// [Now-Window, Now+ClockSkew] and clamped signals are counted. nil = no
	// clamping (deterministic replay / tests).
	Now       func() time.Time
	ClockSkew time.Duration
}

type entry struct {
	rid    string
	weight int
	at     time.Time
	reason string
	sensor string
	kind   string
	pidgen string
	// read-only combo inputs (never scored)
	sensitive bool
	publicDst bool
}

type lineageState struct {
	key        string
	el         *list.Element
	protected  bool
	linkedFrom []string
	entries    []entry
	firedAt    time.Time
	firedTier  string
	hasFired   bool
	kind       string
	ctx        Context
	campaign   string
	lastAt     time.Time
	combos     map[string]struct{} // combo ids already counted for this state (in memory only)
}

type campEntry struct {
	chain  string
	rid    string
	weight int
	at     time.Time
}

type campState struct {
	entries   []campEntry
	firedAt   time.Time
	hasFired  bool
	firedTier string
	lastAt    time.Time
}

// Stats are the engine's honest counters (all since process start).
//
// EventsScored counts SIGNALS fed to Observe with weight > 0 (alerts of
// incident/weak_signal category that reached the scorer), NOT raw events.
// FallbackShare = events scored under a fallback key / EventsScored: the
// fraction of scored signals that could not be chain-keyed.
type Stats struct {
	EventsScored       uint64            `json:"events_scored_total"`
	EventsByKeyKind    map[string]uint64 `json:"events_by_key_kind"`
	IncidentsByKeyKind map[string]uint64 `json:"incidents_by_key_kind"`
	FallbackScored     uint64            `json:"fallback_scored"`
	FallbackShare      float64           `json:"fallback_share"`
	MergesViaDropped   uint64            `json:"merges_via_dropped_link"`
	Campaigns          uint64            `json:"campaigns"`
	SplitRiskCampaigns int               `json:"split_risk_campaigns"`
	SplitRiskChains    int               `json:"split_risk_chains"`
	StatesLive         int               `json:"states_live"`
	StatesEvicted      uint64            `json:"states_evicted"`
	EntriesEvicted     uint64            `json:"entries_evicted"`
	CampaignsLive      int               `json:"campaigns_live"`
	// CampaignsRefused: a new campaign key was REFUSED because the campaign
	// table is full of live campaigns (never silently evicted).
	CampaignsRefused uint64 `json:"campaigns_refused"`
	Unkeyed          uint64 `json:"unkeyed_singletons"`

	// P2b-H review
	StatesEvictedInWindow      uint64 `json:"states_evicted_in_window"`
	FiredStatesEvicted         uint64 `json:"fired_states_evicted"`
	SignalsClamped             uint64 `json:"signals_clamped"`
	DuplicateSignalsSuppressed uint64 `json:"duplicate_signals_suppressed"`
	SensorBuckets              int    `json:"sensor_buckets"`
	SensorBucketSignals        uint64 `json:"sensor_bucket_signals"`
	SensorBucketOverflow       uint64 `json:"sensor_bucket_overflow"`
	CampaignsEmitFailed        uint64 `json:"campaigns_emit_failed"`
	LinkedFromSideRefs         uint64 `json:"linked_from_side_refs"`
	CampaignsDiversityRefused  uint64 `json:"campaigns_below_chain_diversity"`
	// ChainCombos: chain_combos_detected{name}: how many chain states first
	// showed each per-chain combo (observed order, evidence only, in memory,
	// since process start). Not an alert count and not a score input.
	ChainCombos map[string]uint64 `json:"chain_combos_detected,omitempty"`
}

// tierRank orders tiers for escalation comparison.
func tierRank(t string) int {
	switch t {
	case "watch":
		return 1
	case "high":
		return 2
	case "critical":
		return 3
	}
	return 0
}

func tierHigher(a, b string) bool { return tierRank(a) > tierRank(b) }

// Engine is the per-lineage score accumulator.
//
// The bus router calls Observe from multiple goroutines (alert.Bus.Send
// is multi-goroutine), so Observe and Reset take mu. The scoring logic
// itself remains deterministic given a fixed signal order.
type Engine struct {
	mu        sync.Mutex
	opts      Opts
	states    map[string]*lineageState
	campaigns map[string]*campState
	maxAt     time.Time
	observed  uint64
	unkeyedN  uint64
	st        Stats

	// LRU lists (front = most recently touched). lruLow holds ordinary states,
	// lruHigh holds PROTECTED ones (already fired, or score >= half the
	// threshold): eviction takes from lruLow first, so a real chain's state is
	// not laundered out by a burst of cheap keys.
	lruLow, lruHigh *list.List
	campMembers     map[string]map[string]struct{} // campaign key -> chain keys with a state
	nSensor         int
	dups            map[dupKey]time.Time
}

type dupKey struct{ key, rid, pidgen, conn string }

// New constructs an Engine with safe defaults.
func New(o Opts) *Engine {
	if o.Threshold <= 0 {
		o.Threshold = 80
	}
	if o.Window <= 0 {
		o.Window = time.Hour
	}
	if o.Cooldown <= 0 {
		o.Cooldown = o.Window
	}
	if o.LineageOf == nil {
		o.LineageOf = func(p uint32) uint32 { return p }
	}
	if o.Campaign.Threshold <= 0 {
		o.Campaign.Threshold = defaultCampaignThreshold
	}
	if o.Campaign.Window <= 0 {
		o.Campaign.Window = defaultCampaignWindow
	}
	if o.Campaign.MinChains <= 0 {
		o.Campaign.MinChains = defaultCampaignChains
	}
	if o.Campaign.MinChainsShared <= 0 {
		o.Campaign.MinChainsShared = defaultCampaignSharedMin
	}
	if o.Campaign.IPMinWeight <= 0 {
		o.Campaign.IPMinWeight = defaultCampaignIPWeight
	}
	if o.MaxStates <= 0 {
		o.MaxStates = defaultMaxStates
	}
	if o.RuleRepeatCap <= 0 {
		o.RuleRepeatCap = defaultRuleRepeatCap
	}
	if o.SensorThreshold <= 0 {
		o.SensorThreshold = 2 * o.Threshold
	}
	if o.ClockSkew <= 0 {
		o.ClockSkew = defaultClockSkew
	}
	if o.Campaign.MinRules <= 0 {
		o.Campaign.MinRules = defaultCampaignRules
	}
	return &Engine{opts: o, states: map[string]*lineageState{}, campaigns: map[string]*campState{},
		lruLow: list.New(), lruHigh: list.New(), campMembers: map[string]map[string]struct{}{}, dups: map[dupKey]time.Time{},
		st: Stats{EventsByKeyKind: map[string]uint64{}, IncidentsByKeyKind: map[string]uint64{}}}
}

// Observe records a signal and returns a non-nil Verdict if this signal
// caused the lineage to cross the threshold (once per cooldown window).
// Zero/negative-weight signals (facts) are ignored. Campaign verdicts are not
// returned here; use ObserveBoth.
func (e *Engine) Observe(s Signal) *Verdict {
	v, _ := e.ObserveBoth(s)
	return v
}

// clampTime applies the clock-skew guard (only when Opts.Now is set): a signal
// time outside [now-Window, now+ClockSkew] is pulled into it and counted, so a
// future/attacker-chosen sensor timestamp cannot push maxAt forward and expire
// every state.
func (e *Engine) clampTime(at time.Time) time.Time {
	if e.opts.Now == nil {
		return at
	}
	now := e.opts.Now()
	lo, hi := now.Add(-e.opts.Window), now.Add(e.opts.ClockSkew)
	if at.Before(lo) {
		e.st.SignalsClamped++
		return lo
	}
	if at.After(hi) {
		e.st.SignalsClamped++
		return hi
	}
	return at
}

// ObserveBoth is Observe plus the campaign level: the second result is a
// non-nil campaign Verdict when this signal made a campaign cross its
// (higher) threshold. A single signal can produce both.
func (e *Engine) ObserveBoth(s Signal) (chain *Verdict, camp *Verdict) {
	if s.Weight <= 0 {
		return nil, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s.At = e.clampTime(s.At)
	key, kind := s.Key, s.KeyKind
	if key == "" {
		if s.KeyKind == "unkeyed" {
			// No usable identity at all (not even a sensor): a singleton, never
			// merged with anything.
			e.unkeyedN++
			key = "u:" + strconv.FormatUint(e.unkeyedN, 10)
			e.st.Unkeyed++
		} else {
			key = "p:" + strconv.FormatUint(uint64(e.opts.LineageOf(s.PID)), 10)
			if kind == "" {
				kind = "legacy_lineage"
			}
		}
	}
	if kind == "fallback_sensor" {
		key = e.sensorBucketKeyLocked(key)
	}
	// Duplicate suppression: one TCP connect is reported by both the
	// sys_enter_connect tracepoint and the tcp_connect kprobe; both reach the
	// scorer. The same (key, rule, process generation, dst) within dupWindow is
	// ONE signal. A different dst/port or a later connect is a different one.
	if s.Conn != "" && e.isDuplicateLocked(dupKey{key, s.RuleID, s.PIDGen, s.Conn}, s.At) {
		e.st.DuplicateSignalsSuppressed++
		return nil, nil
	}
	e.observed++
	if s.At.After(e.maxAt) {
		e.maxAt = s.At
	}
	e.st.EventsScored++
	e.st.EventsByKeyKind[kind]++
	if isFallbackKind(kind) {
		e.st.FallbackScored++
	}
	if kind == "fallback_sensor" {
		e.st.SensorBucketSignals++
	}
	if s.Merged {
		e.st.MergesViaDropped++
	}
	if e.observed%sweepEvery == 0 {
		e.expireLocked()
	}

	st := e.states[key]
	if st == nil {
		e.makeRoomLocked()
		st = &lineageState{key: key, kind: kind, ctx: s.Ctx}
		e.states[key] = st
		if strings.HasPrefix(key, "s:") {
			e.nSensor++
		}
	}
	st.lastAt = s.At
	st.ctx.fill(s.Ctx)
	if st.campaign == "" && s.Campaign != "" {
		st.campaign = s.Campaign
		m := e.campMembers[s.Campaign]
		if m == nil {
			m = map[string]struct{}{}
			e.campMembers[s.Campaign] = m
		}
		m[key] = struct{}{}
	}
	if s.LinkedFrom != "" {
		e.st.LinkedFromSideRefs++
		st.addLinkedFrom(s.LinkedFrom)
	}
	window := e.opts.Window
	cutoff := s.At.Add(-window)
	kept := st.entries[:0]
	for _, en := range st.entries {
		if en.at.After(cutoff) {
			kept = append(kept, en)
		}
	}
	st.entries = append(kept, entry{rid: s.RuleID, weight: s.Weight, at: s.At, reason: s.Reason,
		sensor: s.Sensor, kind: s.Kind, pidgen: s.PIDGen, sensitive: s.Sensitive, publicDst: s.PublicDst})
	e.countCombosLocked(st, s.RuleID, s.Kind)
	if len(st.entries) > maxEntriesPerKey {
		drop := len(st.entries) - maxEntriesPerKey
		st.entries = append(st.entries[:0], st.entries[drop:]...)
		e.st.EntriesEvicted += uint64(drop)
	}

	if s.Campaign != "" {
		camp = e.observeCampaignLocked(key, s)
	}

	score := e.scoreOf(st.entries)
	e.touchLocked(st, score)
	threshold := e.opts.Threshold
	if kind == "fallback_sensor" {
		threshold = e.opts.SensorThreshold
	}
	if score < threshold {
		return nil, camp
	}

	// Suppress within the cooldown window only when the tier has NOT
	// risen above the last fired tier. A tier escalation (e.g.
	// high->critical) re-emits even within cooldown so incident response
	// sees the worse verdict instead of the first crossing masking it.
	newTier := Tier(score)
	if st.hasFired && s.At.Sub(st.firedAt) < e.opts.Cooldown && !tierHigher(newTier, st.firedTier) {
		return nil, camp
	}

	contribs := make([]Contributor, 0, len(st.entries))
	for _, en := range st.entries {
		contribs = append(contribs, Contributor{RuleID: en.rid, Weight: en.weight, At: en.at, Reason: en.reason})
	}
	sort.SliceStable(contribs, func(i, j int) bool { return contribs[i].At.Before(contribs[j].At) })
	steps, gens := stepsOf(st.entries)
	st.hasFired = true
	st.firedAt = s.At
	st.firedTier = newTier
	e.touchLocked(st, score)
	e.st.IncidentsByKeyKind[st.kind]++
	root := uint32(0)
	if key != "" && key[0] == 'p' {
		if n, err := strconv.ParseUint(key[2:], 10, 32); err == nil {
			root = uint32(n)
		}
	}
	ctx := st.ctx
	return &Verdict{LineageRoot: root, Score: score, Tier: newTier, Contributors: contribs, At: s.At,
		Key: key, KeyKind: st.kind, Ctx: ctx, Steps: steps, Signals: len(st.entries), PIDGens: gens,
		LinkedFrom: append([]string(nil), st.linkedFrom...)}, camp
}

func (st *lineageState) addLinkedFrom(c string) {
	for _, x := range st.linkedFrom {
		if x == c {
			return
		}
	}
	if len(st.linkedFrom) < maxLinkedFrom {
		st.linkedFrom = append(st.linkedFrom, c)
	}
}

// scoreOf sums the entries with the per-rule repeat cap: a rule id contributes
// at most RuleRepeatCap x its heaviest single weight.
func (e *Engine) scoreOf(entries []entry) int {
	type agg struct{ sum, max int }
	var small [8]struct {
		rid string
		agg
	}
	rs := small[:0]
	for _, en := range entries {
		found := false
		for i := range rs {
			if rs[i].rid == en.rid {
				rs[i].sum += en.weight
				if en.weight > rs[i].max {
					rs[i].max = en.weight
				}
				found = true
				break
			}
		}
		if !found {
			rs = append(rs, struct {
				rid string
				agg
			}{en.rid, agg{en.weight, en.weight}})
		}
	}
	total := 0
	for _, r := range rs {
		c := r.sum
		if lim := r.max * e.opts.RuleRepeatCap; c > lim {
			c = lim
		}
		total += c
	}
	return total
}

// isDuplicateLocked records k at t and reports whether an identical signal was
// seen within dupWindow. The map is bounded.
func (e *Engine) isDuplicateLocked(k dupKey, t time.Time) bool {
	if prev, ok := e.dups[k]; ok {
		d := t.Sub(prev)
		if d < 0 {
			d = -d
		}
		if d < dupWindow {
			return true
		}
	}
	if len(e.dups) >= maxDups {
		for dk, dt := range e.dups {
			if t.Sub(dt) > dupWindow || dt.Sub(t) > dupWindow {
				delete(e.dups, dk)
			}
		}
		if len(e.dups) >= maxDups {
			e.dups = map[dupKey]time.Time{}
		}
	}
	e.dups[k] = t
	return false
}

// sensorBucketKeyLocked bounds the number of distinct per-sensor buckets.
func (e *Engine) sensorBucketKeyLocked(key string) string {
	if _, ok := e.states[key]; ok || e.nSensor < maxSensorBuckets {
		return key
	}
	e.st.SensorBucketOverflow++
	return sensorOverflow
}

func isFallbackKind(k string) bool {
	switch k {
	case "fallback_tree", "fallback_pid", "fallback_cgroup", "fallback_sensor", "unkeyed", "legacy_lineage":
		return true
	}
	return false
}

// touchLocked moves st to the front of the LRU list matching its protection
// class (fired, or score >= half the threshold, is protected).
func (e *Engine) touchLocked(st *lineageState, score int) {
	prot := st.hasFired || score*2 >= e.opts.Threshold
	if st.el != nil && st.protected == prot {
		if prot {
			e.lruHigh.MoveToFront(st.el)
		} else {
			e.lruLow.MoveToFront(st.el)
		}
		return
	}
	if st.el != nil {
		if st.protected {
			e.lruHigh.Remove(st.el)
		} else {
			e.lruLow.Remove(st.el)
		}
	}
	st.protected = prot
	if prot {
		st.el = e.lruHigh.PushFront(st)
	} else {
		st.el = e.lruLow.PushFront(st)
	}
}

func (e *Engine) deleteStateLocked(st *lineageState) {
	if st.el != nil {
		if st.protected {
			e.lruHigh.Remove(st.el)
		} else {
			e.lruLow.Remove(st.el)
		}
		st.el = nil
	}
	delete(e.states, st.key)
	if strings.HasPrefix(st.key, "s:") && e.nSensor > 0 {
		e.nSensor--
	}
	if st.campaign != "" {
		if m := e.campMembers[st.campaign]; m != nil {
			delete(m, st.key)
			if len(m) == 0 {
				delete(e.campMembers, st.campaign)
			}
		}
	}
}

// makeRoomLocked is called before a NEW state is added. Eviction is batched: it
// runs only when the table is over cap + 10%, then cuts it to 90% of cap by
// popping the least-recently-touched UNPROTECTED states first (O(evicted), no
// scan, no sort). Protected states (fired / high score) go last.
func (e *Engine) makeRoomLocked() {
	max := e.opts.MaxStates
	if len(e.states) < max+max/evictSlackDiv {
		return
	}
	target := max * evictLowNum / evictLowDen
	cut := e.maxAt.Add(-e.opts.Window)
	for len(e.states) > target {
		el := e.lruLow.Back()
		if el == nil {
			el = e.lruHigh.Back()
		}
		if el == nil {
			return
		}
		st := el.Value.(*lineageState)
		e.st.StatesEvicted++
		if st.lastAt.After(cut) {
			e.st.StatesEvictedInWindow++ // real in-window evidence lost to the cap
		}
		if st.hasFired {
			e.st.FiredStatesEvicted++
		}
		e.deleteStateLocked(st)
	}
}

// expireLocked drops states with no signal inside the window (relative to the
// newest signal time seen) from the cold end of both LRU lists, and sweeps the
// (small) campaign table. Cost is O(expired), not O(states).
func (e *Engine) expireLocked() {
	cut := e.maxAt.Add(-e.opts.Window)
	for _, l := range []*list.List{e.lruLow, e.lruHigh} {
		for el := l.Back(); el != nil; el = l.Back() {
			st := el.Value.(*lineageState)
			if st.lastAt.After(cut) {
				break
			}
			e.deleteStateLocked(st)
		}
	}
	e.expireCampaignsLocked()
}

func (e *Engine) expireCampaignsLocked() {
	ccut := e.maxAt.Add(-e.opts.Campaign.Window)
	for k, cs := range e.campaigns {
		if !cs.lastAt.After(ccut) {
			delete(e.campaigns, k)
		}
	}
}

// stepsOf returns the time-ordered, bounded narrative of the entries.
func stepsOf(es []entry) ([]Step, int) {
	cp := make([]entry, len(es))
	copy(cp, es)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].at.Before(cp[j].at) })
	if len(cp) > maxSteps {
		cp = cp[len(cp)-maxSteps:]
	}
	gens := map[string]struct{}{}
	out := make([]Step, 0, len(cp))
	for _, en := range cp {
		out = append(out, Step{At: en.at, Sensor: en.sensor, Kind: en.kind, RuleID: en.rid, Weight: en.weight, PIDGen: en.pidgen, Sensitive: en.sensitive, PublicDst: en.publicDst})
		if en.pidgen != "" {
			gens[en.pidgen] = struct{}{}
		}
	}
	return out, len(gens)
}

// campKind is the campaign key's namespace ("ip", "ses", "orig").
func campKind(k string) string {
	if i := strings.IndexByte(k, ':'); i > 0 {
		return k[:i]
	}
	return ""
}

// observeCampaignLocked records the signal under its campaign key and returns
// a campaign Verdict when the campaign criteria are met. Caller holds e.mu.
func (e *Engine) observeCampaignLocked(chainKey string, s Signal) *Verdict {
	cs := e.campaigns[s.Campaign]
	if cs == nil {
		if len(e.campaigns) >= maxCampaigns {
			e.expireCampaignsLocked()
			if len(e.campaigns) >= maxCampaigns {
				// Refuse to grow further (never evict a live campaign silently).
				e.st.CampaignsRefused++
				return nil
			}
		}
		cs = &campState{}
		e.campaigns[s.Campaign] = cs
	}
	cs.lastAt = s.At
	cutoff := s.At.Add(-e.opts.Campaign.Window)
	kept := cs.entries[:0]
	for _, ce := range cs.entries {
		if ce.at.After(cutoff) {
			kept = append(kept, ce)
		}
	}
	cs.entries = append(kept, campEntry{chain: chainKey, rid: s.RuleID, weight: s.Weight, at: s.At})
	if len(cs.entries) > maxCampaignEntries {
		drop := len(cs.entries) - maxCampaignEntries
		cs.entries = append(cs.entries[:0], cs.entries[drop:]...)
		e.st.EntriesEvicted += uint64(drop)
	}
	chains := map[string]struct{}{}  // all member chains (reported)
	diverse := map[string]struct{}{} // chains that have NOT fired as their own incident
	maxByRule := map[string]int{}
	heaviest := 0
	for _, ce := range cs.entries {
		chains[ce.chain] = struct{}{}
		if st := e.states[ce.chain]; st == nil || !st.hasFired {
			diverse[ce.chain] = struct{}{}
		}
		if ce.weight > maxByRule[ce.rid] {
			maxByRule[ce.rid] = ce.weight
		}
		if ce.weight > heaviest {
			heaviest = ce.weight
		}
	}
	score := 0
	for _, w := range maxByRule {
		score += w
	}
	o := e.opts.Campaign
	kind := campKind(s.Campaign)
	minChains := o.MinChains
	if kind == "orig" {
		minChains = o.MinChainsShared
	}
	if len(maxByRule) < o.MinRules || score < o.Threshold {
		return nil
	}
	if len(diverse) < minChains {
		e.st.CampaignsDiversityRefused++
		return nil
	}
	if kind == "ip" && heaviest < o.IPMinWeight {
		return nil // shared NAT / office / CDN edge: needs one heavy member signal
	}
	tier := Tier(score)
	if cs.hasFired && s.At.Sub(cs.firedAt) < o.Window && !tierHigher(tier, cs.firedTier) {
		return nil
	}
	cs.hasFired, cs.firedAt, cs.firedTier = true, s.At, tier
	e.st.Campaigns++
	e.st.IncidentsByKeyKind["campaign"]++
	members := make([]string, 0, len(chains))
	for c := range chains {
		members = append(members, c)
	}
	sort.Strings(members)
	contribs := make([]Contributor, 0, len(cs.entries))
	for _, ce := range cs.entries {
		contribs = append(contribs, Contributor{RuleID: ce.rid, Weight: ce.weight, At: ce.at, Reason: "chain " + ce.chain})
	}
	return &Verdict{Score: score, Tier: tier, Contributors: contribs, At: s.At, Key: s.Campaign, KeyKind: "campaign",
		Campaign: true, Members: members, Signals: len(cs.entries)}
}

// RearmCampaign is called when a campaign verdict could NOT be emitted (queue
// full, bus sealed): the campaign's fired flag is cleared so the next
// qualifying signal re-emits it, instead of the verdict being lost for the
// whole campaign window. Counted in campaigns_emit_failed.
func (e *Engine) RearmCampaign(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.st.CampaignsEmitFailed++
	if cs := e.campaigns[key]; cs != nil {
		cs.hasFired = false
		cs.firedTier = ""
	}
}

// Stats returns a snapshot of the counters. SplitRisk* indicate campaigns
// where >= 2 distinct chains each hold scored signal below the per-chain
// threshold: the shape of an attack split to stay under it. It is a
// possibility indicator, not a detection claim.
//
// Cost: counters are copied under the lock; the split-risk figure walks only
// the states that carry a campaign key (never all states x entries).
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.st
	out.EventsByKeyKind = make(map[string]uint64, len(e.st.EventsByKeyKind))
	for k, v := range e.st.EventsByKeyKind {
		out.EventsByKeyKind[k] = v
	}
	if len(e.st.ChainCombos) > 0 {
		out.ChainCombos = make(map[string]uint64, len(e.st.ChainCombos))
		for k, v := range e.st.ChainCombos {
			out.ChainCombos[k] = v
		}
	}
	out.IncidentsByKeyKind = make(map[string]uint64, len(e.st.IncidentsByKeyKind))
	for k, v := range e.st.IncidentsByKeyKind {
		out.IncidentsByKeyKind[k] = v
	}
	if out.EventsScored > 0 {
		out.FallbackShare = float64(out.FallbackScored) / float64(out.EventsScored)
	}
	out.StatesLive = len(e.states)
	out.CampaignsLive = len(e.campaigns)
	out.SensorBuckets = e.nSensor
	cut := e.maxAt.Add(-e.opts.Window)
	for _, members := range e.campMembers {
		n := 0
		for k := range members {
			if st := e.states[k]; st != nil && !st.hasFired && st.lastAt.After(cut) {
				n++
			}
		}
		if n >= 2 {
			out.SplitRiskCampaigns++
			out.SplitRiskChains += n
		}
	}
	return out
}

// Reset clears all state.
func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.states = map[string]*lineageState{}
	e.campaigns = map[string]*campState{}
	e.lruLow, e.lruHigh = list.New(), list.New()
	e.campMembers = map[string]map[string]struct{}{}
	e.dups = map[dupKey]time.Time{}
	e.nSensor = 0
}

// Narrative is the in-memory view of one scored key for `incident show`.
type Narrative struct {
	Key        string
	KeyKind    string
	Ctx        Context
	Score      int
	Tier       string
	Fired      bool
	Steps      []Step
	PIDGens    int
	LinkedFrom []string
	// Combos: per-chain observed-order patterns over Steps (read-only evidence,
	// in memory only; chaincombo.go). Evidence indexes refer to the FULL ordered
	// step list; StepOffset is how many oldest steps a display limit cut off.
	Combos     []Combo `json:"Combos,omitempty"`
	StepOffset int     `json:"StepOffset,omitempty"`
}

// Narrative returns the bounded ordered steps (scored signals still inside the
// window) for key, or false if the engine holds no live state for it.
func (e *Engine) Narrative(key string) (Narrative, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.states[key]
	if st == nil {
		return Narrative{}, false
	}
	cut := e.maxAt.Add(-e.opts.Window)
	live := make([]entry, 0, len(st.entries))
	for _, en := range st.entries {
		if en.at.After(cut) {
			live = append(live, en)
		}
	}
	score := e.scoreOf(live)
	steps, gens := stepsOf(live)
	return Narrative{Key: key, KeyKind: st.kind, Ctx: st.ctx, Score: score, Tier: Tier(score), Fired: st.hasFired, Steps: steps, PIDGens: gens,
		LinkedFrom: append([]string(nil), st.linkedFrom...), Combos: ChainCombos(st.kind, steps)}, true
}

// countCombosLocked updates chain_combos_detected when the new signal could have
// completed a combo. Read-only: it never touches scores, verdicts or state used
// by them.
func (e *Engine) countCombosLocked(st *lineageState, rule, kind string) {
	if !ComboKeyKindOK(st.kind) || !comboRelevant(rule, kind) {
		return
	}
	steps, _ := stepsOf(st.entries)
	for _, c := range ChainCombos(st.kind, steps) {
		if _, ok := st.combos[c.ID]; ok {
			continue
		}
		if st.combos == nil {
			st.combos = map[string]struct{}{}
		}
		st.combos[c.ID] = struct{}{}
		if e.st.ChainCombos == nil {
			e.st.ChainCombos = map[string]uint64{}
		}
		e.st.ChainCombos[c.ID]++
	}
}
