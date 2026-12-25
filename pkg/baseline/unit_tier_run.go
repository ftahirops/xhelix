package baseline

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

// CriticalItemIncidents is the learning-incident hook (Scorer).
type CriticalItemIncidents interface {
	RestrictCriticalItem(unit, evidenceID string, observedFrom time.Time) (LearningIncident, error)
	// IncidentState is read to find reviewed releases of the incidents
	// that hold sticky CRITICAL items.
	IncidentState() (IncidentState, error)
}

// TierRunner periodically tiers all unit profiles and records first sight /
// tier changes in the hash-chained item log. On the first CRITICAL of an
// item it opens the unit's learning incident and raises one alert.
//
// Side effects are limited to: the item log, the learning-incident store
// (which only restricts learning) and the alert bus. Tiering never changes
// a policy, an allowlist or enforcement.
type TierRunner struct {
	Dir       string // unit-learning store
	Days      int
	Env       *TierEnv // Sticky is set by the runner
	Log       *tier.ItemLog
	LogErr    error // the log could not be opened (tampered/unreadable): fail closed
	Incidents CriticalItemIncidents
	Emit      func(model.Alert)
	// MaxRecordsPerRun bounds one run's log appends (non-CRITICAL changes
	// beyond it are picked up by the next run). Default 20000.
	MaxRecordsPerRun int

	mu      sync.Mutex
	last    TierRunStats
	counts  map[string]map[string]int // unit\x00sha -> tier -> n
	alerted alertLRU                  // CRITICAL alerted but not (yet) logged, e.g. incident open failed
}

// alertLRU is a bounded LRU of alerted item keys (evicts the oldest at cap).
type alertLRU struct {
	ll *list.List
	m  map[string]*list.Element
}

func (a *alertLRU) has(k string) bool {
	if e, ok := a.m[k]; ok {
		a.ll.MoveToFront(e)
		return true
	}
	return false
}

func (a *alertLRU) add(k string) {
	if a.m == nil {
		a.ll, a.m = list.New(), map[string]*list.Element{}
	}
	if e, ok := a.m[k]; ok {
		a.ll.MoveToFront(e)
		return
	}
	a.m[k] = a.ll.PushFront(k)
	for a.ll.Len() > tierMaxAlerted {
		old := a.ll.Back()
		a.ll.Remove(old)
		delete(a.m, old.Value.(string))
	}
}

func (a *alertLRU) remove(k string) {
	if e, ok := a.m[k]; ok {
		a.ll.Remove(e)
		delete(a.m, k)
	}
}

// TierRunStats summarises one run.
type TierRunStats struct {
	At             time.Time      `json:"at"`
	DurationMS     int64          `json:"duration_ms"`
	Units          int            `json:"units"`
	Profiles       int            `json:"profiles"`
	Items          int            `json:"items"`
	Counts         map[string]int `json:"counts,omitempty"`
	Records        int            `json:"records_appended"`
	Deferred       int            `json:"records_deferred,omitempty"`
	NewCritical    int            `json:"new_critical,omitempty"`
	Released       int            `json:"critical_released,omitempty"`
	Alerts         int            `json:"alerts,omitempty"`
	IncidentErrors int            `json:"incident_errors,omitempty"`
	UnitsDeferred  []string       `json:"units_deferred,omitempty"`
	HistoryErrors  []string       `json:"history_errors,omitempty"`
	Errors         []string       `json:"errors,omitempty"`
}

const tierMaxAlerted = 65536

// CriticalItemEvidenceID is the incident evidence ID of a CRITICAL item:
// keyed by (unit, reason class), not by item, so a flood of distinct
// CRITICAL items collapses into a bounded set of evidence IDs (the reason
// vocabulary is fixed). RestrictCriticalItem binds it to the release epoch.
func CriticalItemEvidenceID(unit, reasonClass string) string {
	h := sha256.Sum256([]byte("xhelix.l3.critical-item.v2\x00" + unit + "\x00" + reasonClass))
	return "critical-item:" + hex.EncodeToString(h[:])
}

// CriticalReasonClass is the item's reason class: its lexicographically
// first CRITICAL reason signal (sticky carry-over excluded).
func CriticalReasonClass(it *TieredItem) string {
	class := ""
	for _, rs := range it.Reasons {
		if rs.Effect == tier.EffectCritical && rs.Signal != "sticky_critical" && (class == "" || rs.Signal < class) {
			class = rs.Signal
		}
	}
	if class == "" {
		return "unclassified"
	}
	return class
}

// Sticky reports items logged CRITICAL.
func (r *TierRunner) Sticky(unit, sha, key string) (uint64, bool) {
	if r == nil || r.Log == nil {
		return 0, false
	}
	st, ok := r.Log.State(unit, sha, key)
	if !ok || st.CriticalSeq == 0 {
		return 0, false
	}
	return st.CriticalSeq, true
}

// Last returns the last run's stats.
func (r *TierRunner) Last() TierRunStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// Counts returns the last run's tier counts for (unit, sha).
func (r *TierRunner) Counts(unit, sha string) map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	src := r.counts[unit+"\x00"+sha]
	if src == nil {
		return nil
	}
	out := make(map[string]int, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

type pendingRecord struct {
	rec  tier.Record
	item *TieredItem
}

// Run performs one tier pass at now.
func (r *TierRunner) Run(now time.Time) TierRunStats {
	start := time.Now()
	st := TierRunStats{At: now.UTC(), Counts: map[string]int{}}
	env := TierEnv{}
	if r.Env != nil {
		env = *r.Env
	}
	env.Sticky = r.Sticky
	maxRecords := r.MaxRecordsPerRun
	if maxRecords <= 0 {
		maxRecords = 20000
	}
	if r.LogErr != nil {
		st.Errors = append(st.Errors, "item log unavailable (fail closed: no records appended): "+r.LogErr.Error())
	}
	counts := map[string]map[string]int{}
	budget := maxRecords
	r.releaseReviewed(now, &st)
	errs, deferred, err := TierUnits(TierUnitsOptions{Dir: r.Dir, Now: now, Days: r.Days, Env: &env}, func(unit string, profiles []*ProfileDossier) {
		st.Units++
		var crit, rest []pendingRecord
		for _, p := range profiles {
			st.Profiles++
			counts[unit+"\x00"+p.Readiness.SHA256] = p.Readiness.TierCounts
			for _, it := range p.Items {
				st.Items++
				st.Counts[it.Tier.String()]++
				pr, changed := r.change(it)
				if !changed {
					continue
				}
				if it.Tier == tier.Critical {
					crit = append(crit, pr)
				} else {
					rest = append(rest, pr)
				}
			}
		}
		var out []tier.Record
		for _, pr := range crit {
			if pr.rec.PrevTier == tier.Critical {
				out = append(out, pr.rec)
				continue
			}
			st.NewCritical++
			if r.Incidents == nil {
				st.IncidentErrors++
				st.Errors = appendBoundedErr(st.Errors, "CRITICAL "+unit+" "+pr.item.Key+": learning incident control unavailable")
			} else if inc, err := r.Incidents.RestrictCriticalItem(unit, CriticalItemEvidenceID(unit, CriticalReasonClass(pr.item)), firstNonZero(pr.item.FirstSeen, now)); err != nil {
				st.IncidentErrors++
				st.Errors = appendBoundedErr(st.Errors, "CRITICAL "+unit+" "+pr.item.Key+": open learning incident: "+err.Error())
			} else {
				pr.rec.IncidentID = inc.ID
			}
			if r.alertOnce(pr.item, pr.rec.IncidentID) {
				st.Alerts++
			}
			if pr.rec.IncidentID != "" {
				// Logged only once the incident exists, so a failed open is
				// retried on the next run (the alert is deduped in memory).
				out = append(out, pr.rec)
			}
		}
		for _, pr := range rest {
			if budget-len(out) <= 0 {
				st.Deferred++
				continue
			}
			if r.Log != nil && !r.Log.CanTrack(unit, pr.item.SHA256, pr.item.Key, pr.item.Tier) {
				st.Deferred++
				continue
			}
			out = append(out, pr.rec)
		}
		if r.Log == nil || len(out) == 0 {
			return
		}
		written, err := r.Log.Append(out, now)
		st.Records += len(written)
		budget -= len(written)
		if err != nil {
			st.Errors = appendBoundedErr(st.Errors, "item log append: "+err.Error())
		}
	})
	if err != nil {
		st.Errors = append(st.Errors, "history: "+err.Error())
	}
	st.HistoryErrors, st.UnitsDeferred = errs, deferred
	st.DurationMS = time.Since(start).Milliseconds()
	r.mu.Lock()
	r.last, r.counts = st, counts
	r.mu.Unlock()
	return st
}

// releaseReviewed appends critical_released for every sticky CRITICAL item
// whose learning incident was released through the reviewed (signed) path,
// so the item re-tiers on current evidence this run (still CRITICAL: it
// re-escalates with a new incident and a new alert). Any failure leaves the
// items sticky (fail closed).
func (r *TierRunner) releaseReviewed(now time.Time, st *TierRunStats) {
	if r.Log == nil || r.Incidents == nil {
		return
	}
	crit := r.Log.CriticalItems()
	if len(crit) == 0 {
		return
	}
	state, err := r.Incidents.IncidentState()
	if err != nil {
		st.Errors = appendBoundedErr(st.Errors, "incident state unavailable; sticky CRITICAL items stay sticky: "+err.Error())
		return
	}
	released := map[string]bool{}
	for _, inc := range state.Records {
		if inc.DetectedRule == CriticalItemRule && !inc.ReleasedAt.IsZero() && inc.Release != nil {
			released[inc.ID] = true
		}
	}
	var recs []tier.Record
	for _, c := range crit {
		if c.IncidentID == "" || !released[c.IncidentID] {
			continue
		}
		recs = append(recs, tier.Record{Unit: c.Unit, SHA256: c.SHA256, Kind: c.Kind, Key: c.Key, Tier: tier.Untiered, PrevTier: tier.Critical, Change: tier.ChangeCriticalReleased, IncidentID: c.IncidentID,
			Reasons: []tier.Reason{{Signal: "critical_released", Value: "learning incident " + c.IncidentID + " released through the reviewed path; item re-tiers on current evidence", Effect: tier.EffectInfo}}})
	}
	if len(recs) == 0 {
		return
	}
	written, err := r.Log.Append(recs, now)
	st.Records += len(written)
	st.Released += len(written)
	if err != nil {
		st.Errors = appendBoundedErr(st.Errors, "item log append (critical_released): "+err.Error())
	}
	r.mu.Lock()
	for _, w := range written {
		r.alerted.remove(tier.StateKey(w.Unit, w.SHA256, w.Key))
	}
	r.mu.Unlock()
}

func firstNonZero(t, d time.Time) time.Time {
	if t.IsZero() {
		return d
	}
	return t
}

func appendBoundedErr(list []string, e string) []string {
	if len(list) >= 32 {
		return list
	}
	return append(list, e)
}

// change reports whether it is a first sight or a tier change against the
// log state (no log: every item counts as a first sight, but nothing is
// appended).
func (r *TierRunner) change(it *TieredItem) (pendingRecord, bool) {
	rec := tier.Record{Unit: it.Unit, SHA256: it.SHA256, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Reasons: it.Reasons, Evidence: it.Evidence, Rubric: it.Rubric, Change: tier.ChangeFirstSeen}
	if r.Log != nil {
		if prev, ok := r.Log.State(it.Unit, it.SHA256, it.Key); ok {
			if prev.Tier == it.Tier {
				return pendingRecord{}, false
			}
			rec.PrevTier, rec.Change = prev.Tier, tier.ChangeTierChanged
		}
	} else if it.Tier != tier.Critical {
		return pendingRecord{}, false
	}
	return pendingRecord{rec: rec, item: it}, true
}

// alertOnce raises the CRITICAL alert once per escalation. Dedupe is
// derived from the item log (an item already logged as sticky CRITICAL was
// alerted when it was logged, including across restarts and pruning) plus
// a bounded LRU for escalations not yet logged (incident open failed and is
// retried next run). A reviewed release clears both.
func (r *TierRunner) alertOnce(it *TieredItem, incidentID string) bool {
	k := tier.StateKey(it.Unit, it.SHA256, it.Key)
	if r.Log != nil {
		if st, ok := r.Log.State(it.Unit, it.SHA256, it.Key); ok && st.CriticalSeq != 0 {
			return false
		}
	}
	r.mu.Lock()
	if r.alerted.has(k) {
		r.mu.Unlock()
		return false
	}
	r.alerted.add(k)
	r.mu.Unlock()
	if r.Emit == nil {
		return false
	}
	r.Emit(CriticalItemAlert(it, incidentID))
	return true
}

// CriticalItemAlert builds the learning.critical_item alert.
func CriticalItemAlert(it *TieredItem, incidentID string) model.Alert {
	var crit []string
	for _, rs := range it.Reasons {
		if rs.Effect == tier.EffectCritical {
			crit = append(crit, rs.Signal+"="+rs.Value)
		}
	}
	sort.Strings(crit)
	ev := model.NewEvent("tier", model.SeverityCritical)
	ev.Tags["kind"] = "learning_critical_item"
	ev.Tags["unit"] = it.Unit
	ev.Tags["exe_sha256"] = it.SHA256
	ev.Tags["item_kind"] = string(it.Kind)
	ev.Tags["item_key"] = it.Key
	ev.Tags["tier"] = it.Tier.String()
	ev.Tags["rubric"] = it.Rubric
	ev.Tags["reasons"] = strings.Join(crit, "; ")
	if incidentID != "" {
		ev.Tags["learning_incident_id"] = incidentID
	} else {
		ev.Tags["learning_incident_error"] = "learning incident could not be opened; retried next tier run"
	}
	if ip, port, ok := strings.Cut(strings.TrimPrefix(it.Key, "egress:"), "|"); ok && it.Kind == tier.KindEgress {
		// A transport-keyed item is egress:<ip>|<port>|<transport>.
		port, transport, _ := strings.Cut(port, "|")
		ev.Tags["dst_ip"], ev.Tags["dst_port"] = ip, port
		if transport == TransportTCP || transport == TransportUDP {
			ev.Tags["protocol"] = transport
		}
	}
	reason := "learned item tiered CRITICAL (never allowed into policy): " + it.Unit + " " + it.Key
	if len(crit) > 0 {
		reason += " [" + strings.Join(crit, "; ") + "]"
	}
	return model.Alert{Event: ev, RuleID: CriticalItemRule, Reason: reason, Mode: model.ModeDetect, Action: "log"}
}
