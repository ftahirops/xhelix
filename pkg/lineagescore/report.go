package lineagescore

import "time"

// Report is the `incident.stats` LocalAPI payload (xhelixctl incident stats).
type Report struct {
	Scorer Stats `json:"scorer"`
	// Takeover: how takeover signals were keyed (shadow-mode planner; it keeps
	// its own TTL and enforcement posture, only the key changed).
	Takeover struct {
		Present         bool  `json:"present"`
		KeyedByChain    int64 `json:"keyed_by_chain"`
		KeyedByFallback int64 `json:"keyed_by_fallback"`
	} `json:"takeover"`
	IncidentGraph struct {
		Open            int `json:"open"`
		ChainKeyedOpen  int `json:"chain_keyed_open"`
		FallbackKeyOpen int `json:"fallback_keyed_open"`
	} `json:"incident_graph"`
	// LossBeside: loss counters that bound what the numbers above can claim.
	LossBeside map[string]uint64 `json:"loss_beside"`
	Claims     []string          `json:"claims"`
}

// ShowRequest is the `incident.show` request.
type ShowRequest struct {
	Key   string `json:"key"` // a chain_id (hex) or a full key ("c:...", "ip:...")
	Limit int    `json:"limit,omitempty"`
}

// HotRow is one stored event of the chain (hot store, newest first).
type HotRow struct {
	Time   time.Time `json:"time"`
	Sensor string    `json:"sensor"`
	Kind   string    `json:"kind,omitempty"`
	PID    uint32    `json:"pid,omitempty"`
	Comm   string    `json:"comm,omitempty"` // process-controlled: callers must sanitise before display
	Rule   string    `json:"rule,omitempty"`
}

// GraphView is the incident-graph record for the key, if any.
type GraphView struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Intent   string `json:"intent,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Evidence int    `json:"evidence"`
	KeyKind  string `json:"key_kind,omitempty"`
}

// ShowReport is the `incident.show` response.
type ShowReport struct {
	Key     string     `json:"key"`
	Scorer  *Narrative `json:"scorer,omitempty"`
	Graph   *GraphView `json:"graph,omitempty"`
	Hot     []HotRow   `json:"hot,omitempty"`
	HotNote string     `json:"hot_note,omitempty"`
	Notes   []string   `json:"notes,omitempty"`
}

// ClaimsText is what the counters do and do not claim.
var ClaimsText = []string{
	"events_scored_total counts scorer signals (incident/weak_signal alerts with weight > 0), not raw events.",
	"fallback_share = signals scored under a fallback key (fallback_tree/pid/cgroup/sensor/unkeyed) / events_scored_total: the share of SCORED evidence that could not be chain-keyed. It says nothing about unscored (fact) events.",
	"merges_via_dropped_link counts signals whose key came from a kernel-verified dropped-file link into a DIFFERENT chain than their own; it is not a count of attacks.",
	"split_risk_* is a possibility indicator (>=2 unfired chains with scored signal under one campaign key), not a detection.",
	"fallback_sensor buckets (s:<sensor>) accumulate identity-less alerts (FIM, netids, log-based sensors) per sensor: bounded (64), never merged into a chain, own 2x threshold; the alerts in one bucket are NOT proven to be related.",
	"duplicate_signals_suppressed counts repeat connect signals (same key, rule, process generation, dst ip:port within 2s: the tracepoint and kprobe views of ONE connect); two real connects to the same dst within 2s also collapse (documented undercount).",
	"a rule id contributes at most 3x its heaviest single weight to one key's score; a single weak rule repeated cannot alone reach the threshold.",
	"dropped_inherited keys: a DESCENDANT of an executor of a tracked-written file whose own key would have been unrooted/coarse; attribution is to the file's WRITER by design. A victim that execs an attacker-planted file is attributed at the exec event (and to its unrooted descendants) to the PLANTER's chain; its later effects keep its own precise chain and show linked_from.",
	"linked_from is a read-only side reference to a writer chain connected by a dropped-file fact; it never changes the incident key.",
	"campaigns: >=3 distinct chains that have not already fired (2 for a shared dropped origin), >=3 distinct rule ids, summed >=120; ip campaigns also need one member signal >=50. campaigns_refused = campaign table full (never evicted silently); campaigns_emit_failed = the verdict could not be enqueued and was re-armed.",
	"states_evicted_in_window counts live in-window states dropped for the state cap: real evidence lost, not expiry.",
	"combos (chaincombo:*) are read-only evidence computed from the in-memory ordered narrative of ONE precise chain key (request/job/session/dropped chain; never fallback or coarse keys): they assert the steps were observed in this order on one kernel-attributed chain, not causation. They are lost on restart, not persisted, not sent to the hub, change no score or tier, and are NOT the L3 per-(profile,hour) tier combos (unchanged). chain_combos_detected{name} counts chain states that first showed each combo since process start; steps older than the 50-step cap are not considered.",
	"incident show lists scored steps from memory (bounded 50) and the chain's own stored events; events of a dropped-link executor are not in the stored chain view (hot store is indexed by the event's own chain_id).",
}
