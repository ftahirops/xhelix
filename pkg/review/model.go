// Package review is Phase P3 (L4): the owner review of learned behaviour.
//
// It turns the L3 tiered item list of one (systemd unit, exe sha256) profile
// into an owner decision set and, when every rule is satisfied, a SIGNED,
// versioned, immutable REVIEW CANDIDATE that the later policy phase (P4)
// consumes. Everything here is EVIDENCE + OWNER DECISION ONLY: it changes no
// enforcement, no policy file and no allowlist. A candidate is never applied
// automatically.
//
// Locked owner decisions enforced here (docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW
// §8a and §6.3):
//
//   - tiers are SAFE / NEUTRAL / WARN / CRITICAL;
//   - SAFE is pre-selected for confirmation but still listed and confirmed;
//   - NEUTRAL is never pre-selected: each item is ticked explicitly (a bulk
//     tick exists only as an explicit all-neutral request);
//   - WARN needs a written, bounded, sanitised per-item reason;
//   - CRITICAL is LOCKED: it can never be accepted (no override in v1) and
//     its presence blocks finalisation;
//   - owner-added items are tiered by the same rubric; CRITICAL ones are
//     refused;
//   - readiness (>=7 days, >=5 complete active days, no open learning
//     incident) must hold.
package review

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/tier"
)

// FormatVersion is the on-disk version of log records and candidates.
const FormatVersion = 1

// Bounds. Nothing in this package grows without a cap.
const (
	MaxReasonBytes    = 512
	MaxItemsPerReview = 8192
	MaxOwnerItems     = 256
	MaxBatchItems     = 512
	MaxReviews        = 1024 // reviews held in memory (oldest finished first)
	MaxFieldBytes     = 512
	MaxReasonsPerItem = 32
	MaxEvidenceKeys   = 16
	// ObservedRecentlyDays: a SAFE/NEUTRAL item first seen within this many
	// days gets the observed_recently badge (an attacker present during
	// learning can only have been absorbed recently or for a long time; a
	// recent first sight deserves a second look).
	ObservedRecentlyDays = 3
	// FinalizeWindow is the lifetime of a prepared candidate: the operator
	// signature is only accepted for a candidate prepared this recently.
	FinalizeWindow = 15 * time.Minute
)

// Action is an owner decision on one item.
type Action string

const (
	ActionAccept Action = "accept"
	ActionReject Action = "reject"
	ActionDefer  Action = "defer"
)

// Mode records HOW an accept was given.
type Mode string

const (
	ModeExplicit    Mode = "explicit"     // the owner named this item
	ModeBulkSafe    Mode = "bulk_safe"    // --confirm-safe: confirms every SAFE item
	ModeBulkNeutral Mode = "bulk_neutral" // --all-neutral: explicit bulk tick of NEUTRAL items
	ModeOwnerAdded  Mode = "owner_added"  // the owner added the item themself
)

// Item is one reviewable item: a learned L3 item or an owner-added one.
type Item struct {
	ID           string            `json:"id"`
	Kind         tier.Kind         `json:"kind"`
	Key          string            `json:"key"`
	Tier         tier.Tier         `json:"tier"`
	Rubric       string            `json:"rubric"`
	Reasons      []tier.Reason     `json:"reasons,omitempty"`
	Evidence     map[string]string `json:"evidence,omitempty"`
	EvidenceHash string            `json:"evidence_hash"`
	FirstSeen    time.Time         `json:"first_seen,omitempty"`
	LastSeen     time.Time         `json:"last_seen,omitempty"`
	// Owner is set for owner-added items (the spec that produced the item).
	Owner *OwnerSpec `json:"owner,omitempty"`
	// IncidentID: the learning incident holding a sticky CRITICAL item.
	IncidentID string `json:"incident_id,omitempty"`
	// Badges are display-only warnings; they are not part of the evidence
	// hash and never change a tier.
	Badges []string `json:"badges,omitempty"`
}

// ItemID is the copy-paste friendly id: 16 hex characters of
// sha256(kind|key). Any unique prefix of at least 6 characters is accepted
// wherever an id is typed.
func ItemID(kind tier.Kind, key string) string {
	h := sha256.Sum256([]byte(string(kind) + "|" + key))
	return hex.EncodeToString(h[:])[:16]
}

// stableEvidenceKeys are the evidence fields that identify WHAT an item is
// (destination, names, class). Volatile counters (bytes, connects, windows,
// days, first/last seen) are deliberately excluded: they change every hour
// and would invalidate every decision continuously.
var stableEvidenceKeys = []string{"dest", "proto", "names", "snis", "name_match", "direct_to_ip", "class", "parents"}

// EvidenceHash binds a decision to what the owner saw: kind, key, tier,
// rubric version, the (signal, effect) set of the reasons and the stable
// identity evidence. A change of any of these invalidates a decision.
// Reason VALUES are excluded on purpose (they carry counters and scores
// that drift); a new or removed reason signal or a changed effect is
// included.
//
// The digest is a length-prefixed canonical encoding of the values AS GIVEN:
// Finish hashes the full, untruncated values before it bounds them for
// display and storage, so two items that differ only past MaxFieldBytes do
// not share a hash.
func EvidenceHash(it Item) string {
	h := sha256.New()
	put := func(s string) {
		var n [binary.MaxVarintLen64]byte
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(s)))])
		h.Write([]byte(s))
	}
	put("xhelix.review.evidence.v2")
	put(string(it.Kind))
	put(it.Key)
	put(it.Tier.String())
	put(it.Rubric)
	var reasons []string
	seen := map[string]bool{}
	for _, r := range it.Reasons {
		k := r.Signal + "|" + r.Effect
		if !seen[k] {
			seen[k] = true
			reasons = append(reasons, k)
		}
	}
	sort.Strings(reasons)
	put(strconv.Itoa(len(reasons)))
	for _, r := range reasons {
		put(r)
	}
	var ev []string
	for _, k := range stableEvidenceKeys {
		v, ok := it.Evidence[k]
		if !ok {
			continue
		}
		if k == "names" || k == "snis" || k == "parents" {
			parts := strings.Split(v, ",")
			sort.Strings(parts)
			v = strings.Join(parts, ",")
		}
		ev = append(ev, k, v)
	}
	put(strconv.Itoa(len(ev)))
	for _, x := range ev {
		put(x)
	}
	var signals []string
	if v := it.Evidence["signals"]; v != "" {
		for _, kv := range strings.Split(v, ",") {
			name, _, _ := strings.Cut(kv, "=")
			signals = append(signals, name)
		}
		sort.Strings(signals)
	}
	put(strconv.Itoa(len(signals)))
	for _, x := range signals {
		put(x)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Finish normalises an item in place: cleans attacker-influenced strings,
// computes ID and EvidenceHash from the FULL cleaned values, then bounds
// sizes for storage and display. Call it once per item.
func (it *Item) Finish() {
	full := *it
	full.Key = CleanText(it.Key, 0)
	full.Rubric = CleanText(it.Rubric, 0)
	full.Reasons = make([]tier.Reason, len(it.Reasons))
	for i, r := range it.Reasons {
		full.Reasons[i] = tier.Reason{Signal: CleanText(r.Signal, 0), Effect: CleanText(r.Effect, 0)}
	}
	full.Evidence = make(map[string]string, len(it.Evidence))
	for k, v := range it.Evidence {
		full.Evidence[CleanText(k, 0)] = CleanText(v, 0)
	}
	id, evh := ItemID(full.Kind, full.Key), EvidenceHash(full)

	it.Key = CleanText(it.Key, MaxFieldBytes)
	it.Rubric = CleanText(it.Rubric, 64)
	it.IncidentID = CleanText(it.IncidentID, 128)
	if len(it.Reasons) > MaxReasonsPerItem {
		it.Reasons = it.Reasons[:MaxReasonsPerItem]
	}
	rs := make([]tier.Reason, len(it.Reasons))
	for i, r := range it.Reasons {
		rs[i] = tier.Reason{Signal: CleanText(r.Signal, 128), Value: CleanText(r.Value, MaxFieldBytes), Effect: CleanText(r.Effect, 32)}
	}
	it.Reasons = rs
	if len(it.Evidence) > 0 {
		keys := make([]string, 0, len(it.Evidence))
		for k := range it.Evidence {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > MaxEvidenceKeys {
			keys = keys[:MaxEvidenceKeys]
		}
		ev := make(map[string]string, len(keys))
		for _, k := range keys {
			ev[CleanText(k, 64)] = CleanText(it.Evidence[k], MaxFieldBytes)
		}
		it.Evidence = ev
	}
	it.ID, it.EvidenceHash = id, evh
}

// CleanText replaces control characters and invalid UTF-8 with '?', and
// truncates to max bytes on a rune boundary. It never fails: it is for
// attacker-influenced strings (names, SNI, paths, argv shapes) that must be
// stored and printed safely, not for operator input (see ValidateReason).
func CleanText(s string, max int) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			b.WriteByte('?')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			b.WriteByte('?') // controls, line separators, bidi overrides
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
		if max > 0 && b.Len() >= max {
			break
		}
	}
	out := b.String()
	if max > 0 && len(out) > max {
		out = out[:max]
		for len(out) > 0 && !utf8.ValidString(out) {
			out = out[:len(out)-1]
		}
	}
	return out
}

// Decision is one owner decision, valid only while the item still has the
// tier, rubric and evidence hash it had when it was made.
type Decision struct {
	ItemID       string    `json:"item_id"`
	Kind         tier.Kind `json:"kind"`
	Key          string    `json:"key"`
	Tier         tier.Tier `json:"tier"` // tier AT DECISION TIME
	Rubric       string    `json:"rubric"`
	EvidenceHash string    `json:"evidence_hash"`
	Action       Action    `json:"action"`
	Mode         Mode      `json:"mode,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	DecidedAt    time.Time `json:"decided_at"`
	DecidedBy    string    `json:"decided_by"`
	Seq          uint64    `json:"seq"` // decision-log sequence
}

// Valid reports whether the decision still matches the item.
func (d Decision) Valid(it Item) bool {
	return d.Tier == it.Tier && d.Rubric == it.Rubric && d.EvidenceHash == it.EvidenceHash
}

// Readiness is the L1 readiness snapshot bound into a review and candidate.
type Readiness struct {
	Ready             bool      `json:"ready"`
	LearningStarted   time.Time `json:"learning_started"`
	LastSeen          time.Time `json:"last_seen"`
	DaysElapsed       float64   `json:"days_elapsed"`
	ActiveDays        int       `json:"active_days"`
	ObservedDays      int       `json:"observed_days"`
	CompleteWindows   int       `json:"complete_windows"`
	IncompleteWindows int       `json:"incomplete_windows"`
	ExcludedWindows   int       `json:"excluded_windows"`
	OpenIncidents     []string  `json:"open_incidents,omitempty"`
	Blockers          []string  `json:"blockers,omitempty"`
}

// Clean bounds and sanitises a readiness snapshot.
func (r Readiness) Clean() Readiness {
	r.OpenIncidents = cleanList(r.OpenIncidents, 16, 128)
	r.Blockers = cleanList(r.Blockers, 16, 256)
	return r
}

func cleanList(in []string, n, max int) []string {
	if len(in) > n {
		in = in[:n]
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = CleanText(s, max)
	}
	return out
}

// LogHead names a hash-chain head (item log or decision log).
type LogHead struct {
	OK      bool   `json:"ok"`
	Err     string `json:"error,omitempty"`
	LastSeq uint64 `json:"last_seq"`
	Hash    string `json:"hash,omitempty"`
}

// Snapshot is everything the rules need about one (unit, sha) at one
// instant. It is built by the daemon from the L1 dossier + L3 tiers.
type Snapshot struct {
	Unit      string
	SHA256    string
	Rubric    string
	MachineID string
	Now       time.Time
	Readiness Readiness
	Items     []Item
	ItemLog   LogHead
	// HistoryErrors: windows that could not be read (evidence incomplete).
	HistoryErrors []string
	// Truncated: dossier caps hit, so some behaviour is not listed.
	Truncated map[string]uint64
	// StickyKeys are the keys of every item the item log recorded CRITICAL
	// for this (unit, sha), including ones no longer in the dossier. They are
	// not part of the snapshot hash; owner-added items are checked against
	// them by alias.
	StickyKeys []string
}

// Hash is the dossier snapshot hash: unit, sha, rubric and the sorted
// (id, tier, evidence hash) of every item. Volatile counters are excluded.
func (s Snapshot) Hash() string {
	rows := make([]string, 0, len(s.Items))
	for _, it := range s.Items {
		rows = append(rows, it.ID+"|"+it.Tier.String()+"|"+it.EvidenceHash)
	}
	sort.Strings(rows)
	h := sha256.New()
	h.Write([]byte("xhelix.review.snapshot.v1\x00" + s.Unit + "\x00" + s.SHA256 + "\x00" + s.Rubric + "\x00"))
	for _, r := range rows {
		h.Write([]byte(r + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}
