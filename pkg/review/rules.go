package review

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/tier"
)

// blankGlyphs are printable-category runes that render as nothing (Hangul
// fillers, braille blank, Khmer inherent vowels, combining grapheme joiner).
var blankGlyphs = map[rune]bool{0x034f: true, 0x115f: true, 0x1160: true, 0x17b4: true, 0x17b5: true, 0x2800: true, 0x3164: true, 0xffa0: true}

// invisibleRune reports a rune an operator-supplied text must never contain:
// controls, format characters (zero-width, bidi marks, tag characters,
// soft hyphen, BOM ...), line separators, every space but ASCII ' ',
// private-use/unassigned code points and blank-rendering glyphs.
func invisibleRune(r rune) bool {
	if r == ' ' {
		return false
	}
	return !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || blankGlyphs[r]
}

// visibleRunes counts the letters, numbers, punctuation and symbols of s.
func visibleRunes(s string) int {
	n := 0
	for _, r := range s {
		if !invisibleRune(r) && (unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsPunct(r) || unicode.IsSymbol(r)) {
			n++
		}
	}
	return n
}

// MinReasonVisible is the number of visible graphic characters a REQUIRED
// reason (WARN accepts, owner-added items) must contain.
const MinReasonVisible = 3

// ValidateReason bounds and sanitises operator-supplied free text. Unlike
// CleanText (attacker-influenced data), operator input with control or
// invisible characters is REJECTED, not silently altered.
func ValidateReason(s string) error {
	if len(s) > MaxReasonBytes {
		return fmt.Errorf("reason exceeds %d bytes", MaxReasonBytes)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("reason is not valid UTF-8")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return fmt.Errorf("reason contains a control character")
		}
		if invisibleRune(r) {
			return fmt.Errorf("reason contains an invisible or non-printing character (U+%04X)", r)
		}
	}
	return nil
}

// ValidateRequiredReason is ValidateReason plus: the reason must contain at
// least MinReasonVisible visible graphic characters (a blank, zero-width or
// two-letter "reason" is not a written reason).
func ValidateRequiredReason(s string) error {
	if err := ValidateReason(s); err != nil {
		return err
	}
	if visibleRunes(s) < MinReasonVisible {
		return fmt.Errorf("a written reason needs at least %d visible characters", MinReasonVisible)
	}
	return nil
}

// ErrCritical is the explicit refusal for accepting a CRITICAL item.
const ErrCritical = "CRITICAL items are LOCKED: never allowed into policy (no override in v1). Investigate the learning incident; the item is accepted only after the incident is released through the signed release path and the item is re-tiered or aged out"

// Allowed reports whether (action, mode, reason) may be recorded for it.
// It is pure and is the single place the locked owner decisions live; the
// store calls it on write AND check calls it again on every stored decision
// (a rewritten log cannot smuggle a forbidden accept past finalisation).
func Allowed(it Item, act Action, mode Mode, reason string) error {
	if err := ValidateReason(reason); err != nil {
		return err
	}
	blank := ValidateRequiredReason(reason) != nil
	switch act {
	case ActionReject, ActionDefer:
		if it.Tier == tier.Untiered {
			return fmt.Errorf("item %s is untiered", it.ID)
		}
		if mode != ModeExplicit {
			return fmt.Errorf("%s must name the item explicitly (no bulk %s)", act, act)
		}
		return nil
	case ActionAccept:
	default:
		return fmt.Errorf("unknown action %q (accept, reject, defer)", act)
	}
	switch mode {
	case ModeExplicit, ModeBulkSafe, ModeBulkNeutral, ModeOwnerAdded:
	default:
		return fmt.Errorf("unknown decision mode %q", mode)
	}
	if mode == ModeOwnerAdded && it.Owner == nil {
		return fmt.Errorf("mode owner_added applies only to owner-added items")
	}
	switch it.Tier {
	case tier.Critical:
		return fmt.Errorf("%s", ErrCritical)
	case tier.Warn:
		if mode == ModeBulkSafe || mode == ModeBulkNeutral {
			return fmt.Errorf("WARN items cannot be bulk-accepted: accept each with a written reason")
		}
		if blank {
			return fmt.Errorf("WARN item %s needs a written per-item reason", it.ID)
		}
	case tier.Neutral:
		if mode == ModeBulkSafe {
			return fmt.Errorf("NEUTRAL items are never part of the SAFE confirmation: tick each explicitly or pass the explicit all-neutral request")
		}
	case tier.Safe:
		if mode == ModeBulkNeutral {
			return fmt.Errorf("item %s is SAFE, not NEUTRAL", it.ID)
		}
	default:
		return fmt.Errorf("item %s is untiered and cannot be accepted", it.ID)
	}
	if it.Owner != nil && blank && mode != ModeOwnerAdded {
		return fmt.Errorf("owner-added item %s needs a written reason", it.ID)
	}
	return nil
}

// Status of an item against its (latest) decision.
type Status string

const (
	StatusUndecided Status = "undecided"
	StatusAccepted  Status = "accepted"
	StatusRejected  Status = "rejected"
	StatusDeferred  Status = "deferred"
	StatusStale     Status = "needs_review" // a decision exists but the item changed
	StatusLocked    Status = "locked"       // CRITICAL
)

// StatusOf computes an item's status. A CRITICAL item is always locked.
// stale reports why a decision no longer applies.
func StatusOf(it Item, d *Decision) (st Status, stale string) {
	if it.Tier == tier.Critical {
		return StatusLocked, ""
	}
	if d == nil {
		return StatusUndecided, ""
	}
	if !d.Valid(it) {
		why := "evidence changed"
		switch {
		case d.Tier != it.Tier:
			why = fmt.Sprintf("tier %s -> %s", d.Tier, it.Tier)
		case d.Rubric != it.Rubric:
			why = fmt.Sprintf("rubric %s -> %s", d.Rubric, it.Rubric)
		}
		return StatusStale, why
	}
	if err := Allowed(it, d.Action, d.Mode, d.Reason); err != nil {
		return StatusStale, "decision violates the review rules: " + err.Error()
	}
	switch d.Action {
	case ActionAccept:
		return StatusAccepted, ""
	case ActionReject:
		return StatusRejected, ""
	}
	return StatusDeferred, ""
}

// Blocker is one reason a review cannot be finalised.
type Blocker struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Items   []string `json:"items,omitempty"`
}

// Report is the result of Check.
type Report struct {
	Blockers []Blocker         `json:"blockers"`
	Status   map[string]Status `json:"-"`
	Counts   map[string]int    `json:"counts"`         // by status
	ByTier   map[string]int    `json:"counts_by_tier"` // by tier
	// Stale counts decisions invalidated by a later tier/evidence change.
	Stale int `json:"stale"`
}

// CheckInput is what Check needs.
type CheckInput struct {
	Snap     Snapshot
	Decision map[string]Decision // latest decision per item id
	// StartRubric: rubric version the review started under ("" = unknown).
	StartRubric   string
	AllowDeferred bool
	DecisionLog   LogHead
}

const maxBlockerItems = 16

func limitIDs(ids []string) []string {
	sort.Strings(ids)
	if len(ids) > maxBlockerItems {
		return append(ids[:maxBlockerItems:maxBlockerItems], fmt.Sprintf("... +%d more", len(ids)-maxBlockerItems))
	}
	return ids
}

// Check evaluates every global finalisation rule. A review may be finalised
// only when it returns no blockers.
func Check(in CheckInput) Report {
	rep := Report{Status: map[string]Status{}, Counts: map[string]int{}, ByTier: map[string]int{}}
	add := func(code, msg string, items []string) {
		rep.Blockers = append(rep.Blockers, Blocker{Code: code, Message: msg, Items: limitIDs(items)})
	}
	s := in.Snap
	// ---- readiness (L1: >=7 days, >=5 complete active days, no incident) ----
	for _, b := range s.Readiness.Blockers {
		add("readiness", b, nil)
	}
	if len(s.Readiness.Blockers) == 0 && !s.Readiness.Ready {
		add("readiness", "profile is not ready", nil)
	}
	for _, id := range s.Readiness.OpenIncidents {
		add("open_incident", "open learning incident "+id+": release it through the signed release path first", nil)
	}
	if !s.ItemLog.OK {
		add("item_log", "item log does not verify: "+orStr(s.ItemLog.Err, "unavailable"), nil)
	}
	if !in.DecisionLog.OK {
		add("decision_log", "decision log does not verify: "+orStr(in.DecisionLog.Err, "unavailable"), nil)
	}
	if len(s.HistoryErrors) > 0 {
		add("history", fmt.Sprintf("%d learning window file(s) could not be read; the item list may be incomplete (first: %s)", len(s.HistoryErrors), CleanText(s.HistoryErrors[0], 200)), nil)
	}
	if len(s.Truncated) > 0 {
		names := make([]string, 0, len(s.Truncated))
		for k := range s.Truncated {
			names = append(names, k)
		}
		sort.Strings(names)
		add("truncated", "learned behaviour exceeded the dossier caps ("+strings.Join(names, ",")+"); some items are not listed and cannot be reviewed", nil)
	}
	if len(s.Items) > MaxItemsPerReview {
		add("capacity", fmt.Sprintf("%d items exceed the review cap of %d", len(s.Items), MaxItemsPerReview), nil)
	}
	if in.StartRubric != "" && s.Rubric != "" && in.StartRubric != s.Rubric {
		add("rubric_changed", fmt.Sprintf("review started under rubric %s, items are now tiered by %s: every decision must be re-confirmed", in.StartRubric, s.Rubric), nil)
	}
	// ---- per item ----
	var crit, undecided, stale, deferred []string
	for _, it := range s.Items {
		var dp *Decision
		if d, ok := in.Decision[it.ID]; ok {
			dd := d
			dp = &dd
		}
		st, _ := StatusOf(it, dp)
		rep.Status[it.ID] = st
		rep.Counts[string(st)]++
		rep.ByTier[it.Tier.String()]++
		switch st {
		case StatusLocked:
			crit = append(crit, it.ID)
		case StatusUndecided:
			undecided = append(undecided, it.ID)
		case StatusStale:
			stale = append(stale, it.ID)
			rep.Stale++
		case StatusDeferred:
			deferred = append(deferred, it.ID)
		}
	}
	if len(crit) > 0 {
		add("critical", fmt.Sprintf("%d CRITICAL item(s) are LOCKED and can never be accepted; investigate, release the learning incident through the signed path, and wait for the item to re-tier or age out", len(crit)), crit)
	}
	if len(undecided) > 0 {
		add("undecided", fmt.Sprintf("%d item(s) have no decision: every non-CRITICAL item must be accepted or rejected", len(undecided)), undecided)
	}
	if len(stale) > 0 {
		add("stale", fmt.Sprintf("%d decision(s) no longer match their item (tier or evidence changed): review them again", len(stale)), stale)
	}
	if len(deferred) > 0 && !in.AllowDeferred {
		add("deferred", fmt.Sprintf("%d item(s) deferred: decide them, or finalise with the explicit allow-deferred flag (they are then recorded as deferred_not_allowed)", len(deferred)), deferred)
	}
	return rep
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
