package shadowgate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/review"
)

// MinRunWindows is the soak length in hourly windows (7 days).
const MinRunWindows = cagepolicy.MinShadowDays * 24

// MinActiveDays is the minimum number of distinct UTC days of the run on
// which the unit produced evaluated traffic.
const MinActiveDays = 5

// MinEventsPerActiveDay is the liveness floor: a UTC day of the run counts as
// active only with at least this many evaluated events.
const MinEventsPerActiveDay = 50

const maxBlockers = 40

// ReportInput is everything the gate computation reads. ComputeReport is a
// pure function of it (no clock, no I/O) so every rule is table-testable.
type ReportInput struct {
	Unit, SHA    string
	Policy       cagepolicy.Policy
	Active       *cagepolicy.Policy
	Record       Record
	Windows      []Window // sorted by hour; chain-verified by the caller
	AuditHead    string
	Integrity    string // non-empty: the record failed verification
	CannotShadow []string
	Critical     int
	Machine      string
	Now          time.Time
	// Others are the OTHER shadow records of the same (unit, sha, policy
	// version, policy hash) (F1): their evidence counts against the gate
	// (an unexpected would-block, a lost window or a replaced binary in ANY
	// record fails it), but their windows never count toward this soak.
	Others []PriorRecord
	// Open is a snapshot of the unclosed window of the active instance (F7).
	Open *Window
	// LostPending are in-memory evidence_lost marks not yet durable (F2).
	LostPending []string
}

// PriorRecord is another record of the same policy hash.
type PriorRecord struct {
	Record      Record
	Windows     []Window
	Integrity   string
	LostPending []string
}

// ComputeReport builds the (unsealed, unattested) gate report.
//
// THE RULES (owner decisions 4 and 5 plus the P5 gate rules):
//   - only the TRAILING RUN of consecutive COMPLETE hourly windows counts;
//     a degraded or incomplete window (or a gap) restarts the soak, and the
//     run must end at the latest closed window, within 24h of now;
//   - the run must be at least 7 days (168 windows) with traffic on at least
//     5 distinct UTC days, starting no earlier than the policy was created;
//   - ANY unexpected would-block anywhere in the record (including windows
//     that no longer count) fails the gate; would-blocks of items the owner
//     REJECTED are "expected blocks" and are reported but do not fail it;
//   - cannot_shadow items, a CRITICAL item, a changed policy hash, a replaced
//     binary, a machine mismatch or a record that fails verification fail it.
func ComputeReport(in ReportInput) cagepolicy.GateReport {
	p := in.Policy
	var bad []string
	add := func(f string, a ...any) {
		if len(bad) < maxBlockers {
			bad = append(bad, review.CleanText(fmt.Sprintf(f, a...), 300))
		}
	}
	ev := &cagepolicy.ShadowEvidence{RecordID: in.Record.ID, AuditHead: in.AuditHead, Evaluated: map[string]uint64{},
		CannotShadow: cap50(in.CannotShadow)}
	if n := len(in.Windows); n > 0 {
		ev.RecordHead = in.Windows[n-1].Hash
	}
	ev.WindowsTotal = len(in.Windows)
	for _, w := range in.Windows {
		switch w.State {
		case StateComplete:
			ev.WindowsComplete++
		case StateDegraded:
			ev.WindowsDegraded++
		default:
			ev.WindowsIncomplete++
		}
	}

	// trailing run of consecutive complete windows (a sub-slice, no copy)
	run := trailingRun(in.Windows, p.CreatedAt)
	ev.RunWindows = len(run)
	dayEvents := map[string]uint64{}
	for _, w := range run {
		// F2: ambiguous-protocol connects are recorded but are not liveness
		// evidence (their transport is unknown).
		if n, amb := w.Events(), w.AmbiguousProto; n > amb {
			dayEvents[w.Hour.UTC().Format("2006-01-02")] += n - amb
		}
		ev.Loss.HighPriority += w.Loss.KernelHigh + w.Loss.ConsumerHigh + w.Loss.HighTotal
		ev.Loss.Decode += w.Loss.Decode
		ev.Loss.ForkRateLimited += w.Loss.ForkRateLimited
		ev.Loss.LowShed += w.Loss.KernelLow + w.Loss.ConsumerLow
		ev.Loss.FloodAlarms += w.Loss.FloodAlarms
		ev.Loss.ArgvUnavailable += w.Loss.ArgvUnavailable
	}
	ev.MinEventsPerActiveDay = MinEventsPerActiveDay
	for _, n := range dayEvents {
		if n >= MinEventsPerActiveDay {
			ev.ActiveDays++
		}
	}

	cov, covBad := computeCoverage(in.Policy, run)
	// evidence over the WHOLE record
	exp, unex := map[blockKey]*cagepolicy.ShadowBlock{}, map[blockKey]*cagepolicy.ShadowBlock{}
	merge := func(dst map[blockKey]*cagepolicy.ShadowBlock, rows []cagepolicy.ShadowBlock) {
		for _, r := range rows {
			k := blockKey{kind: Kind(r.Kind), key: r.Key, proto: r.Proto, marker: r.Marker}
			if c := dst[k]; c != nil {
				c.Count += r.Count
				if r.First.Before(c.First) {
					c.First = r.First
				}
				if r.Last.After(c.Last) {
					c.Last = r.Last
				}
				continue
			}
			cp := r
			dst[k] = &cp
		}
	}
	var overflow uint64
	all := append([]Window(nil), in.Windows...)
	for _, o := range in.Others {
		all = append(all, o.Windows...)
	}
	if in.Open != nil {
		all = append(all, *in.Open) // F7: the unclosed window counts as evidence
	}
	var unjudgeable uint64
	for _, w := range all {
		unjudgeable += w.UnattributedJudgeable
		for k, v := range w.Evaluated {
			ev.Evaluated[k] += v
		}
		ev.Allowed += w.Allowed // F2: ambiguous-protocol connects are NOT positive evidence
		ev.AmbiguousProto += w.AmbiguousProto
		ev.ExpectedBlocks += w.Expected
		ev.UnexpectedBlocks += w.Unexpected
		ev.Unattributed += w.Unattributed
		ev.ChildExecs += w.ChildExecs
		overflow += w.UnexpectedOverflow
		merge(exp, w.ExpectedRows)
		merge(unex, w.UnexpectedRows)
	}
	ev.Expected = capBlocks(exp, MaxReportRows)
	var trunc bool
	ev.Unexpected, trunc = capBlocksTrunc(unex, MaxReportRows)
	ev.UnexpectedTruncated = trunc || overflow > 0

	if n := len(in.Others); n > 0 {
		ev.Notes = append(ev.Notes, fmt.Sprintf("evidence of %d earlier shadow record(s) of this policy hash is included: a would-block in any of them fails the gate", n))
	}
	if ev.ChildExecs > 0 {
		ev.Notes = append(ev.Notes, fmt.Sprintf("%d exec(s) of a binary other than the unit's own were observed in the unit's cgroup and judged against exec_allow", ev.ChildExecs))
	}
	ev.Notes = append(ev.Notes, "scope: every process in the unit's cgroup (children and grandchildren, any binary) is judged against the policy")
	if unjudgeable > 0 {
		ev.Notes = append(ev.Notes, fmt.Sprintf("%d unjudgeable event(s) in the unit's cgroup (missing digest/address/port/path)", unjudgeable))
	}

	g := cagepolicy.GateReport{Format: cagepolicy.GateReportFormat, Unit: in.Unit, SHA256: in.SHA, PolicyVersion: p.PolicyVersion, PolicyHash: p.Hash,
		CriticalCount: in.Critical, DiffVsActive: cagepolicy.DiffPolicies(in.Active, p).Summary(), MachineID: in.Machine, Shadow: ev,
		GateSchema: gateSchemaOf(cov), Coverage: cov}
	if len(run) > 0 {
		g.ShadowStart, g.ShadowEnd = run[0].Hour, run[len(run)-1].Hour.Add(time.Hour)
		g.Days = float64(len(run)) / 24
		g.ZeroLoss = true
	}

	// ---- blockers ----
	if in.Integrity != "" {
		add("shadow record failed verification: %s", in.Integrity)
	}
	r := in.Record
	if r.PolicyHash != p.Hash || r.PolicyVersion != p.PolicyVersion || r.Unit != in.Unit || r.SHA != in.SHA {
		add("the shadow record belongs to a different policy version or hash: the soak must be restarted")
	}
	if r.MachineID != in.Machine {
		add("the shadow record is bound to a different machine")
	}
	if r.StartedAt.Before(p.CreatedAt) {
		add("the shadow started before the policy was created")
	}
	if r.BinaryReplaced {
		add("the unit's binary was replaced during the shadow (path %s now runs another sha256): restart the shadow for the new binary", review.CleanText(r.ExePath, 120))
	}
	switch {
	case len(in.Windows) == 0:
		add("no shadow window has closed yet")
	default:
		last := in.Windows[len(in.Windows)-1]
		if last.State != StateComplete {
			add("the latest window (%s) is %s (%s): only complete zero-loss windows count and the soak restarts after one", last.Hour.Format("2006-01-02T15Z"), last.State, strings.Join(last.Reasons, ","))
		}
	}
	if len(run) < MinRunWindows {
		need := MinRunWindows - len(run)
		add("soak is %d of %d required consecutive complete hourly windows; %d more hour(s) needed (earliest pass about %s if nothing is lost)",
			len(run), MinRunWindows, need, in.Now.UTC().Add(time.Duration(need)*time.Hour).Format("2006-01-02 15:04Z"))
	}
	if len(run) > 0 {
		for _, b := range covBad {
			add("%s", b)
		}
	}
	if len(run) > 0 && ev.ActiveDays < MinActiveDays {
		add("only %d distinct day(s) with at least min_events_per_active_day=%d evaluated events in the soak; %d required (the unit is not provably alive: trivial traffic cannot pass)", ev.ActiveDays, MinEventsPerActiveDay, MinActiveDays)
	}
	lost := append(append([]string(nil), r.EvidenceLost...), in.LostPending...)
	for _, o := range in.Others {
		lost = append(lost, o.Record.EvidenceLost...)
		lost = append(lost, o.LostPending...)
		if o.Integrity != "" {
			add("an earlier shadow record %s of this policy hash failed verification: %s", o.Record.ID, o.Integrity)
		}
		if o.Record.BinaryReplaced {
			add("the unit's binary was replaced during the earlier shadow record %s: restart for the new binary", o.Record.ID)
		}
	}
	if len(lost) > 0 {
		add("evidence lost: %d shadow window(s) could not be persisted or were discarded (%s); the soak cannot be trusted for this policy version and only a NEW policy version clears it", len(lost), review.CleanText(strings.Join(lost[:minInt(len(lost), 2)], "; "), 160))
	}
	if in.Open != nil && in.Open.UnattributedJudgeable > MaxUnattributedJudgeable {
		add("the open window already holds %d unjudgeable event(s) of the unit (tolerance %d per window)", in.Open.UnattributedJudgeable, MaxUnattributedJudgeable)
	}
	if len(run) > 0 && in.Now.Sub(g.ShadowEnd) > cagepolicy.MaxGateAge {
		add("the last complete window ended more than %s ago: the shadow is not running or stopped losing data", cagepolicy.MaxGateAge)
	}
	if ev.UnexpectedBlocks > 0 {
		add("%d unexpected would-block event(s) over %d distinct behaviour(s): the policy would have blocked behaviour the owner did not reject (default deny); add it through a new review revision; evidence spans all shadow records of this policy hash and the open window, so only a NEW policy version clears it", ev.UnexpectedBlocks, len(ev.Unexpected))
	}
	if len(in.CannotShadow) > 0 {
		add("%d policy entr(ies) cannot be shadow-evaluated (named, record-only or peer-scoped): the zero-would-block claim would be vacuous for them", len(in.CannotShadow))
	}
	if in.Critical > 0 {
		add("the policy carries %d CRITICAL item(s)", in.Critical)
	}
	if len(bad) > 0 {
		g.Result, g.Blockers = cagepolicy.GateFail, bad
		g.ZeroLoss = g.ZeroLoss && in.Integrity == ""
	} else {
		g.Result = cagepolicy.GatePass
	}
	return g
}

// trailingRun is the longest suffix of ws that is consecutive complete hourly
// windows, none observed before created. It returns a sub-slice of ws (F11:
// the former repeated prepend was quadratic). ws is sorted by hour.
func trailingRun(ws []Window, created time.Time) []Window {
	start := len(ws)
	for i := len(ws) - 1; i >= 0; i-- {
		w := ws[i]
		if w.State != StateComplete {
			break
		}
		if start < len(ws) && !w.Hour.Add(time.Hour).Equal(ws[start].Hour) {
			break // a gap: windows are missing between these two
		}
		if w.Hour.Before(created) {
			break // observed before this policy existed: proves nothing about it
		}
		start = i
	}
	return ws[start:]
}

func cap50(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	if len(out) > MaxReportRows {
		out = out[:MaxReportRows]
	}
	return out
}

func capBlocks(m map[blockKey]*cagepolicy.ShadowBlock, n int) []cagepolicy.ShadowBlock {
	out, _ := capBlocksTrunc(m, n)
	return out
}

func capBlocksTrunc(m map[blockKey]*cagepolicy.ShadowBlock, n int) ([]cagepolicy.ShadowBlock, bool) {
	out := sortedRows(m)
	if len(out) > n {
		return out[:n], true
	}
	return out, false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// gateSchemaOf is the coverage schema, bumped to the waiver schema only when
// a coverage entry is actually waived (so a waiver-free report keeps its hash).
func gateSchemaOf(c *cagepolicy.GateCoverage) int {
	if c != nil {
		for _, e := range c.Required {
			if e.Status == cagepolicy.CoverageWaived {
				return cagepolicy.GateSchemaWaiver
			}
		}
	}
	return cagepolicy.GateSchemaCoverage
}
