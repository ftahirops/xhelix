package shadowgate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/review"
)

const (
	// maxCoverageBlockers bounds the per-entry blocker lines; the rest are
	// summarised in one line (the full list is in the report's Coverage).
	maxCoverageBlockers = 10
	// maxUDPGaps bounds the UDP gap list of a report.
	maxUDPGaps = 32
)

// computeCoverage enumerates the REQUIRED evidence of the policy and checks
// it against the trailing run (F1, F2, F4, F7):
//
//   - every exact egress tuple of the policy is required: it must have been
//     exercised at least once (allowed, KNOWN protocol) inside the run.
//     Listener, exec and file activity never satisfies it, and an ambiguous
//     protocol connect never does either (the kernel needs an exact
//     protocol match). The only way to skip an entry is a signed per-entry
//     owner waiver in the policy (cagepolicy.ExerciseWaiver): it turns
//     "never exercised" into "waived" and nothing else, and it is void for an
//     entry whose destination was DENIED in the run;
//   - ambiguous-protocol connects are tolerated up to MaxAmbiguousShare of
//     the run's outbound evaluations;
//   - outbound UDP byte evidence to a destination no trusted outbound UDP
//     decision matched is a named coverage gap.
//
// It returns the report section and the blocker lines.
func computeCoverage(p cagepolicy.Policy, run []Window) (*cagepolicy.GateCoverage, []string) {
	c := &cagepolicy.GateCoverage{}
	var bad []string
	ev, err := NewEvaluator(p)
	if err != nil {
		// fail closed: required evidence cannot even be enumerated
		c.Uncovered = 1
		c.Required = []cagepolicy.CoverageEntry{{Kind: "egress", Entry: "(unenumerable)", Status: cagepolicy.CoverageNever}}
		return c, []string{review.CleanText("Outbound dependency coverage INSUFFICIENT: the policy's egress entries cannot be enumerated: "+err.Error(), 300)}
	}
	count := map[string]uint64{}
	last := map[string]time.Time{}
	udp := map[string]uint64{}
	var overflow, egressEval uint64
	for _, w := range run {
		for k, n := range w.EgressCovered {
			count[k] += n
			if w.Hour.After(last[k]) {
				last[k] = w.Hour
			}
		}
		for k, n := range w.UDPBytes {
			udp[k] += n
		}
		overflow += w.UDPBytesOverflow
		c.AmbiguousObservations += w.AmbiguousProto
		egressEval += w.Evaluated[string(KindEgress)]
	}
	c.EgressObservations = egressEval

	var never []string
	waivers := map[string]cagepolicy.WaiverInfo{}
	for _, w := range p.ExerciseWaivers() {
		waivers[w.Entry+"/"+w.Proto] = w
	}
	// destinations ("<ip>|<port>/<proto>") that were exercised and DENIED in
	// the run: a waiver never covers them
	denied := map[string]bool{}
	for _, w := range run {
		for _, rows := range [][]cagepolicy.ShadowBlock{w.ExpectedRows, w.UnexpectedRows} {
			for _, r := range rows {
				if r.Kind == string(KindEgress) {
					denied[strings.TrimPrefix(r.Key, "egress:")+"/"+r.Proto] = true
				}
			}
		}
	}
	udpCovered := map[string]bool{} // "ip|port" with a UDP decision in the run
	for _, e := range ev.EgressEntries() {
		k := e.Key()
		ce := cagepolicy.CoverageEntry{Kind: "egress", Entry: e.Addr.String() + "|" + strconv.Itoa(int(e.Port)), Proto: protoName(e.Proto), Observations: count[k]}
		if e.Name != "" {
			ce.Entry = cagepolicy.CoverageKeyName(e.Name, e.Port)
		}
		wv, waived := waivers[ce.Entry+"/"+ce.Proto]
		if waived && (denied[ce.Entry+"/"+ce.Proto] || denied[ce.Entry+"/"]) {
			// exercised and denied: the waiver is void and says so
			waived = false
			bad = append(bad, review.CleanText("exercise waiver for "+ce.Entry+"/"+ce.Proto+" is void: the destination was exercised and denied in the run", 300))
		}
		if n := count[k]; n > 0 {
			ce.Status = cagepolicy.CoverageCovered
			t := last[k]
			ce.LastObserved = &t
			if e.Proto == protoUDP {
				udpCovered[ce.Entry] = true
			}
		} else if waived {
			ce.Status = cagepolicy.CoverageWaived
			ce.WaiverReason = wv.Reason
		} else {
			ce.Status = cagepolicy.CoverageNever
			c.Uncovered++
		}
		c.Required = append(c.Required, ce)
	}
	sort.Slice(c.Required, func(i, j int) bool {
		if c.Required[i].Entry != c.Required[j].Entry {
			return c.Required[i].Entry < c.Required[j].Entry
		}
		return c.Required[i].Proto < c.Required[j].Proto
	})
	for _, ce := range c.Required {
		if ce.Status == cagepolicy.CoverageNever {
			never = append(never, ce.Entry+"/"+ce.Proto)
		}
	}
	for i, n := range never {
		if i >= maxCoverageBlockers {
			bad = append(bad, fmt.Sprintf("Outbound dependency coverage INSUFFICIENT: %d more required egress entr(ies) were never exercised (see coverage.required)", len(never)-i))
			break
		}
		bad = append(bad, fmt.Sprintf("Outbound dependency coverage INSUFFICIENT: required egress entry %s was never exercised (allowed, known protocol) in the passing run; listener, exec, file and ambiguous-protocol activity do not cover it", n))
	}

	// F2: unresolved ambiguity above tolerance
	if c.AmbiguousObservations > 0 && float64(c.AmbiguousObservations) > cagepolicy.MaxAmbiguousShare*float64(egressEval) {
		c.AmbiguousExceeded = true
		bad = append(bad, fmt.Sprintf("%d of %d outbound connect(s) in the run had an unresolved protocol (tolerance %.0f%%): ambiguous connects are recorded but are not coverage",
			c.AmbiguousObservations, egressEval, cagepolicy.MaxAmbiguousShare*100))
	}

	// F4: UDP byte evidence with no matching trusted decision
	var gaps []string
	for d := range udp {
		if !udpCovered[d] {
			gaps = append(gaps, d)
		}
	}
	sort.Strings(gaps)
	if len(gaps) > maxUDPGaps {
		gaps = gaps[:maxUDPGaps]
		c.UDPGapsTruncated = true
	}
	if overflow > 0 {
		c.UDPGapsTruncated = true
	}
	c.UDPGaps = gaps
	for i, d := range gaps {
		if i >= maxCoverageBlockers {
			break
		}
		bad = append(bad, fmt.Sprintf("UDP coverage GAP: outbound UDP bytes to %s were observed but no trusted outbound UDP decision matched it (the shadow cannot see datagrams to unconnected sockets): no silent pass", d))
	}
	if c.UDPGapsTruncated {
		bad = append(bad, "UDP coverage GAP: more outbound UDP destinations than the bounded evidence list: no silent pass")
	}
	return c, bad
}
