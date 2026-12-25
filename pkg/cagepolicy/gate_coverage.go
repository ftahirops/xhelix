package cagepolicy

import (
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
)

// GateSchemaCoverage is the gate report schema that carries per-category
// coverage (review findings 1, 2, 4, 7). It is part of the signed report
// hash. Reports without it (schema 0) are the legacy shape: they keep
// verifying offline (already-activated receipts), but the live store
// (CheckGate) refuses to activate on one.
const GateSchemaCoverage = 2

// MaxAmbiguousShare is the tolerated share of the run's outbound connect
// evaluations whose protocol the record did not carry (matched "tcp or udp").
// Above it the gate holds: unresolved ambiguity cannot be trusted coverage.
const MaxAmbiguousShare = 0.05

// Coverage statuses of one required evidence entry.
const (
	CoverageCovered = "covered" // exercised at least once (allowed, known protocol) in the run
	CoverageNever   = "never"   // never exercised in the run
	CoverageWaived  = "waived"  // owner waived (reserved: see GateCoverage.Waived)
)

// CoverageEntry is one required piece of evidence: today, one exact egress
// tuple of the policy that must have been exercised inside the passing run.
type CoverageEntry struct {
	Kind         string     `json:"kind"`  // "egress"
	Entry        string     `json:"entry"` // "<ip>|<port>"
	Proto        string     `json:"proto"` // "tcp" | "udp"
	Status       string     `json:"status"`
	Observations uint64     `json:"observations"`
	LastObserved *time.Time `json:"last_observed,omitempty"` // nil = never
}

// GateCoverage is the enumerated required evidence of one gate report and how
// much of it the soak produced ("Remaining evidence" = every entry whose
// Status is not covered/waived).
type GateCoverage struct {
	// Required lists every required egress tuple of the policy (bounded by
	// the policy size) with its status.
	Required []CoverageEntry `json:"required,omitempty"`
	// Uncovered counts entries whose Status is "never".
	Uncovered int `json:"uncovered"`
	// AmbiguousObservations and EgressObservations are over the run;
	// AmbiguousExceeded is set when their share is above MaxAmbiguousShare.
	AmbiguousObservations uint64 `json:"ambiguous_observations"`
	EgressObservations    uint64 `json:"egress_observations"`
	AmbiguousExceeded     bool   `json:"ambiguous_exceeded,omitempty"`
	// UDPGaps names outbound UDP destinations ("<ip>|<port>") for which byte
	// evidence exists in the run but no trusted outbound UDP decision matched
	// them (datagrams to unconnected sockets are invisible to the shadow).
	UDPGaps []string `json:"udp_gaps,omitempty"`
	// UDPGapsTruncated: more distinct destinations than the bounded list.
	UDPGapsTruncated bool `json:"udp_gaps_truncated,omitempty"`
}

// CoverageProblems returns every reason a gate report's coverage is not
// acceptable, or nil. A report without coverage (schema < 2) is a problem
// only when requireSchema is set (the live store); the offline verifier of an
// already-activated receipt passes requireSchema=false so legacy receipts
// keep verifying, while a schema-2 report is always checked in full.
func CoverageProblems(g GateReport, requireSchema bool) []string {
	if g.GateSchema < GateSchemaCoverage || g.Coverage == nil {
		if requireSchema || g.GateSchema != 0 {
			return []string{fmt.Sprintf("gate report lacks the mandatory coverage section (schema %d, need %d)", g.GateSchema, GateSchemaCoverage)}
		}
		return nil
	}
	var bad []string
	c := g.Coverage
	n := 0
	for _, e := range c.Required {
		if e.Status == CoverageNever || e.Status == "" {
			n++
		}
	}
	if n != c.Uncovered {
		bad = append(bad, "gate report coverage is inconsistent: uncovered count does not match the entries")
	}
	if n > 0 {
		bad = append(bad, fmt.Sprintf("Outbound dependency coverage INSUFFICIENT: %d required egress entr(ies) never exercised", n))
	}
	if c.AmbiguousExceeded {
		bad = append(bad, "gate report: unresolved protocol ambiguity above tolerance")
	}
	if len(c.UDPGaps) > 0 || c.UDPGapsTruncated {
		bad = append(bad, fmt.Sprintf("gate report carries %d UDP coverage gap(s)", len(c.UDPGaps)))
	}
	for i := range bad {
		bad[i] = review.CleanText(bad[i], 300)
	}
	return bad
}
