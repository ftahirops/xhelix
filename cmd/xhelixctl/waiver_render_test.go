package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func waiverCoverage() *cagepolicy.GateCoverage {
	seen := shT0
	return &cagepolicy.GateCoverage{Uncovered: 1, Required: []cagepolicy.CoverageEntry{
		{Kind: "egress", Entry: "203.0.113.5|443", Proto: "tcp", Status: cagepolicy.CoverageCovered, Observations: 9, LastObserved: &seen},
		{Kind: "egress", Entry: "name:api.example.com|443", Proto: "tcp", Status: cagepolicy.CoverageWaived, WaiverReason: "monthly batch job, not due in the soak"},
		{Kind: "egress", Entry: "203.0.113.9|25", Proto: "tcp", Status: cagepolicy.CoverageNever},
	}}
}

// The shadow report lists waived entries with the owner's reason, apart from
// the entries that were never exercised.
func TestShadowStatusShowsWaivedCoverage(t *testing.T) {
	st := benignStatus()
	st.Report.Coverage = waiverCoverage()
	var b bytes.Buffer
	renderShadowStatus(&b, st, false)
	out := b.String()
	for _, want := range []string{"coverage: 3 required, 1 covered, 1 waived, 1 never exercised",
		"waived", "name:api.example.com|443", "monthly batch job, not due in the soak", "never", "203.0.113.9|25"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "203.0.113.5|443") {
		t.Errorf("a covered entry must not be listed as remaining evidence:\n%s", out)
	}
}

func TestShadowStatusWaiverTextIsNeutralised(t *testing.T) {
	st := benignStatus()
	st.Report.Coverage = waiverCoverage()
	st.Report.Coverage.Required[1].WaiverReason = "x\x1b[31mRED‮evil​"
	var b bytes.Buffer
	renderShadowStatus(&b, st, false)
	for _, r := range b.String() {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			t.Fatalf("raw control rune %U reached the terminal: %q", r, b.String())
		}
	}
}

func TestPolicyReviewListsExerciseWaivers(t *testing.T) {
	ws := []cagepolicy.WaiverInfo{{Entry: "name:api.example.com|443", Proto: "tcp", ItemID: "it-7", Reason: "waive: monthly job", DecidedBy: "owner@host"}}
	var b bytes.Buffer
	renderWaivers(&b, ws)
	out := b.String()
	for _, want := range []string{"EXERCISE WAIVERS (1)", "name:api.example.com|443", "tcp", "it-7", "monthly job", "owner@host"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	b.Reset()
	renderWaivers(&b, nil)
	if b.Len() != 0 {
		t.Errorf("no waivers must print nothing: %q", b.String())
	}
	_ = time.Second
}
