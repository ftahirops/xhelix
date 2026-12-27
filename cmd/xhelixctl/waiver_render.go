package main

import (
	"fmt"
	"io"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// maxCoverageLines bounds the remaining-evidence listing of one report.
const maxCoverageLines = 30

// renderWaivers lists the SIGNED per-entry exercise waivers of a policy (the
// owner's statement that an entry need not be exercised by the soak). Nothing
// is printed when there are none.
func renderWaivers(w io.Writer, ws []cagepolicy.WaiverInfo) {
	if len(ws) == 0 {
		return
	}
	fmt.Fprintf(w, "  EXERCISE WAIVERS (%d): the shadow gate does not require these entries to be exercised; they stay in the policy and are still judged if used\n", len(ws))
	for _, x := range ws {
		fmt.Fprintf(w, "    %-34s %-4s item %s  decided by %s\n      reason: %s\n",
			rsan(clip(x.Entry, 34)), rsan(rdash(x.Proto)), rsan(clip(x.ItemID, 40)), rsan(rdash(clip(x.DecidedBy, 60))), rsan(clip(x.Reason, 300)))
	}
}

// renderGateCoverage summarises a gate report's required-evidence coverage and
// lists what is not covered: entries waived by the owner (with the reason)
// and entries never exercised. Covered entries are not listed.
func renderGateCoverage(w io.Writer, c *cagepolicy.GateCoverage) {
	if c == nil {
		return
	}
	var covered, waived, never int
	for _, e := range c.Required {
		switch e.Status {
		case cagepolicy.CoverageCovered:
			covered++
		case cagepolicy.CoverageWaived:
			waived++
		default:
			never++
		}
	}
	fmt.Fprintf(w, "  coverage: %d required, %d covered, %d waived, %d never exercised\n", len(c.Required), covered, waived, never)
	shown := 0
	for _, e := range c.Required {
		if e.Status == cagepolicy.CoverageCovered {
			continue
		}
		if shown++; shown > maxCoverageLines {
			fmt.Fprintf(w, "    ... %d more not shown\n", waived+never-maxCoverageLines)
			break
		}
		status := "never"
		if e.Status == cagepolicy.CoverageWaived {
			status = "waived"
		}
		fmt.Fprintf(w, "    %-7s %-34s %-4s", status, rsan(clip(e.Entry, 34)), rsan(rdash(e.Proto)))
		if e.Status == cagepolicy.CoverageWaived {
			fmt.Fprintf(w, "  owner's reason: %s", rsan(clip(e.WaiverReason, 300)))
		}
		fmt.Fprintln(w)
	}
}
