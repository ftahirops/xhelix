package cagepolicy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/review"
)

// WaiverPrefix starts the owner reason of an accepted OUTBOUND item that the
// owner declares will legitimately not be exercised during the shadow soak
// (for example a rare failover endpoint). The text after the prefix is the
// mandatory justification. The reason is part of the SIGNED review candidate,
// so a waiver is signed, and Compile copies it into the entry's
// ExerciseWaiver, so it is part of the policy bytes and hash.
//
// There is no dedicated field in the review candidate (pkg/review is outside
// this package); the prefix convention is the carrier.
const WaiverPrefix = "waive-exercise:"

// MinWaiverReasonBytes is the shortest accepted justification.
const MinWaiverReasonBytes = 8

// ExerciseWaiver is the compiled, signed per-entry waiver. It relaxes exactly
// one thing: the gate no longer HOLDS because this entry was never exercised.
// It never allows anything, never hides a would-block of the entry, and is
// void for an entry whose traffic was denied in the run (shadowgate).
type ExerciseWaiver struct {
	ItemID    string `json:"item_id"`
	Reason    string `json:"reason"`
	DecidedBy string `json:"decided_by"`
}

// waiverOf extracts a waiver from basis reasons: the first basis whose reason
// carries the prefix. A prefix with a too short justification is an error
// (never silently ignored).
func waiverOf(bs []Basis) (*ExerciseWaiver, error) {
	for _, b := range bs {
		if !hasWaiverText(b.Reason) {
			continue
		}
		r := strings.TrimSpace(b.Reason)
		why := strings.TrimSpace(r[len(WaiverPrefix):])
		if len(why) < MinWaiverReasonBytes {
			return nil, fmt.Errorf("item %s: exercise waiver needs a written justification of at least %d bytes", b.ItemID, MinWaiverReasonBytes)
		}
		return &ExerciseWaiver{ItemID: b.ItemID, Reason: review.CleanText(why, 256), DecidedBy: b.DecidedBy}, nil
	}
	return nil, nil
}

// hasWaiverText reports whether a free-text owner reason requests a waiver.
func hasWaiverText(reason string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(reason)), WaiverPrefix)
}

// WaiverInfo is the review-dossier view of one waiver.
type WaiverInfo struct {
	Entry     string `json:"entry"` // same form as CoverageEntry.Entry
	Proto     string `json:"proto"`
	ItemID    string `json:"item_id"`
	Reason    string `json:"reason"`
	DecidedBy string `json:"decided_by"`
}

// CoverageKeyName is the CoverageEntry.Entry form of a named egress entry.
func CoverageKeyName(host string, port uint16) string {
	return "name:" + host + "|" + strconv.Itoa(int(port))
}

// ExerciseWaivers lists the policy's waivers, sorted (entry, proto).
func (p Policy) ExerciseWaivers() []WaiverInfo {
	var out []WaiverInfo
	for _, e := range p.Egress {
		if e.Waiver != nil {
			out = append(out, WaiverInfo{Entry: e.IP + "|" + strconv.Itoa(int(e.Port)), Proto: e.Proto, ItemID: e.Waiver.ItemID, Reason: e.Waiver.Reason, DecidedBy: e.Waiver.DecidedBy})
		}
	}
	for _, n := range p.EgressNamed {
		if n.Waiver != nil {
			out = append(out, WaiverInfo{Entry: CoverageKeyName(n.Name, n.Port), Proto: n.Proto, ItemID: n.Waiver.ItemID, Reason: n.Waiver.Reason, DecidedBy: n.Waiver.DecidedBy})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Entry != out[j].Entry {
			return out[i].Entry < out[j].Entry
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}
