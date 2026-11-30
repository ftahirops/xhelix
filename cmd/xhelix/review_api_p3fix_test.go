package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

func expectFrom(resp reviewResponse, want tier.Tier) []string {
	var out []string
	for _, it := range resp.Items {
		if it.Tier == want && it.Owner == nil {
			out = append(out, it.ID+":"+it.EvidenceHash[:16])
		}
	}
	return out
}

// finding 1 (API): an owner item that aliases a learned item takes its tier
// on add AND on every later read, so the decision stays valid and the
// review cannot be finalised on a laundered tier.
func TestReviewOwnerAddAliasKeepsLearnedTier(t *testing.T) {
	f := newReviewFixture(t, "worker.service", false)
	unit := map[string]any{"unit": "worker"}
	f.must("start", unit)
	show := f.must("show", unit)
	var learned reviewItemView
	for _, it := range show.Items {
		if strings.Contains(it.Evidence["names"], "sync.vendor.example") {
			learned = it
		}
	}
	if learned.ID == "" || learned.Tier < tier.Warn {
		t.Fatalf("fixture must have a WARN-or-worse learned item for sync.vendor.example: %+v", learned.Tier)
	}
	own := f.must("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "egress", "host": "sync.vendor.example", "port": 443, "proto": "tcp", "reason": "vendor sync"}})
	if len(own.Items) != 1 || own.Items[0].Tier < learned.Tier {
		t.Fatalf("owner alias tiered %v, learned alias is %v", own.Items[0].Tier, learned.Tier)
	}
	after := f.must("show", unit)
	for _, it := range after.Items {
		if it.ID == own.Items[0].ID {
			if it.Tier != own.Items[0].Tier || it.Status != review.StatusAccepted {
				t.Fatalf("owner item changed tier/validity between add and show: %v %v (%s)", it.Tier, it.Status, it.StaleReason)
			}
			return
		}
	}
	t.Fatal("owner item missing from show")
}

// finding 2 (API): the signing key must belong to the signer the candidate
// was prepared for.
func TestReviewFinalizeBindsKeyToPreparedSigner(t *testing.T) {
	f := newReviewFixture(t, "worker.service", false)
	bobPub, bobPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.svc.trusted = func() map[string]ed25519.PublicKey {
		return map[string]ed25519.PublicKey{"alice": f.pub, "bob": bobPub}
	}
	unit := map[string]any{"unit": "worker"}
	f.must("start", unit)
	show := f.must("show", unit)
	f.must("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "safe", "expect": expectFrom(show, tier.Safe)})
	f.must("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "all_neutral", "expect": expectFrom(show, tier.Neutral)})
	for _, w := range itemByTier(show, tier.Warn) {
		f.must("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "items", "items": []string{w.ID}, "reason": "vendor sync API, ticket OPS-1"})
	}
	prep := f.must("prepare", map[string]any{"unit": "worker", "signer": "alice"})
	if !prep.OK || prep.Candidate == nil {
		t.Fatalf("prepare: %+v", prep.Blockers)
	}
	c := *prep.Candidate
	c.Sign(bobPriv)
	if _, err := f.call("finalize", map[string]any{"unit": "worker", "signer": "bob", "hash": c.Hash, "signature": c.Signature}); err == nil || !strings.Contains(err.Error(), "signer") {
		t.Fatalf("bob's key finalised a candidate prepared for alice: %v", err)
	}
	dir, _ := f.svc.store.CandidateDir("worker.service", f.sha)
	if cs, _ := review.ListCandidates(dir); len(cs) != 0 {
		t.Fatalf("a candidate was stored: %d", len(cs))
	}
	if rep := review.VerifyChainWith(dir, func(s string) ed25519.PublicKey {
		return map[string]ed25519.PublicKey{"alice": f.pub, "bob": bobPub}[s]
	}); rep.OK && rep.Versions != 0 {
		t.Fatalf("chain %+v", rep)
	}
}

// finding 4 (API): bulk accepts need the viewed set.
func TestReviewBulkAcceptNeedsViewedSet(t *testing.T) {
	f := newReviewFixture(t, "worker.service", false)
	unit := map[string]any{"unit": "worker"}
	f.must("start", unit)
	show := f.must("show", unit)
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "safe"}); err == nil || !strings.Contains(err.Error(), "you were shown") {
		t.Fatalf("bulk accept without the viewed set: %v", err)
	}
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "all_neutral", "expect": expectFrom(show, tier.Safe)}); err == nil {
		t.Fatal("SAFE view authorised the NEUTRAL bulk")
	}
	stale := append(expectFrom(show, tier.Safe), "deadbeefdeadbeef:0123456789abcdef")
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "safe", "expect": stale}); err == nil || !strings.Contains(err.Error(), "no longer in scope") {
		t.Fatalf("stale view accepted: %v", err)
	}
	res := f.must("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "safe", "expect": expectFrom(show, tier.Safe)})
	if len(res.Applied) != len(itemByTier(show, tier.Safe)) {
		t.Fatalf("applied %v", res.Applied)
	}
}

// finding 11e: only the typed CRITICAL-learned blocker is dropped from
// readiness; a blocker that merely contains the phrase (for example through
// an attacker-influenced incident id) is kept.
func TestReadinessOfDropsOnlyTheTypedCriticalBlocker(t *testing.T) {
	forged := "open incident x CRITICAL learned item(s) y"
	r := baseline.ProfileReadiness{Blockers: []string{forged}, CriticalItems: 0}
	if rd := readinessOf(r); len(rd.Blockers) != 1 || rd.Ready {
		t.Fatalf("a forged look-alike blocker was dropped: %+v", rd)
	}
	genuine := baseline.CriticalBlocker(2)
	r = baseline.ProfileReadiness{Blockers: []string{genuine, forged}, CriticalItems: 2}
	if rd := readinessOf(r); len(rd.Blockers) != 1 || rd.Blockers[0] != review.CleanText(forged, 256) {
		t.Fatalf("typed blocker not dropped exactly once: %+v", rd.Blockers)
	}
	// a typed count that does not match the blocker text is not trusted
	r = baseline.ProfileReadiness{Blockers: []string{genuine}, CriticalItems: 3}
	if rd := readinessOf(r); len(rd.Blockers) != 1 {
		t.Fatalf("mismatched count dropped the blocker: %+v", rd.Blockers)
	}
}

// bulk shows the unit and bulk-accepts exactly what the show listed, the way
// the CLI does.
func (f *reviewFixture) bulk(unit, scope, operator string) reviewResponse {
	f.t.Helper()
	show := f.must("show", map[string]any{"unit": unit})
	want := tier.Safe
	if scope == "all_neutral" {
		want = tier.Neutral
	}
	req := map[string]any{"unit": unit, "op": "accept", "scope": scope, "expect": expectFrom(show, want)}
	if operator != "" {
		req["operator"] = operator
	}
	return f.must("decide", req)
}
