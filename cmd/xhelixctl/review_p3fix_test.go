package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

type rawHandler func(raw json.RawMessage) (any, error)

func rawDaemon(t *testing.T, h map[string]rawHandler) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "r.sock")
	srv := localapi.NewServer(sock)
	for m, fn := range h {
		fn := fn
		srv.RegisterHandler(m, func(_ context.Context, raw json.RawMessage) (any, error) { return fn(raw) })
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return sock
}

func runReview(sock string, args ...string) (string, error) {
	root := newReviewCmd()
	var out bytes.Buffer
	root.SetArgs(append(args, "--sock", sock))
	root.SilenceErrors, root.SilenceUsage = true, true
	root.SetOut(&out)
	root.SetIn(strings.NewReader(""))
	err := root.Execute()
	return out.String(), err
}

// ---- finding 10 ----

func TestRsanEscapesEveryFormatAndBidiControl(t *testing.T) {
	in := "a\u200eb\u200fc\u061cd\u200be\u2060f\ufeffg\u00adh\u202ei\u2066j\U000e0041k\u3000l"
	out := rsan(in)
	for _, r := range "\u200e\u200f\u061c\u200b\u2060\ufeff\u00ad\u202e\u2066\U000e0041" {
		if strings.ContainsRune(out, r) {
			t.Errorf("raw U+%04X survived rsan: %q", r, out)
		}
	}
	for _, want := range []string{`\u200e`, `\u061c`, `\u200b`, `\U000e0041`} {
		if !strings.Contains(out, want) {
			t.Errorf("rsan output lacks %s: %q", want, out)
		}
	}
	if rsan("plain text 日本語 ünï") != "plain text 日本語 ünï" {
		t.Error("rsan altered ordinary text")
	}
}

func TestHistoryAndFinalisedHashesAreSanitised(t *testing.T) {
	evil := "\x1b]0;pwn\x07" + strings.Repeat("a", 20)
	r := &reviewReply{Enabled: true, Unit: rvUnit}
	r.History = append(r.History, struct {
		SHA256       string         `json:"sha256"`
		Revision     int            `json:"revision"`
		Hash         string         `json:"hash"`
		PreviousHash string         `json:"previous_hash,omitempty"`
		Signer       string         `json:"signer"`
		PreparedAt   time.Time      `json:"prepared_at"`
		ReviewID     string         `json:"review_id"`
		Counts       map[string]int `json:"counts"`
	}{SHA256: rvSHA, Revision: 1, Hash: evil, PreviousHash: "\u202e" + evil, Signer: "alice", PreparedAt: rvNow})
	var b bytes.Buffer
	renderReviewHistory(&b, r)
	renderFinalised(&b, &review.Candidate{Revision: 1, Unit: rvUnit, SHA256: rvSHA, Hash: evil, PreviousHash: evil, Signer: "alice", MachineID: rvMach})
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(b.String(), bad) {
			t.Fatalf("raw %q printed: %q", bad, b.String())
		}
	}
}

func TestJSONOutputEscapesBidiAndFormatControls(t *testing.T) {
	reply := rvShowReply()
	reply.Items[1].Key = "egress:evil\u202e\u200b.example|443"
	sock := rawDaemon(t, map[string]rawHandler{"review.show": func(json.RawMessage) (any, error) { return reply, nil }})
	out, err := runReview(sock, "show", rvUnit, "--json")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range "\u202e\u200b\u200e\u2066" {
		if strings.ContainsRune(out, r) {
			t.Fatalf("raw U+%04X in --json output", r)
		}
	}
	if !strings.Contains(out, `\u202e`) || !strings.Contains(out, `\u200b`) {
		t.Fatalf("controls not escaped as \\u sequences")
	}
	var back reviewReply
	if err := json.Unmarshal([]byte(out), &back); err != nil || back.Items[1].Key != reply.Items[1].Key {
		t.Fatalf("escaped JSON no longer round-trips: %v", err)
	}
}

// ---- finding 4 (CLI) ----

func TestAcceptSafeSendsExactlyTheViewedSet(t *testing.T) {
	reply := rvShowReply()
	var decideBodies []map[string]any
	sock := rawDaemon(t, map[string]rawHandler{
		"review.show": func(json.RawMessage) (any, error) { return reply, nil },
		"review.decide": func(raw json.RawMessage) (any, error) {
			var m map[string]any
			json.Unmarshal(raw, &m)
			decideBodies = append(decideBodies, m)
			return reviewReply{Enabled: true, Applied: []string{"x"}, Blockers: []review.Blocker{}}, nil
		}})
	var safeID, neutralID string
	var wantSafe, wantNeutral []string
	for _, it := range reply.Items {
		switch it.Tier {
		case tier.Safe:
			safeID = it.ID
			wantSafe = append(wantSafe, it.ID+":"+it.EvidenceHash[:16])
		case tier.Neutral:
			neutralID = it.ID
			wantNeutral = append(wantNeutral, it.ID+":"+it.EvidenceHash[:16])
		}
	}
	out, err := runReview(sock, "accept", rvUnit, "--safe")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(decideBodies) != 1 {
		t.Fatalf("decide calls %d", len(decideBodies))
	}
	got, _ := decideBodies[0]["expect"].([]any)
	if len(got) != len(wantSafe) || got[0] != wantSafe[0] || decideBodies[0]["scope"] != "safe" {
		t.Fatalf("expected set not sent: %v", decideBodies[0])
	}
	if !strings.Contains(out, safeID) || strings.Contains(out, neutralID) {
		t.Fatalf("the CLI must print the exact ids it is about to accept (SAFE only):\n%s", out)
	}
	decideBodies = nil
	if out, err := runReview(sock, "accept", rvUnit, "--all-neutral"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	} else if !strings.Contains(out, neutralID) {
		t.Fatalf("neutral ids not printed:\n%s", out)
	}
	if got, _ := decideBodies[0]["expect"].([]any); len(got) != len(wantNeutral) || got[0] != wantNeutral[0] {
		t.Fatalf("neutral expected set not sent: %v", decideBodies[0])
	}
	// nothing in scope: no decide call at all
	reply.Items = reply.Items[:0]
	decideBodies = nil
	if _, err := runReview(sock, "accept", rvUnit, "--safe"); err == nil || len(decideBodies) != 0 {
		t.Fatalf("empty scope must be refused locally: err=%v calls=%d", err, len(decideBodies))
	}
}

// ---- finding 9c ----

func finalizeFixture(t *testing.T) (string, string, *[]string) {
	t.Helper()
	store, err := review.Open(t.TempDir(), rvMach, review.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	warn := rvItem(tier.KindEgress, "egress:203.0.113.9|443", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "active_days": "6"}, tier.Reason{Signal: "tls_no_sni", Value: "3", Effect: tier.EffectWarn})
	neutral := rvItem(tier.KindEgress, "egress:93.184.216.34|443", tier.Neutral, map[string]string{"dest": "93.184.216.34:443", "active_days": "9"})
	safe := rvItem(tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"dest": "10.0.0.5:5432", "active_days": "9"})
	snap := review.Snapshot{Unit: rvUnit, SHA256: rvSHA, Rubric: "l3.v3", MachineID: rvMach, Now: time.Now().UTC(),
		Readiness: review.Readiness{Ready: true, DaysElapsed: 10, ActiveDays: 8}, ItemLog: review.LogHead{OK: true, LastSeq: 3, Hash: strings.Repeat("c", 64)},
		Items: []review.Item{safe, neutral, warn}}
	now := time.Now().UTC()
	if _, _, err := store.Start(snap, "local-root", now); err != nil {
		t.Fatal(err)
	}
	for _, sc := range []string{review.ScopeSafe, review.ScopeAllNeutral} {
		if _, err := store.Decide(snap, review.DecideReq{Op: review.ActionAccept, Scope: sc, Expect: review.ExpectFor(snap, sc), By: "local-root"}, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Decide(snap, review.DecideReq{Op: review.ActionAccept, Scope: review.ScopeItems, ItemIDs: []string{warn.ID}, Reason: "vendor sync ticket OPS-77", By: "local-root"}, now); err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	keyPath, pub, _ := writeKey(t, keyDir, 0o600)
	var bodies []string
	sock := fakeDaemon(t, pub, store, snap, &bodies)
	return sock, keyPath, &bodies
}

func TestFinalizeShowsSummaryAndRequiresConfirmation(t *testing.T) {
	sock, keyPath, bodies := finalizeFixture(t)
	out, err := runReview(sock, "finalize", rvUnit, "--key", keyPath, "--signer", "alice")
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("finalize signed without confirmation: err=%v\n%s", err, out)
	}
	if len(*bodies) != 1 {
		t.Fatalf("daemon calls %d: only prepare may happen before the owner confirms", len(*bodies))
	}
	for _, want := range []string{"SAFE", "NEUTRAL", "WARN", "accepted 3", "vendor sync ticket OPS-77", "203.0.113.9", "93.184.216.34"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	// with --yes it signs and finalises
	out, err = runReview(sock, "finalize", rvUnit, "--key", keyPath, "--signer", "alice", "--yes")
	if err != nil || !strings.Contains(out, "Finalised review candidate v1") {
		t.Fatalf("with --yes: %v\n%s", err, out)
	}
}

// finding 9a (CLI): a correctly signed candidate that lists a CRITICAL item
// as accepted must not verify.
func TestVerifyRejectsSignedCandidateThatBreaksTheRules(t *testing.T) {
	keyDir := t.TempDir()
	_, pub, priv := writeKey(t, keyDir, 0o600)
	crit := rvItem(tier.KindEgress, "egress:198.51.100.66|443", tier.Critical, map[string]string{"dest": "198.51.100.66:443"})
	ci := review.CandItem{ID: crit.ID, Kind: crit.Kind, Key: crit.Key, Tier: tier.Critical, Rubric: crit.Rubric, EvidenceHash: crit.EvidenceHash,
		Action: review.ActionAccept, Mode: review.ModeExplicit, DecidedBy: "alice", Disposition: "accepted"}
	c := review.Candidate{Format: review.CandidateFormat, Version: review.FormatVersion, Unit: rvUnit, SHA256: rvSHA, Rubric: "l3.v3", Revision: 1, ReviewID: "r1", MachineID: rvMach,
		CreatedAt: rvNow, PreparedAt: rvNow, SignWindows: 900, Readiness: review.Readiness{Ready: true, DaysElapsed: 10, ActiveDays: 8},
		ItemLog: review.LogHead{OK: true}, DecisionLogHead: review.LogHead{OK: true},
		Accepted: []review.CandItem{ci}, Rejected: []review.CandItem{}, Deferred: []review.CandItem{}, OwnerAdded: []review.CandItem{},
		Counts: map[string]int{"accepted": 1, "CRITICAL:accepted": 1, "total": 1, "owner_added": 0}, Signer: "alice"}
	if err := c.Sign(priv); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	path := filepath.Join(t.TempDir(), "candidate-v0001.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(keyDir, "alice.pub")
	os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
	out, err := runReview("/nonexistent.sock", "verify", path, "--pub", pubFile)
	if err == nil || !strings.Contains(out, "FAILED") {
		t.Fatalf("a signed candidate with a CRITICAL accepted item verified: %v\n%s", err, out)
	}
}
