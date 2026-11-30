package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

const (
	rvUnit = "web.service"
	rvSHA  = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
	rvMach = "machine:0123456789abcdef0123456789abcdef"
)

var rvNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func rvItem(kind tier.Kind, key string, t tier.Tier, ev map[string]string, rs ...tier.Reason) review.Item {
	it := review.Item{Kind: kind, Key: key, Tier: t, Rubric: "l3.v3", Reasons: rs, Evidence: ev, FirstSeen: rvNow.AddDate(0, 0, -10), LastSeen: rvNow}
	it.Finish()
	return it
}

func rvRows(items ...review.Item) []reviewItemRow {
	var out []reviewItemRow
	for _, it := range items {
		row := reviewItemRow{Item: it, Status: review.StatusUndecided, Preselected: it.Tier == tier.Safe, Locked: it.Tier == tier.Critical}
		if it.Tier == tier.Critical {
			row.Status = review.StatusLocked
		}
		it.Badges = review.Badges(it, rvNow)
		row.Item = it
		out = append(out, row)
	}
	return out
}

func rvShowReply() *reviewReply {
	esc := "evil\x1b[2J\x1b]0;pwned\x07.example.com"
	items := rvRows(
		rvItem(tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"dest": "10.0.0.5:5432", "bytes_out": "2048", "bytes_in": "9000", "active_days": "9"}),
		rvItem(tier.KindEgress, "egress:93.184.216.34|443", tier.Neutral, map[string]string{"dest": "93.184.216.34:443", "names": esc, "snis": "a‮b.example", "active_days": "2"}),
		rvItem(tier.KindEgress, "egress:203.0.113.9|443", tier.Warn, map[string]string{"dest": "203.0.113.9:443", "active_days": "6"}, tier.Reason{Signal: "tls_no_sni", Value: "3\x1b[31m", Effect: tier.EffectWarn}),
		rvItem(tier.KindEgress, "egress:198.51.100.66|443", tier.Critical, map[string]string{"dest": "198.51.100.66:443"}, tier.Reason{Signal: "intel_threat_list", Value: "feodo", Effect: tier.EffectCritical}),
	)
	items[3].IncidentID = "INC-7\x1b[0m"
	// a buggy or compromised daemon could send raw control bytes: the CLI
	// must sanitise on its own (defence in depth), so bypass Finish here
	items[1].Evidence["names"], items[1].Evidence["snis"] = esc, "a\u202eb.example"
	items[1].FirstSeen = rvNow.AddDate(0, 0, -1)
	items[1].Badges = review.Badges(items[1].Item, rvNow)
	return &reviewReply{Enabled: true, Unit: rvUnit, SHA256: rvSHA, Rubric: "l3.v3", Active: true,
		Meta:      &review.Meta{ID: "0123456789abcdef", StartedAt: rvNow, StartedBy: "local-root", MachineID: rvMach},
		Readiness: &review.Readiness{Ready: true, DaysElapsed: 10.1, ActiveDays: 8, ObservedDays: 9},
		Counts:    map[string]int{"SAFE": 1, "NEUTRAL": 1, "WARN": 1, "CRITICAL": 1}, Status: map[string]int{"undecided": 3, "locked": 1}, Items: items,
		Blockers: []review.Blocker{{Code: "critical", Message: "1 CRITICAL item(s) are LOCKED", Items: []string{items[3].ID}}}}
}

func TestRenderReviewShowSanitisedGolden(t *testing.T) {
	var b bytes.Buffer
	renderReviewShow(&b, rvShowReply(), false)
	out := b.String()
	t.Logf("\n%s", out)
	for _, bad := range []string{"\x1b", "\x07", "‮", "\r"} {
		if strings.Contains(out, bad) {
			t.Fatalf("raw %q leaked into the terminal output", bad)
		}
	}
	for _, want := range []string{
		"Readiness READY", "[x]", "LOCKED", "LOCKED — NEVER ALLOWED", "CRITICAL", "SAFE", "NEUTRAL", "WARN",
		`evil\x1b[2J\x1b]0;pwned\x07.example.com`, `a\u202eb.example`, "observed_recently", "[critical]", "INC-7",
		"tls_no_sni = 3", "intel_threat_list = feodo", "10.0.0.5:5432", "2048/9000",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	// SAFE rows are pre-selected, NEUTRAL/WARN rows are not
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, " SAFE ") && strings.Contains(line, "egress"):
			if !strings.Contains(line, "[x]") {
				t.Errorf("SAFE not pre-selected: %q", line)
			}
		case (strings.Contains(line, " NEUTRAL ") || strings.Contains(line, " WARN ")) && strings.Contains(line, "egress"):
			if strings.Contains(line, "[x]") || strings.Contains(line, "[A]") {
				t.Errorf("NEUTRAL/WARN pre-selected: %q", line)
			}
		}
	}
}

func TestRenderReviewCheckAndHistorySanitised(t *testing.T) {
	var b bytes.Buffer
	renderBlockers(&b, []review.Blocker{{Code: "readiness", Message: "learning duration 3 days\x1b[2J < 7", Items: []string{"abc\x1b"}}})
	r := &reviewReply{Enabled: true, Unit: "u\x1b.service", Active: true, Meta: &review.Meta{ID: "i", StartedAt: rvNow}}
	r.History = append(r.History, struct {
		SHA256       string         `json:"sha256"`
		Revision     int            `json:"revision"`
		Hash         string         `json:"hash"`
		PreviousHash string         `json:"previous_hash,omitempty"`
		Signer       string         `json:"signer"`
		PreparedAt   time.Time      `json:"prepared_at"`
		ReviewID     string         `json:"review_id"`
		Counts       map[string]int `json:"counts"`
	}{SHA256: rvSHA, Revision: 2, Hash: strings.Repeat("a", 64), PreviousHash: strings.Repeat("b", 64), Signer: "al\x1bice", PreparedAt: rvNow, Counts: map[string]int{"accepted": 3, "not_allowed": 1}})
	renderReviewHistory(&b, r)
	if strings.Contains(b.String(), "\x1b") || !strings.Contains(b.String(), `\x1b`) || !strings.Contains(b.String(), "v2") {
		t.Fatalf("history/blockers output %q", b.String())
	}
}

func TestReviewDecideFlagRules(t *testing.T) {
	sock := "/nonexistent.sock"
	run := func(args ...string) error {
		root := newReviewCmd()
		root.SetArgs(append(args, "--sock", sock))
		root.SilenceErrors, root.SilenceUsage = true, true
		root.SetOut(&bytes.Buffer{})
		return root.Execute()
	}
	for _, args := range [][]string{
		{"accept", "web", "--safe", "abcdef"},        // bulk takes no ids
		{"accept", "web", "--safe", "--all-neutral"}, // never both
		{"accept", "web"},                            // no ids, no bulk flag
		{"reject", "web", "--safe"},                  // bulk only for accept
		{"defer", "web", "--all-neutral"},
	} {
		err := run(args...)
		if err == nil || strings.Contains(err.Error(), "dial") {
			t.Errorf("%v: expected a usage refusal before any daemon call, got %v", args, err)
		}
	}
	// `--all-neutral` is never implied: accept with only ids sends scope=items
	if err := run("accept", "web", "abcdef"); err == nil || !strings.Contains(err.Error(), "dial") {
		t.Fatalf("plain accept must reach the daemon call: %v", err)
	}
}

func writeKey(t *testing.T, dir string, mode os.FileMode) (string, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := filepath.Join(dir, "op.key")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(priv)), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
	return p, pub, priv
}

func TestLoadReviewKeyChecks(t *testing.T) {
	dir := t.TempDir()
	p, _, _ := writeKey(t, dir, 0o600)
	if _, err := loadReviewKey(p); err != nil {
		t.Fatalf("good key: %v", err)
	}
	os.Chmod(p, 0o640)
	if _, err := loadReviewKey(p); err == nil || !strings.Contains(err.Error(), "too open") {
		t.Fatalf("group-readable key accepted: %v", err)
	}
	os.Chmod(p, 0o644)
	if _, err := loadReviewKey(p); err == nil {
		t.Fatal("world-readable key accepted")
	}
	os.Chmod(p, 0o600)
	link := filepath.Join(dir, "link.key")
	os.Symlink(p, link)
	if _, err := loadReviewKey(link); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlinked key accepted: %v", err)
	}
	bad := filepath.Join(dir, "bad.key")
	os.WriteFile(bad, []byte("not a key"), 0o600)
	if _, err := loadReviewKey(bad); err == nil {
		t.Fatal("garbage key accepted")
	}
	big := filepath.Join(dir, "big.key")
	os.WriteFile(big, bytes.Repeat([]byte("A"), 5000), 0o600)
	if _, err := loadReviewKey(big); err == nil {
		t.Fatal("oversized key file accepted")
	}
	if _, err := loadReviewKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing key accepted")
	}
}

// fakeDaemon serves review.prepare/finalize from a real review.Store with a
// fixed snapshot, recording every request body so the test can prove the
// private key never travels.
func fakeDaemon(t *testing.T, pub ed25519.PublicKey, store *review.Store, snap review.Snapshot, bodies *[]string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "d.sock")
	srv := localapi.NewServer(sock)
	type req struct {
		Unit, SHA, Signer, Hash, Signature string
		AllowDeferred                      bool `json:"allow_deferred"`
	}
	dec := func(raw json.RawMessage) req {
		*bodies = append(*bodies, string(raw))
		var m map[string]any
		json.Unmarshal(raw, &m)
		str := func(k string) string { s, _ := m[k].(string); return s }
		ad, _ := m["allow_deferred"].(bool)
		return req{Unit: str("unit"), Signer: str("signer"), Hash: str("hash"), Signature: str("signature"), AllowDeferred: ad}
	}
	srv.RegisterHandler("review.prepare", func(_ context.Context, raw json.RawMessage) (any, error) {
		r := dec(raw)
		c, st, err := store.Prepare(snap, r.AllowDeferred, r.Signer, time.Now().UTC())
		if err != nil {
			if be, ok := err.(*review.BlockedError); ok {
				return reviewReply{Enabled: true, Blockers: be.Report.Blockers}, nil
			}
			return nil, err
		}
		_ = st
		return reviewReply{Enabled: true, Candidate: &c, OK: true, Blockers: []review.Blocker{}}, nil
	})
	srv.RegisterHandler("review.finalize", func(_ context.Context, raw json.RawMessage) (any, error) {
		r := dec(raw)
		c, err := store.Commit(snap, r.Hash, r.Signature, "alice", pub, r.AllowDeferred, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		return reviewReply{Enabled: true, Candidate: &c, OK: true, Blockers: []review.Blocker{}}, nil
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return sock
}

func TestReviewFinalizeCLISignsLocallyAndVerifiesOffline(t *testing.T) {
	store, err := review.Open(t.TempDir(), rvMach, review.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap := review.Snapshot{Unit: rvUnit, SHA256: rvSHA, Rubric: "l3.v3", MachineID: rvMach, Now: time.Now().UTC(),
		Readiness: review.Readiness{Ready: true, DaysElapsed: 10, ActiveDays: 8}, ItemLog: review.LogHead{OK: true, LastSeq: 3, Hash: strings.Repeat("c", 64)},
		Items: []review.Item{rvItem(tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"dest": "10.0.0.5:5432"})}}
	if _, _, err := store.Start(snap, "local-root", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Decide(snap, review.DecideReq{Op: review.ActionAccept, Scope: review.ScopeSafe, Expect: review.ExpectFor(snap, review.ScopeSafe), By: "local-root"}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	keyPath, pub, priv := writeKey(t, keyDir, 0o600)
	var bodies []string
	sock := fakeDaemon(t, pub, store, snap, &bodies)

	run := func(args ...string) (string, error) {
		root := newReviewCmd()
		var out bytes.Buffer
		root.SetArgs(append(args, "--sock", sock))
		root.SilenceErrors, root.SilenceUsage = true, true
		root.SetOut(&out)
		err := root.Execute()
		return out.String(), err
	}
	// a too-open key never reaches the daemon
	os.Chmod(keyPath, 0o644)
	if _, err := run("finalize", rvUnit, "--key", keyPath, "--signer", "alice"); err == nil || len(bodies) != 0 {
		t.Fatalf("open key: err=%v daemon calls=%d", err, len(bodies))
	}
	os.Chmod(keyPath, 0o600)
	out, err := run("finalize", rvUnit, "--key", keyPath, "--signer", "alice", "--yes")
	if err != nil {
		t.Fatalf("finalize: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
	if !strings.Contains(out, "Finalised review candidate v1") || !strings.Contains(out, "nothing was enforced or applied") {
		t.Fatalf("output %q", out)
	}
	if len(bodies) != 2 {
		t.Fatalf("expected prepare+finalize, got %d calls", len(bodies))
	}
	for _, b := range bodies {
		if strings.Contains(b, base64.StdEncoding.EncodeToString(priv)) || strings.Contains(b, base64.StdEncoding.EncodeToString(priv.Seed())) {
			t.Fatalf("private key sent to the daemon: %s", b)
		}
	}
	// offline verify with the public key (a file in trusted-keys.d format)
	pubFile := filepath.Join(keyDir, "alice.pub")
	os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
	dir, _ := store.CandidateDir(rvUnit, rvSHA)
	cand := filepath.Join(dir, "candidate-v0001.json")
	out, err = run("verify", cand, "--pub", pubFile, "--chain", "--machine", rvMach)
	if err != nil || !strings.Contains(out, "OK: candidate v1") || !strings.Contains(out, "signature valid") || !strings.Contains(out, "ok=true versions=1") {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
	// the public key as a literal also works; a wrong key fails
	if _, err := run("verify", cand, "--pub", base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if out, err := run("verify", cand, "--pub", base64.StdEncoding.EncodeToString(other)); err == nil || !strings.Contains(out, "FAILED") {
		t.Fatalf("wrong key verified: %v %s", err, out)
	}
	if out, err := run("verify", cand, "--pub", pubFile, "--machine", "machine:ffffffffffffffffffffffffffffffff"); err == nil || !strings.Contains(out, "bound to machine") {
		t.Fatalf("machine binding not checked: %v %s", err, out)
	}
	// tamper with a copy: flip the decided_by of the accepted item
	raw, _ := os.ReadFile(cand)
	tampered := filepath.Join(t.TempDir(), "candidate-v0001.json")
	os.WriteFile(tampered, []byte(strings.Replace(string(raw), `"mode": "bulk_safe"`, `"mode": "explicit"`, 1)), 0o600)
	if out, err := run("verify", tampered, "--pub", pubFile); err == nil || !strings.Contains(out, "FAILED") {
		t.Fatalf("tampered candidate verified: %v %s", err, out)
	}
	// offline decision-log verification
	if out, err := run("verify", "--log-dir", store.LogDir()); err != nil || !strings.Contains(out, "ok=true") {
		t.Fatalf("log verify: %v %s", err, out)
	}
	// a candidate file with extra fields or trailing data is refused
	junk := filepath.Join(t.TempDir(), "junk.json")
	os.WriteFile(junk, append(raw, []byte(`{"x":1}`)...), 0o600)
	if _, err := run("verify", junk, "--pub", pubFile); err == nil {
		t.Fatal("trailing data accepted")
	}
}
