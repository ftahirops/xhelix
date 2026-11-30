package main

import (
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

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

const reviewTestMachine = "machine:0123456789abcdef0123456789abcdef"

var reviewAllSources = baseline.UnitSigTLSNoSNI | baseline.UnitSigCDNFronting | baseline.UnitSigBeacon | baseline.UnitSigIMDSUnexpected |
	baseline.UnitSigIntelBadIP | baseline.UnitSigRevshell | baseline.UnitSigWebshell | baseline.UnitSigYara | baseline.UnitSigLolbinMedium |
	baseline.UnitSigLolbinHigh | baseline.UnitSigShmExec | baseline.UnitSigDNSAttribution

type reviewFixture struct {
	t      *testing.T
	ul     *unitLearning
	scorer *baseline.Scorer
	client *localapi.Client
	svc    *reviewService
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	now    time.Time
	sha    string
}

// newReviewFixture builds 8 days of complete windows for unit with the given
// extra (bare-IP beacon => CRITICAL) behaviour, runs the tier engine and
// serves review.* on a temp socket. Nothing outside temp dirs is touched.
func newReviewFixture(t *testing.T, unit string, critical bool) *reviewFixture {
	t.Helper()
	base := t.TempDir()
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: base})
	ul, err := newUnitLearning(config.BaselineUnitLearningConfig{Enabled: true}, base, nil, nil, scorer, nil)
	if err != nil || ul == nil {
		t.Fatalf("init %v", err)
	}
	now := time.Now().UTC()
	sha := strings.Repeat("cd", 32)
	mk := func(src, sig baseline.UnitSignal, dns string) baseline.UnitObservation {
		return baseline.UnitObservation{CGroupClass: "system", Unit: unit, CGroupPath: "/system.slice/" + unit, ExeSHA256: sha, ExePath: "/opt/worker/bin/worker",
			SignalSources: src, Signals: sig, DNSName: dns, FlowKnown: dns != ""}
	}
	connect := func(at time.Time, ip, port, sp string) model.Event {
		ev := model.NewEvent("ebpf.net", model.SeverityInfo)
		ev.PID, ev.Time = 9, at
		ev.Tags["kind"], ev.Tags["dst_ip"], ev.Tags["dst_port"], ev.Tags["src_port"] = "net_connect", ip, port, sp
		return ev
	}
	for k := 7; k >= 0; k-- {
		h := now.Truncate(time.Hour).Add(-5 * time.Hour).Add(-time.Duration(k) * 24 * time.Hour)
		ul.agg.RecordLossSample(baseline.LossSample{At: h.Add(-time.Second), Counters: map[string]uint64{"sensor:ebpf": 0}})
		ul.agg.ObserveUnit(connect(h.Add(5*time.Minute), "10.0.0.5", "5432", "4000"), mk(reviewAllSources, 0, ""))
		ul.agg.ObserveUnit(connect(h.Add(6*time.Minute), "93.184.216.34", "443", "4001"), mk(reviewAllSources, 0, "api.example.com"))
		ul.agg.ObserveUnit(connect(h.Add(7*time.Minute), "198.18.0.9", "443", "4002"), mk(reviewAllSources, baseline.UnitSigBeacon, "sync.vendor.example"))
		if critical {
			ul.agg.ObserveUnit(connect(h.Add(8*time.Minute), "203.0.113.66", "443", "4003"), mk(reviewAllSources, baseline.UnitSigBeacon, ""))
		}
		ul.agg.RecordLossSample(baseline.LossSample{At: h.Add(2 * time.Hour), Counters: map[string]uint64{"sensor:ebpf": 0}})
		ul.agg.RecordLossSample(baseline.LossSample{At: h.Add(4 * time.Hour), Counters: map[string]uint64{"sensor:ebpf": 0}})
		ul.store.WriteSync(ul.agg.FlushReady(h.Add(4 * time.Hour)))
	}
	ul.store.Stop()

	env := newTierEnv(nil)
	// Offline stubs so a private database connection can reach SAFE: a
	// package-owned binary and a "no listing, ranked" reputation answer.
	env.PackageOwned = func(string, string) (tier.Tri, string) { return tier.Yes, "dpkg:test" }
	env.PrefetchOwnership = nil
	env.Reputation = func(string, []string) *tier.Reputation { return &tier.Reputation{Ranked: true, Strength: "none"} }
	runner := newTierRunner(ul, env, scorer, func(model.Alert) {}, nil)
	if runner == nil || runner.Log == nil {
		t.Fatalf("runner %+v", runner)
	}
	unitTierState.Store(&unitTiering{runner: runner, env: env, dir: ul.dir})
	t.Cleanup(func() { unitTierState.Store(nil) })
	runner.Run(now)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var lookup baseline.IncidentLookup = scorer.OpenLearningIncidentIDs
	st, err := review.Open(filepath.Join(ul.dir, reviewSubdir), reviewTestMachine, review.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	svc := &reviewService{store: st, u: ul, lookup: lookup, acquire: newUnitAPILimiter(2), machine: reviewTestMachine, now: func() time.Time { return time.Now().UTC() },
		trusted: func() map[string]ed25519.PublicKey { return map[string]ed25519.PublicKey{"alice": pub} }}
	sock := filepath.Join(t.TempDir(), "api.sock")
	srv := localapi.NewServer(sock)
	registerReviewHandlers(srv, svc, true, "", nil)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	client, err := localapi.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return &reviewFixture{t: t, ul: ul, scorer: scorer, client: client, svc: svc, pub: pub, priv: priv, now: now, sha: sha}
}

func (f *reviewFixture) call(method string, req map[string]any) (reviewResponse, error) {
	var resp reviewResponse
	err := f.client.Call("review."+method, req, &resp)
	return resp, err
}

func (f *reviewFixture) must(method string, req map[string]any) reviewResponse {
	f.t.Helper()
	resp, err := f.call(method, req)
	if err != nil {
		f.t.Fatalf("review.%s: %v", method, err)
	}
	return resp
}

func itemByTier(resp reviewResponse, t tier.Tier) []reviewItemView {
	var out []reviewItemView
	for _, it := range resp.Items {
		if it.Tier == t {
			out = append(out, it)
		}
	}
	return out
}

func TestReviewEndToEndSyntheticUnit(t *testing.T) {
	f := newReviewFixture(t, "worker.service", false)
	unit := map[string]any{"unit": "worker"}
	// 1. start + show: tiers, readiness, nothing pre-accepted
	st := f.must("start", unit)
	if !st.Created || st.Meta == nil || st.Meta.MachineID != reviewTestMachine || !st.Readiness.Ready {
		t.Fatalf("start %+v", st)
	}
	if again := f.must("start", unit); again.Created || again.Meta.ID != st.Meta.ID {
		t.Fatal("start must resume the active review")
	}
	show := f.must("show", unit)
	safe, neutral, warn := itemByTier(show, tier.Safe), itemByTier(show, tier.Neutral), itemByTier(show, tier.Warn)
	t.Logf("tiers: SAFE=%d NEUTRAL=%d WARN=%d CRITICAL=%d items=%d", len(safe), len(neutral), len(warn), len(itemByTier(show, tier.Critical)), len(show.Items))
	if len(safe) < 1 || len(neutral) < 1 || len(warn) < 1 || len(itemByTier(show, tier.Critical)) != 0 {
		t.Fatalf("fixture must yield SAFE, NEUTRAL and WARN items: %d/%d/%d", len(safe), len(neutral), len(warn))
	}
	for _, it := range show.Items {
		if it.Status != review.StatusUndecided {
			t.Fatalf("%s pre-decided: %s", it.Key, it.Status)
		}
		if it.Preselected != (it.Tier == tier.Safe) {
			t.Fatalf("only SAFE is pre-selected: %s %v", it.Tier, it.Preselected)
		}
	}
	if len(show.Blockers) == 0 {
		t.Fatal("nothing decided yet must block")
	}
	// 2. rules via the API
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "items", "items": []string{warn[0].ID}}); err == nil || !strings.Contains(err.Error(), "written per-item reason") {
		t.Fatalf("WARN accept without reason: %v", err)
	}
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "items", "items": []string{neutral[0].ID}, "operator": "mallory"}); err == nil || !strings.Contains(err.Error(), "not a trusted key id") {
		t.Fatalf("untrusted operator: %v", err)
	}
	res := f.bulk("worker", "safe", "")
	if len(res.Applied) != len(safe) {
		t.Fatalf("confirm safe applied %v", res.Applied)
	}
	if after := f.must("show", unit); len(itemByTier(after, tier.Neutral)) != len(neutral) || after.Status["accepted"] != len(safe) {
		t.Fatalf("SAFE confirmation touched other tiers: %+v", after.Status)
	}
	f.bulk("worker", "all_neutral", "alice")
	for _, w := range warn {
		f.must("decide", map[string]any{"unit": "worker", "op": "accept", "scope": "items", "items": []string{w.ID}, "reason": "vendor sync API, ticket OPS-1"})
	}
	// 3. owner-added items: tiered by the same rubric, never SAFE without evidence, reason required
	own := f.must("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "egress", "host": "payments.example.com", "port": 443, "proto": "tcp", "reason": "payments provider"}})
	if len(own.Items) != 1 || own.Items[0].Tier == tier.Safe || own.Items[0].Tier == tier.Critical || own.Items[0].Owner == nil {
		t.Fatalf("owner item %+v", own.Items)
	}
	if _, err := f.call("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "egress", "host": "payments2.example.com", "port": 443, "proto": "tcp"}}); err == nil {
		t.Fatal("owner item without a reason")
	}
	if _, err := f.call("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "listen", "port": 70000, "proto": "tcp", "reason": "x"}}); err == nil {
		t.Fatal("bad port")
	}
	f.must("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "listen", "port": 8080, "proto": "tcp", "reason": "metrics"}})
	f.must("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "file", "op": "write", "class": "webroot", "reason": "uploads"}})
	f.must("add_own", map[string]any{"unit": "worker", "own": map[string]any{"kind": "exec", "path": "/usr/bin/convert", "exec_sha256": strings.Repeat("ee", 32), "reason": "thumbnails"}})
	if f.must("check", unit).OK == false {
		t.Fatalf("check blockers: %+v", f.must("check", unit).Blockers)
	}
	// 4. finalize: prepare -> sign (key only in this test process) -> finalize
	prep := f.must("prepare", map[string]any{"unit": "worker", "signer": "alice"})
	if !prep.OK || prep.Candidate == nil || prep.Candidate.Revision != 1 || len(prep.Candidate.OwnerAdded) != 4 {
		t.Fatalf("prepare %+v blockers %+v", prep.OK, prep.Blockers)
	}
	c := *prep.Candidate
	if err := c.Sign(f.priv); err != nil {
		t.Fatal(err)
	}
	// untrusted signer id is refused even with a valid signature
	if _, err := f.call("finalize", map[string]any{"unit": "worker", "signer": "mallory", "hash": c.Hash, "signature": c.Signature}); err == nil {
		t.Fatal("untrusted signer finalised")
	}
	// a signature by another key is refused
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged := c
	forged.Sign(otherPriv)
	if _, err := f.call("finalize", map[string]any{"unit": "worker", "signer": "alice", "hash": c.Hash, "signature": forged.Signature}); err == nil {
		t.Fatal("forged signature finalised")
	}
	// (the failed attempts consumed the prepared candidate: prepare again)
	prep = f.must("prepare", map[string]any{"unit": "worker", "signer": "alice"})
	c = *prep.Candidate
	c.Sign(f.priv)
	fin := f.must("finalize", map[string]any{"unit": "worker", "signer": "alice", "hash": c.Hash, "signature": c.Signature})
	if !fin.OK || fin.Candidate == nil || fin.Candidate.Hash != c.Hash {
		t.Fatalf("finalize %+v", fin)
	}
	// replay of the same signature is refused
	if _, err := f.call("finalize", map[string]any{"unit": "worker", "signer": "alice", "hash": c.Hash, "signature": c.Signature}); err == nil {
		t.Fatal("replayed finalize accepted")
	}
	// 5. history + verify (daemon side) and offline verify of the stored file
	h := f.must("history", unit)
	if len(h.History) != 1 || h.History[0].Hash != c.Hash || h.Active {
		t.Fatalf("history %+v", h)
	}
	if v := f.must("verify", unit); !v.OK || v.Verify == nil || !v.Verify.DecisionLog.OK || len(v.Verify.Chains) != 1 || !v.Verify.Chains[0].OK {
		t.Fatalf("verify %+v", v.Verify)
	}
	dir, _ := f.svc.store.CandidateDir("worker.service", f.sha)
	loaded, err := review.LoadCandidate(filepath.Join(dir, "candidate-v0001.json"))
	if err != nil || loaded.VerifySignature(f.pub) != nil {
		t.Fatalf("offline verify %v", err)
	}
	if loaded.Readiness.ActiveDays < 5 || loaded.Readiness.DaysElapsed < 7 || loaded.ItemLog.LastSeq == 0 || loaded.DecisionLogHead.LastSeq == 0 {
		t.Fatalf("candidate bindings %+v", loaded)
	}
	// no private material in the candidate
	raw, _ := os.ReadFile(filepath.Join(dir, "candidate-v0001.json"))
	if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(f.priv)) || strings.Contains(string(raw), "PRIVATE") {
		t.Fatal("private key material in a candidate")
	}
	// 6. a second review supersedes with previous_hash
	f.must("start", unit)
	f.bulk("worker", "safe", "")
	f.bulk("worker", "all_neutral", "")
	for _, w := range warn {
		f.must("decide", map[string]any{"unit": "worker", "op": "reject", "scope": "items", "items": []string{w.ID}})
	}
	prep = f.must("prepare", map[string]any{"unit": "worker", "signer": "alice"})
	c2 := *prep.Candidate
	if c2.Revision != 2 || c2.PreviousHash != c.Hash || len(c2.Rejected) != len(warn) {
		t.Fatalf("v2 %+v", c2)
	}
}

func TestReviewCriticalUnitCanNeverFinalize(t *testing.T) {
	f := newReviewFixture(t, "bad.service", true)
	unit := map[string]any{"unit": "bad"}
	f.must("start", unit)
	show := f.must("show", unit)
	crit := itemByTier(show, tier.Critical)
	if len(crit) != 1 || !crit[0].Locked || crit[0].Status != review.StatusLocked || crit[0].IncidentID == "" {
		t.Fatalf("critical item %+v", crit)
	}
	if _, err := f.call("decide", map[string]any{"unit": "bad", "op": "accept", "scope": "items", "items": []string{crit[0].ID}, "reason": "trust me"}); err == nil || !strings.Contains(err.Error(), "LOCKED") {
		t.Fatalf("critical accept: %v", err)
	}
	// the owner cannot add the same destination either: it is sticky CRITICAL
	// under the same rubric, so the owner-added item is refused
	if _, err := f.call("add_own", map[string]any{"unit": "bad", "own": map[string]any{"kind": "egress", "host": "203.0.113.66", "port": 443, "proto": "tcp", "reason": "I need it"}}); err == nil || !strings.Contains(err.Error(), "CRITICAL") {
		t.Fatalf("owner-added CRITICAL item: %v", err)
	}
	f.bulk("bad", "safe", "")
	f.bulk("bad", "all_neutral", "")
	f.must("decide", map[string]any{"unit": "bad", "op": "reject", "scope": "items", "items": []string{crit[0].ID}})
	prep := f.must("prepare", map[string]any{"unit": "bad", "signer": "alice"})
	if prep.OK || prep.Candidate != nil {
		t.Fatal("candidate prepared with a CRITICAL item")
	}
	codes := map[string]bool{}
	for _, b := range prep.Blockers {
		codes[b.Code] = true
	}
	if !codes["critical"] || !codes["open_incident"] {
		t.Fatalf("blockers %+v", prep.Blockers)
	}
	// finalize with any hash fails
	if _, err := f.call("finalize", map[string]any{"unit": "bad", "signer": "alice", "hash": strings.Repeat("0", 64), "signature": "AAAA"}); err == nil {
		t.Fatal("finalize on a blocked review")
	}
}

func TestReviewAPIBoundsAndRootOnlyShape(t *testing.T) {
	f := newReviewFixture(t, "worker.service", false)
	f.must("start", map[string]any{"unit": "worker"})
	many := make([]string, review.MaxBatchItems+1)
	for i := range many {
		many[i] = "abcdef"
	}
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "reject", "scope": "items", "items": many}); err == nil {
		t.Fatal("oversized item list accepted")
	}
	if _, err := f.call("decide", map[string]any{"unit": "worker", "op": "reject", "scope": "items", "items": []string{"abcdef"}, "reason": strings.Repeat("x", 513)}); err == nil {
		t.Fatal("oversized reason accepted")
	}
	if _, err := f.call("decide", map[string]any{"unit": "worker", "bogus": 1}); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := f.call("show", map[string]any{"unit": "../etc/passwd"}); err == nil {
		t.Fatal("bad unit accepted")
	}
	if _, err := f.call("show", map[string]any{"unit": "worker", "sha": "XYZ"}); err == nil {
		t.Fatal("bad sha accepted")
	}
	// prepare needs a trusted signer id
	if _, err := f.call("prepare", map[string]any{"unit": "worker"}); err == nil {
		t.Fatal("prepare without a signer")
	}
	var raw json.RawMessage
	if err := f.client.Call("review.decide", map[string]any{"unit": "worker", "op": "accept", "scope": "items", "items": []string{"zzzzzz"}}, &raw); err == nil {
		t.Fatal("unknown item accepted")
	}
}
