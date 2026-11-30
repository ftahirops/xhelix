package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/internal/testgate"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/review"
	"github.com/xhelix/xhelix/pkg/tier"
)

const (
	pUnit = "web.service"
	pSHA  = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
	pMach = "machine:0123456789abcdef0123456789abcdef"
)

var pT0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

type pItem struct {
	kind   tier.Kind
	key    string
	t      tier.Tier
	ev     map[string]string
	act    review.Action
	mode   review.Mode
	reason string
}

func pBuild(c pItem) review.CandItem {
	it := review.Item{Kind: c.kind, Key: c.key, Tier: c.t, Rubric: "l3.v3", Evidence: c.ev, FirstSeen: pT0.AddDate(0, 0, -10), LastSeen: pT0}
	if c.t == tier.Warn {
		it.Reasons = []tier.Reason{{Signal: "tls_no_sni", Value: "3", Effect: tier.EffectWarn}}
	}
	it.Finish()
	ci := review.CandItem{ID: it.ID, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Rubric: it.Rubric, EvidenceHash: it.EvidenceHash, Reasons: it.Reasons, Evidence: it.Evidence,
		FirstSeen: it.FirstSeen, LastSeen: it.LastSeen, Action: c.act, Mode: c.mode, Reason: c.reason, DecidedBy: "alice", DecidedAt: pT0, DecisionSeq: 1}
	switch c.act {
	case review.ActionAccept:
		ci.Disposition = "accepted"
	case review.ActionReject:
		ci.Disposition = "not_allowed"
	}
	return ci
}

func pCandidate(rev int, prev string, items ...pItem) review.Candidate {
	c := review.Candidate{Format: review.CandidateFormat, Version: review.FormatVersion, Unit: pUnit, SHA256: pSHA, Rubric: "l3.v3", Revision: rev, PreviousHash: prev, ReviewID: "rev0000000000001",
		MachineID: pMach, CreatedAt: pT0.Add(-time.Hour), PreparedAt: pT0.Add(time.Duration(rev) * time.Minute), SignWindows: int64(review.FinalizeWindow / time.Second),
		Readiness:    review.Readiness{Ready: true, LearningStarted: pT0.AddDate(0, 0, -10), LastSeen: pT0, DaysElapsed: 10, ActiveDays: 8, ObservedDays: 9, CompleteWindows: 150},
		StartDossier: strings.Repeat("a", 64), FinalDossier: strings.Repeat("b", 64), ItemLog: review.LogHead{OK: true, LastSeq: 4, Hash: strings.Repeat("c", 64)},
		DecisionLogHead: review.LogHead{OK: true, LastSeq: 9, Hash: strings.Repeat("d", 64)}, Signer: "alice", Counts: map[string]int{},
		Accepted: []review.CandItem{}, Rejected: []review.CandItem{}, Deferred: []review.CandItem{}, OwnerAdded: []review.CandItem{}}
	for _, d := range items {
		ci := pBuild(d)
		if d.act == review.ActionAccept {
			c.Accepted = append(c.Accepted, ci)
		} else {
			c.Rejected = append(c.Rejected, ci)
		}
		c.Counts[ci.Disposition]++
		c.Counts[ci.Tier.String()+":"+ci.Disposition]++
	}
	c.Counts["total"] = len(items)
	c.Counts["owner_added"] = 0
	c.Hash = c.ComputeHash()
	return c
}

func pStdItems() []pItem {
	return []pItem{
		{tier.KindEgress, "egress:10.0.0.5|5432", tier.Safe, map[string]string{"proto": "tcp", "names": "db.internal"}, review.ActionAccept, review.ModeBulkSafe, ""},
		{tier.KindEgress, "egress:203.0.113.9|443", tier.Warn, map[string]string{"proto": "tcp"}, review.ActionAccept, review.ModeExplicit, "vendor sync, ticket OPS-1"},
		{tier.KindExec, "exec:" + strings.Repeat("ee", 32) + "|/usr/bin/convert", tier.Neutral, map[string]string{}, review.ActionAccept, review.ModeBulkNeutral, ""},
		{tier.KindEgress, "egress:192.0.2.77|443", tier.Warn, map[string]string{"proto": "tcp"}, review.ActionReject, review.ModeExplicit, ""},
	}
}

// policyDaemon serves policy.* from a REAL cagepolicy.Store (temp dirs) and
// records every request body so a test can prove the key never travels.
type policyDaemon struct {
	t      *testing.T
	store  *cagepolicy.Store
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	gate   cagepolicy.GateVerifier
	sock   string
	bodies []string
	cands  string
	// prepareHook rewrites the REQUEST the fake daemon acts on; tamper
	// rewrites the prepared activation it returns (a malicious daemon).
	prepareHook func(req map[string]any) map[string]any
	tamper      func(pr *cagepolicy.Prepared)
}

type pGateBox struct{ d *policyDaemon }

func (b pGateBox) Gate(ctx context.Context, u, s string, p cagepolicy.Policy, a *cagepolicy.Policy) (cagepolicy.GateReport, error) {
	return b.d.gate.Gate(ctx, u, s, p, a)
}

func newPolicyDaemon(t *testing.T) *policyDaemon {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	d := &policyDaemon{t: t, pub: pub, priv: priv, cands: t.TempDir(), gate: testgate.TestOnlyFixtureGate{}}
	old := policyNow
	policyNow = testgate.Now
	t.Cleanup(func() { policyNow = old })
	st, err := cagepolicy.Open(cagepolicy.Config{Dir: filepath.Join(t.TempDir(), "policy"), CandidatesRoot: d.cands, MachineID: pMach,
		Trusted: func() map[string]ed25519.PublicKey { return map[string]ed25519.PublicKey{"alice": pub} }, Gate: pGateBox{d}})
	if err != nil {
		t.Fatal(err)
	}
	d.store = st
	d.addCandidate(pStdItems()...)
	d.sock = filepath.Join(t.TempDir(), "p.sock")
	srv := localapi.NewServer(d.sock)
	reg := func(name string, fn func(req map[string]any) (any, error)) {
		srv.RegisterHandler("policy."+name, func(_ context.Context, raw json.RawMessage) (any, error) {
			d.bodies = append(d.bodies, string(raw))
			var req map[string]any
			_ = json.Unmarshal(raw, &req)
			return fn(req)
		})
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	num := func(m map[string]any, k string) int { f, _ := m[k].(float64); return int(f) }
	reg("compile", func(r map[string]any) (any, error) {
		p, created, err := d.store.Compile(pUnit, pSHA)
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "ok": true, "created": created, "unit": pUnit, "policy": p}, nil
	})
	reg("show", func(r map[string]any) (any, error) {
		p, err := d.store.Get(pUnit, pSHA, num(r, "version"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "ok": true, "unit": pUnit, "policy": p}, nil
	})
	reg("diff", func(r map[string]any) (any, error) {
		df, err := d.store.Diff(pUnit, pSHA, num(r, "version"), num(r, "version_b"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "ok": true, "diff": df}, nil
	})
	reg("history", func(r map[string]any) (any, error) {
		h, a, err := d.store.History(pUnit, pSHA)
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "ok": true, "unit": pUnit, "sha256": pSHA, "history": h, "activations": a}, nil
	})
	reg("list", func(r map[string]any) (any, error) {
		l, err := d.store.List()
		return map[string]any{"enabled": true, "ok": true, "list": l}, err
	})
	reg("active", func(r map[string]any) (any, error) {
		u, s := "", ""
		if str(r, "unit") != "" {
			u, s = pUnit, pSHA
		}
		a, err := d.store.Active(u, s)
		return map[string]any{"enabled": true, "ok": true, "active": a}, err
	})
	reg("verify", func(r map[string]any) (any, error) {
		v, err := d.store.Verify(pUnit, pSHA)
		return map[string]any{"enabled": true, "ok": v.OK, "verify": v}, err
	})
	reg("activate.prepare", func(r map[string]any) (any, error) {
		if d.prepareHook != nil {
			r = d.prepareHook(r)
		}
		pr, err := d.store.Prepare(context.Background(), cagepolicy.PrepareReq{Unit: pUnit, SHA: pSHA, Version: num(r, "version"), Action: cagepolicy.Action(str(r, "action")),
			Reason: str(r, "reason"), Signer: str(r, "signer")}, testgate.Now())
		if d.tamper != nil && err == nil {
			d.tamper(&pr)
		}
		if ge, ok := err.(*cagepolicy.GateError); ok {
			pr.Activation = cagepolicy.Activation{}
			return map[string]any{"enabled": true, "ok": false, "prepared": pr, "gate_status": pr.GateStatus, "blockers": ge.Blockers}, nil
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "ok": true, "prepared": pr, "gate_status": pr.GateStatus}, nil
	})
	reg("activate.commit", func(r map[string]any) (any, error) {
		a, st, err := d.store.Commit(context.Background(), str(r, "hash"), str(r, "signature"), str(r, "signer"), testgate.Now())
		if errors.Is(err, cagepolicy.ErrHeadWriteFailed) { // mirrors cmd/xhelix policy_api.go
			return map[string]any{"enabled": true, "ok": true, "activation": a, "state": st, "warning": "RECORDED but the head write failed: run `xhelixctl policy verify --unit " + a.Unit + "`; do NOT retry"}, nil
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "ok": true, "activation": a, "state": st}, nil
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return d
}

func (d *policyDaemon) addCandidate(items ...pItem) review.Candidate {
	dir := filepath.Join(d.cands, pUnit, pSHA)
	cs, _ := review.ListCandidates(dir)
	rev, prev := 1, ""
	if n := len(cs); n > 0 {
		rev, prev = cs[n-1].Revision+1, cs[n-1].Hash
	}
	c := pCandidate(rev, prev, items...)
	if err := c.Sign(d.priv); err != nil {
		d.t.Fatal(err)
	}
	if err := c.ValidateContent(); err != nil {
		d.t.Fatalf("fixture: %v", err)
	}
	if _, err := review.WriteCandidate(dir, c); err != nil {
		d.t.Fatal(err)
	}
	return c
}

func (d *policyDaemon) run(args ...string) (string, error) {
	root := newPolicyCmd()
	root.SetArgs(append(args, "--sock", d.sock))
	root.SilenceErrors, root.SilenceUsage = true, true
	var out bytes.Buffer
	root.SetIn(bytes.NewReader(nil)) // not a terminal
	root.SetOut(&out)
	root.SetErr(&out)
	err := root.Execute()
	return out.String(), err
}

func (d *policyDaemon) keyFile() string {
	p := filepath.Join(d.t.TempDir(), "op.key")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(d.priv)), 0o600); err != nil {
		d.t.Fatal(err)
	}
	return p
}

func noRawControl(t *testing.T, name, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\x1b' || (r >= 0x80 && r <= 0x9f) || r == 0x202e || r == 0x2066 || r == 0x200b || r == 0x7 {
			t.Fatalf("%s: raw control/format character %U reaches the terminal in %q", name, r, s)
		}
	}
}

func TestPolicyCLICompileShowListGolden(t *testing.T) {
	d := newPolicyDaemon(t)
	out, err := d.run("compile", "web")
	if err != nil || !strings.Contains(out, "Compiled policy v1") || !strings.Contains(out, "NOT active") {
		t.Fatalf("compile: %v\n%s", err, out)
	}
	if again, _ := d.run("compile", "web"); !strings.Contains(again, "already compiled as policy v1") {
		t.Fatalf("idempotent compile:\n%s", again)
	}
	show, err := d.run("show", "web", "v1")
	if err != nil {
		t.Fatal(err)
	}
	// the hash and candidate hash vary with the signing key only through the
	// signature (not hashed); everything else is fixed, so a golden is stable
	golden := filepath.Join("testdata", "policy_show.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		os.MkdirAll("testdata", 0o755)
		os.WriteFile(golden, []byte(show), 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("golden: %v", err)
	}
	if show != string(want) {
		t.Fatalf("policy show output changed:\n%s\n--- want ---\n%s", show, want)
	}
	for _, must := range []string{"ALLOW egress", "10.0.0.5:5432", "reason: vendor sync, ticket OPS-1", "tier reason: tls_no_sni", "NOT ALLOWED [explicit_deny]", "defaults: egress deny"} {
		if !strings.Contains(show, must) {
			t.Errorf("show lacks %q", must)
		}
	}
	list, _ := d.run("list")
	if !strings.Contains(list, "web.service") || !strings.Contains(list, "v1") {
		t.Fatalf("list:\n%s", list)
	}
	if j, err := d.run("show", "web", "--json"); err != nil || !strings.Contains(j, `"policy_version": 1`) && !strings.Contains(j, `"policy_version":1`) {
		t.Fatalf("json: %v\n%s", err, j)
	}
}

func TestPolicyCLIActivateRollbackDeactivateFlow(t *testing.T) {
	d := newPolicyDaemon(t)
	key := d.keyFile()
	if _, err := d.run("compile", "web"); err != nil {
		t.Fatal(err)
	}
	// fail-closed gate: refused, nothing signed, no commit call made
	d.gate = cagepolicy.RefuseGate{}
	before := len(d.bodies)
	out, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes")
	if err == nil || !strings.Contains(out, "REFUSED") || !strings.Contains(out, "no shadow gate") {
		t.Fatalf("no gate: %v\n%s", err, out)
	}
	for _, b := range d.bodies[before:] {
		if strings.Contains(b, "activate.commit") || strings.Contains(b, `"signature"`) {
			t.Fatalf("a commit was attempted without a gate: %s", b)
		}
	}
	// without --yes and without a terminal the CLI refuses to sign
	d.gate = testgate.TestOnlyFixtureGate{}
	out, err = d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live")
	if err == nil || !strings.Contains(err.Error(), "--yes") || !strings.Contains(out, "About to SIGN activate") || !strings.Contains(out, "gate: passed") {
		t.Fatalf("confirmation: %v\n%s", err, out)
	}
	// reason is mandatory and sanitised
	if _, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "x\x1b[2Jy ok", "--yes"); err == nil {
		t.Fatal("control characters in --reason accepted")
	}
	if _, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--yes"); err == nil {
		t.Fatal("missing --reason accepted")
	}
	// key file rules are those of review finalize
	if err := os.Chmod(key, 0o644); err == nil {
		if _, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes"); err == nil || !strings.Contains(err.Error(), "too open") {
			t.Fatalf("open key file: %v", err)
		}
		os.Chmod(key, 0o600)
	}
	out, err = d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes")
	if err != nil || !strings.Contains(out, "now ACTIVE: v1") || !strings.Contains(out, "nothing was changed in the kernel") {
		t.Fatalf("activate: %v\n%s", err, out)
	}
	// the private key and its base64 never reached the daemon
	for _, b := range d.bodies {
		if strings.Contains(b, base64.StdEncoding.EncodeToString(d.priv)) || strings.Contains(strings.ToLower(b), "private") {
			t.Fatalf("private key material sent to the daemon: %s", b)
		}
	}
	act, _ := d.run("active", "web")
	if !strings.Contains(act, "ACTIVE v1") {
		t.Fatalf("active:\n%s", act)
	}
	// a second candidate -> v2, diff, activate v2, rollback v1 (previously live: no gate)
	d.addCandidate(pStdItems()[:2]...)
	if _, err := d.run("compile", "web"); err != nil {
		t.Fatal(err)
	}
	diff, err := d.run("diff", "web", "v1", "v2")
	if err != nil || !strings.Contains(diff, "Diff v1 -> v2") || !strings.Contains(diff, "- exec") {
		t.Fatalf("diff: %v\n%s", err, diff)
	}
	if _, err := d.run("activate", "web", "v2", "--key", key, "--signer", "alice", "--reason", "narrower", "--yes"); err != nil {
		t.Fatal(err)
	}
	d.gate = cagepolicy.RefuseGate{}
	out, err = d.run("rollback", "web", "v1", "--key", key, "--signer", "alice", "--reason", "v2 broke uploads", "--yes")
	if err != nil || !strings.Contains(out, "About to SIGN rollback") || !strings.Contains(out, "now ACTIVE: v1") {
		t.Fatalf("rollback: %v\n%s", err, out)
	}
	hist, _ := d.run("history", "web")
	if !strings.Contains(hist, "<-- ACTIVE") || !strings.Contains(hist, "rollback") || !strings.Contains(hist, "v2 broke uploads") {
		t.Fatalf("history:\n%s", hist)
	}
	out, err = d.run("deactivate", "web", "--key", key, "--signer", "alice", "--reason", "taking it offline", "--yes")
	if err != nil || !strings.Contains(out, "now NOT active") {
		t.Fatalf("deactivate: %v\n%s", err, out)
	}
	// a wrong signer id is refused by the daemon before anything is signed
	if _, err := d.run("activate", "web", "v2", "--key", key, "--signer", "mallory", "--reason", "go live", "--yes"); err == nil {
		t.Fatal("untrusted signer id accepted")
	}
	v, err := d.run("verify", "--unit", "web")
	if err != nil || !strings.Contains(v, "ok=true") {
		t.Fatalf("verify: %v\n%s", err, v)
	}
}

func TestPolicyCLIOfflineVerify(t *testing.T) {
	d := newPolicyDaemon(t)
	if _, err := d.run("compile", "web"); err != nil {
		t.Fatal(err)
	}
	vdir, _ := d.store.VersionDir(pUnit, pSHA)
	pol := filepath.Join(vdir, "policy-v0001.json")
	candFile := filepath.Join(d.cands, pUnit, pSHA, "candidate-v0001.json")
	pubFile := filepath.Join(t.TempDir(), "op.pub")
	os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(d.pub)), 0o600)
	out, err := d.run("verify", pol, "--pub", pubFile, "--candidate", candFile, "--chain")
	if err != nil || !strings.Contains(out, "OK: policy v1") || !strings.Contains(out, "recompiled from candidate v1: identical") || !strings.Contains(out, "chain") {
		t.Fatalf("offline verify: %v\n%s", err, out)
	}
	// a wrong key fails
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := d.run("verify", pol, "--pub", base64.StdEncoding.EncodeToString(other), "--candidate", candFile); err == nil {
		t.Fatal("wrong key verified")
	}
	// a hand-edited policy fails (valid JSON, stale hash)
	raw, _ := os.ReadFile(pol)
	bad := filepath.Join(t.TempDir(), "policy-v0001.json")
	os.WriteFile(bad, []byte(strings.Replace(string(raw), `"port": 5432`, `"port": 5433`, 1)), 0o600)
	if out, err := d.run("verify", bad); err == nil || !strings.Contains(out, "FAILED") {
		t.Fatalf("edited policy: %v\n%s", err, out)
	}
	// activation log verification offline, with signatures
	d.run("activate", "web", "v1", "--key", d.keyFile(), "--signer", "alice", "--reason", "go live", "--yes")
	out, err = d.run("verify", "--log-dir", d.store.LogDir(), "--pub", pubFile, "--skip-attestation", "--policy-dir", filepath.Join(filepath.Dir(d.store.LogDir()), "versions"))
	if err != nil || !strings.Contains(out, "ok=true records=1") {
		t.Fatalf("log verify: %v\n%s", err, out)
	}
	if _, err := d.run("verify", "--log-dir", d.store.LogDir(), "--pub", base64.StdEncoding.EncodeToString(other)); err == nil {
		t.Fatal("log verified under the wrong key")
	}
}

// A daemon (or a name inside a learned policy) can send ESC, OSC, C1 and
// bidi/zero-width characters: the CLI escapes them itself.
func TestPolicyCLISanitisesHostileStrings(t *testing.T) {
	evil := "evil\x1b[2J\x1b]0;pwned\x07\u202e\u200b\u009b.example"
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: 1, PolicyVersion: 3, Unit: "u\x1b[31m.service", SHA256: pSHA, Rubric: "l3.v3",
		Source: cagepolicy.Source{CandidateHash: strings.Repeat("c", 64), Revision: 2, Signer: "al\x1bice", MachineID: pMach, PreparedAt: pT0}, Defaults: cagepolicy.Defaults{Egress: "deny", Exec: "deny", Listen: "deny"},
		Egress: []cagepolicy.EgressAllow{{IP: "10.0.0.5", Port: 443, Proto: "tcp", Names: []string{evil}, SNIs: []string{evil},
			Basis: []cagepolicy.Basis{{ItemID: "ab\x1bcd", Tier: tier.Warn, Mode: review.ModeExplicit, Reason: evil, DecidedBy: evil, TierReasons: []tier.Reason{{Signal: evil, Value: evil, Effect: "WARN"}}}}}},
		Exec:     []cagepolicy.ExecAllow{{Path: "/usr/bin/" + evil, SHA256: pSHA, Basis: []cagepolicy.Basis{{ItemID: "x", Tier: tier.Neutral, Mode: review.ModeBulkNeutral}}}},
		Unmapped: []cagepolicy.Unmapped{{ItemID: evil, Key: evil, Tier: tier.Neutral, Why: evil}}, NotAllowed: []cagepolicy.Denied{{ItemID: "d", Key: evil, Marker: evil}},
		AllowedByTier: map[string]int{}, AllowedByKind: map[string]int{}, CompilerVersion: evil, CreatedAt: pT0, Hash: strings.Repeat("h", 64)}
	var b bytes.Buffer
	renderPolicySummary(&b, &p)
	renderPolicyEntries(&b, &p)
	hist := policyReply{Unit: evil, SHA256: evil, History: []cagepolicy.HistoryEntry{{PolicyVersion: 1, Signer: evil, Hash: evil, CreatedAt: pT0}},
		Acts: []cagepolicy.ActivationEntry{{Seq: 1, Time: pT0, Action: "activate", Version: 1, Signer: evil, Reason: evil, GateHash: evil}}}
	renderPolicyHistory(&b, &hist)
	renderPolicyDiff(&b, &cagepolicy.Diff{To: 2, Added: []cagepolicy.DiffEntry{{Entry: evil, Kind: evil, Tier: tier.Warn}}, Changed: []cagepolicy.DiffChange{{Entry: evil, Kind: evil}}, NotAllowedNew: []string{evil}}, 10)
	renderPolicyList(&b, []cagepolicy.ListEntry{{Unit: evil, SHA256: evil, Versions: 1, Latest: 1, Error: evil}})
	renderPolicyActive(&b, &cagepolicy.ActiveReport{LogOK: true, LogHead: evil, States: []cagepolicy.ActiveState{{Unit: evil, SHA256: evil, Active: true, PolicyVersion: 1, PolicyHash: evil, Since: pT0, Signer: evil}}, Policy: &p})
	renderPolicyRefusal(&b, &policyReply{GateStatus: evil, Blockers: []string{evil}})
	prep := policyReply{Prepared: &cagepolicy.Prepared{Activation: cagepolicy.Activation{Action: "activate", Unit: evil, SHA256: evil, Reason: evil, Signer: evil, Hash: evil, PolicyHash: evil},
		PolicyInfo: cagepolicy.PolicyInfo{CandidateHash: evil}, GateStatus: evil, Gate: &cagepolicy.GateReport{Attestation: evil, Result: "pass"}, Current: &cagepolicy.ActiveState{Active: true, Since: pT0}}}
	renderPolicyActivationSummary(&b, &prep)
	renderPolicyCommitted(&b, &policyReply{Activation: &cagepolicy.Activation{Action: cagepolicy.Action(evil), Unit: evil, SHA256: evil, Hash: evil, Signer: evil}, State: &cagepolicy.ActiveState{Active: true}})
	out := b.String()
	noRawControl(t, "render", out)
	if !strings.Contains(out, "\\x1b") || !strings.Contains(out, "\\u202e") || !strings.Contains(out, "\\u200b") {
		t.Fatalf("escapes must be visible, not dropped:\n%s", out)
	}
	// also through the JSON writer
	raw, _ := json.Marshal(policyReply{Enabled: true, Policy: &p})
	var jb bytes.Buffer
	if err := writeReviewJSON(&jb, raw); err != nil {
		t.Fatal(err)
	}
	noRawControl(t, "json", jb.String())
}

func TestPolicyCLIUsageRules(t *testing.T) {
	d := newPolicyDaemon(t)
	key := d.keyFile()
	for name, args := range map[string][]string{
		"activate without version":    {"activate", "web", "--key", key, "--signer", "alice", "--reason", "r r r r", "--yes"},
		"activate version zero":       {"activate", "web", "v0", "--key", key, "--signer", "alice", "--reason", "r r r r", "--yes"},
		"bad version":                 {"show", "web", "vx"},
		"rollback without a key":      {"rollback", "web", "v1", "--signer", "alice", "--reason", "r r r r"},
		"diff needs two versions":     {"diff", "web", "v1"},
		"deactivate takes no version": {"deactivate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "r r r r"},
	} {
		if _, err := d.run(args...); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
