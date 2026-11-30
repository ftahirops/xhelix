package cagepolicy

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// twoVersions builds candidates + policies v1, v2.
func twoVersions(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.addCandidate(stdItems()...)
	e.compile()
	e.addCandidate(stdItems()[:7]...)
	e.compile()
	return e
}

func (e *env) prepare(version int, action Action) (Prepared, error) {
	return e.store.Prepare(context.Background(), PrepareReq{Unit: tUnit, SHA: tSHA, Version: version, Action: action, Reason: "because the owner said so", Signer: "alice"}, e.now)
}

func TestActivationRoundTripAndActiveRecompute(t *testing.T) {
	e := twoVersions(t)
	// nothing is active before any activation
	if rep, err := e.store.Active(tUnit, tSHA); err != nil || len(rep.States) != 0 || rep.Policy != nil {
		t.Fatalf("fresh %+v %v", rep, err)
	}
	pr, err := e.prepare(1, ActionActivate)
	if err != nil {
		t.Fatal(err)
	}
	if pr.GateStatus == "" || pr.Gate == nil || pr.Diff == nil || len(pr.Diff.Added) == 0 || pr.Activation.GateReportHash != pr.Gate.Hash {
		t.Fatalf("prepare view %+v", pr)
	}
	a := pr.Activation
	a.Sign(e.priv)
	got, st, err := e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now)
	if err != nil || !st.Active || st.PolicyVersion != 1 || got.Hash != a.Hash {
		t.Fatalf("commit %+v %v", st, err)
	}
	// replay of the same signature finds nothing
	_, _, err = e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now)
	mustFail(t, err, "no prepared activation")
	e.now = e.now.Add(time.Minute)

	// activate v2 (diff vs v1), then restart: Active is recomputed from files + log only
	mustAct(t, e, 2, ActionActivate)
	e.open()
	rep, err := e.store.Active(tUnit, tSHA)
	if err != nil || len(rep.States) != 1 || rep.States[0].PolicyVersion != 2 || rep.Policy == nil || rep.Policy.PolicyVersion != 2 || !rep.LogOK || rep.LogSeq != 2 {
		t.Fatalf("after restart %+v %v", rep, err)
	}
	if hist, acts, err := e.store.History(tUnit, tSHA); err != nil || len(hist) != 2 || !hist[1].Active || hist[0].Active || len(acts) != 2 {
		t.Fatalf("history %+v %+v %v", hist, acts, err)
	}
	if rep, err := e.store.Verify(tUnit, tSHA); err != nil || !rep.OK || rep.Log.Records != 2 {
		t.Fatalf("verify %+v %v", rep, err)
	}
}

func TestActivationGateRules(t *testing.T) {
	e := twoVersions(t)
	// production default: RefuseGate
	e.gate.g = RefuseGate{}
	_, err := e.prepare(1, ActionActivate)
	mustFail(t, err, "no shadow gate")
	var ge *GateError
	if !asGateErr(err, &ge) {
		t.Fatalf("want a GateError, got %T", err)
	}
	// a gate that fails
	e.gate.g = TestOnlyFixtureGate{Now: func() time.Time { return e.now }, Fail: true}
	_, err = e.prepare(1, ActionActivate)
	mustFail(t, err, "gate result is")
	mutations := map[string]func(*GateReport){
		"wrong policy hash":  func(g *GateReport) { g.PolicyHash = strings.Repeat("0", 64) },
		"short shadow":       func(g *GateReport) { g.ShadowStart = g.ShadowEnd.Add(-24 * time.Hour); g.Days = 1 },
		"telemetry loss":     func(g *GateReport) { g.ZeroLoss = false },
		"critical present":   func(g *GateReport) { g.CriticalCount = 1 },
		"stale diff summary": func(g *GateReport) { g.DiffVsActive.Added += 5 },
		"wrong version":      func(g *GateReport) { g.PolicyVersion = 2 },
		"future window":      func(g *GateReport) { g.ShadowEnd = g.ShadowEnd.Add(100 * 24 * time.Hour); g.Days = 120 },
	}
	for name, m := range mutations {
		e.gate.g = TestOnlyFixtureGate{Now: func() time.Time { return e.now }, Mutate: m}
		if _, err := e.prepare(1, ActionActivate); err == nil {
			t.Errorf("%s: activation prepared", name)
		}
	}
	// a gate report whose hash was not re-sealed
	e.gate.g = TestOnlyFixtureGate{Now: func() time.Time { return e.now }}
	if g, _ := e.gate.g.Gate(context.Background(), tUnit, tSHA, mustPolicy(t, e, 1), nil); CheckGate(g, mustPolicy(t, e, 1), g.DiffVsActive, e.now) != nil {
		t.Fatal("the fixture must pass")
	}
	// nothing was written by any refused attempt
	if rep, _ := e.store.Active(tUnit, tSHA); rep.LogSeq != 0 {
		t.Fatalf("refused attempts wrote %d records", rep.LogSeq)
	}
	// a gate that passes at prepare but fails at commit refuses the commit
	pr, err := e.prepare(1, ActionActivate)
	if err != nil {
		t.Fatal(err)
	}
	a := pr.Activation
	a.Sign(e.priv)
	e.gate.g = RefuseGate{}
	if _, _, err := e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now); err == nil {
		t.Fatal("commit without a gate")
	}
}

func asGateErr(err error, out **GateError) bool {
	if g, ok := err.(*GateError); ok {
		*out = g
		return true
	}
	return false
}

func mustPolicy(t *testing.T, e *env, v int) Policy {
	t.Helper()
	p, err := e.store.Get(tUnit, tSHA, v)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestActivationSignatureRules(t *testing.T) {
	e := twoVersions(t)
	prep := func() Activation {
		pr, err := e.prepare(1, ActionActivate)
		if err != nil {
			t.Fatal(err)
		}
		return pr.Activation
	}
	// signer mismatch (and the prepared activation survives a typo)
	a := prep()
	a.Sign(e.priv)
	_, _, err := e.store.Commit(context.Background(), a.Hash, a.Signature, "bob", e.now)
	mustFail(t, err, "does not match the signer")
	// a signature by another key
	_, other := keypair(t)
	forged := a
	forged.Sign(other)
	_, _, err = e.store.Commit(context.Background(), a.Hash, forged.Signature, "alice", e.now)
	mustFail(t, err, "signature rejected")
	// garbage signature
	_, _, err = e.store.Commit(context.Background(), a.Hash, "AAAA", "alice", e.now)
	mustFail(t, err, "invalid signature encoding")
	// the right signature still works after typos
	if _, _, err := e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now); err != nil {
		t.Fatalf("typo consumed the prepared activation: %v", err)
	}
	e.now = e.now.Add(time.Minute)

	// attempt counter invalidates after repeated failures
	a = func() Activation {
		pr, err := e.prepare(2, ActionActivate)
		if err != nil {
			t.Fatal(err)
		}
		return pr.Activation
	}()
	a.Sign(e.priv)
	for i := 0; i < maxCommitAttempts; i++ {
		e.store.Commit(context.Background(), a.Hash, forged.Signature, "alice", e.now)
	}
	_, _, err = e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now)
	mustFail(t, err, "no prepared activation")

	// a signer id that is not trusted cannot even prepare
	_, err = e.store.Prepare(context.Background(), PrepareReq{Unit: tUnit, SHA: tSHA, Version: 2, Action: ActionActivate, Reason: "reason text", Signer: "mallory"}, e.now)
	mustFail(t, err, "not a trusted key")
	// a trusted id whose key is not the signing key: signature fails
	e.trusted["bob"] = other.Public().(ed25519.PublicKey)
	e.trusted["bob"], _ = func() (ed25519.PublicKey, int) { p, _ := keypair(t); return p, 0 }()
	pr, err := e.store.Prepare(context.Background(), PrepareReq{Unit: tUnit, SHA: tSHA, Version: 2, Action: ActionActivate, Reason: "reason text", Signer: "bob"}, e.now)
	if err != nil {
		t.Fatal(err)
	}
	b := pr.Activation
	b.Sign(e.priv)
	_, _, err = e.store.Commit(context.Background(), b.Hash, b.Signature, "bob", e.now)
	mustFail(t, err, "signature rejected")
}

func TestActivationWindowAndMachine(t *testing.T) {
	e := twoVersions(t)
	pr, _ := e.prepare(1, ActionActivate)
	a := pr.Activation
	a.Sign(e.priv)
	_, _, err := e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now.Add(ActivationWindow+time.Second))
	mustFail(t, err, "window expired")
	// the expired prepared activation is gone
	_, _, err = e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now)
	mustFail(t, err, "no prepared activation")
	// clock far before prepare
	pr, _ = e.prepare(1, ActionActivate)
	a = pr.Activation
	a.Sign(e.priv)
	_, _, err = e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now.Add(-time.Hour))
	mustFail(t, err, "window expired")
	// machine binding at commit
	pr, _ = e.prepare(1, ActionActivate)
	a = pr.Activation
	a.Sign(e.priv)
	e.store.cfg.MachineID = "machine:ffffffffffffffffffffffffffffffff"
	_, _, err = e.store.Commit(context.Background(), a.Hash, a.Signature, "alice", e.now)
	mustFail(t, err, "another machine")
	e.store.cfg.MachineID = tMach
	// reason is required, visible and sanitised
	for _, r := range []string{"", "   ", "x\x1b[2Jy ok ok", strings.Repeat("r", MaxReasonBytes+1), "a\u202eb is bad"} {
		if _, err := e.store.Prepare(context.Background(), PrepareReq{Unit: tUnit, SHA: tSHA, Version: 1, Action: ActionActivate, Reason: r, Signer: "alice"}, e.now); err == nil {
			t.Errorf("reason %q accepted", r)
		}
	}
}

func TestActivationRollbackDeactivateRules(t *testing.T) {
	e := twoVersions(t)
	e.addCandidate(stdItems()[:5]...)
	e.compile() // v3
	// nothing active: rollback and deactivate are refused
	_, err := e.prepare(1, ActionRollback)
	mustFail(t, err, "nothing is active")
	_, err = e.prepare(0, ActionDeactivate)
	mustFail(t, err, "nothing is active")

	mustAct(t, e, 2, ActionActivate)
	// not newer: refused, must use rollback
	_, err = e.prepare(2, ActionActivate)
	mustFail(t, err, "not newer")
	_, err = e.prepare(1, ActionActivate)
	mustFail(t, err, "not newer")
	// rollback must be older
	_, err = e.prepare(3, ActionRollback)
	mustFail(t, err, "OLDER")
	// v1 was never live: rollback needs a gate. With RefuseGate it is refused.
	e.gate.g = RefuseGate{}
	_, err = e.prepare(1, ActionRollback)
	mustFail(t, err, "no shadow gate")
	e.gate.g = TestOnlyFixtureGate{Now: func() time.Time { return e.now }}
	// v1 never live but gate passes: allowed
	a := mustAct(t, e, 1, ActionRollback)
	if a.GateReportHash == "" {
		t.Fatal("a rollback to a never-live version records its gate report")
	}
	// activate v3 (newer than v1), then roll back to v2 which WAS live: no gate needed
	mustAct(t, e, 3, ActionActivate)
	e.gate.g = RefuseGate{}
	a = mustAct(t, e, 2, ActionRollback)
	if a.GateReportHash != "" || a.PolicyVersion != 2 {
		t.Fatalf("rollback to a previously live version needs no new gate: %+v", a)
	}
	rep, _ := e.store.Active(tUnit, tSHA)
	if rep.Policy == nil || rep.Policy.PolicyVersion != 2 {
		t.Fatalf("active %+v", rep)
	}
	// deactivate needs no gate and names the active version
	_, err = e.prepare(3, ActionDeactivate)
	mustFail(t, err, "names the active version")
	mustAct(t, e, 0, ActionDeactivate)
	rep, _ = e.store.Active(tUnit, tSHA)
	if len(rep.States) != 1 || rep.States[0].Active || rep.Policy != nil {
		t.Fatalf("after deactivate %+v", rep)
	}
	// re-activating after deactivate is an activation: needs the gate
	_, err = e.prepare(3, ActionActivate)
	mustFail(t, err, "no shadow gate")
	// every record survives a restart and verifies
	e.open()
	if v, err := e.store.Verify(tUnit, tSHA); err != nil || !v.OK || v.Log.Records != 5 {
		t.Fatalf("verify %+v %v", v, err)
	}
}

func TestActivationStaleStateAndFork(t *testing.T) {
	e := twoVersions(t)
	pr1, _ := e.prepare(1, ActionActivate)
	pr2, _ := e.prepare(2, ActionActivate)
	a1, a2 := pr1.Activation, pr2.Activation
	a1.Sign(e.priv)
	a2.Sign(e.priv)
	if _, _, err := e.store.Commit(context.Background(), a1.Hash, a1.Signature, "alice", e.now); err != nil {
		t.Fatal(err)
	}
	// the second was prepared against the same head: its previous_hash is stale
	_, _, err := e.store.Commit(context.Background(), a2.Hash, a2.Signature, "alice", e.now)
	mustFail(t, err, "another activation of this unit landed")
}

func logPath(e *env) string { return filepath.Join(e.store.LogDir(), logFile) }

func TestActivationLogTamper(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	mustAct(t, e, 2, ActionActivate)
	good, _ := os.ReadFile(logPath(e))
	headGood, _ := os.ReadFile(filepath.Join(e.store.LogDir(), logHeadFile))
	restore := func() {
		os.WriteFile(logPath(e), good, 0o600)
		os.WriteFile(filepath.Join(e.store.LogDir(), logHeadFile), headGood, 0o600)
	}
	bad := func(name string) {
		t.Helper()
		if _, err := e.store.Active(tUnit, tSHA); err == nil {
			t.Errorf("%s: Active succeeded on a bad log", name)
		}
		if v, _ := e.store.Verify(tUnit, tSHA); v.OK {
			t.Errorf("%s: verify passed", name)
		}
		restore()
	}
	lines := strings.SplitAfter(string(good), "\n")

	os.WriteFile(logPath(e), []byte(strings.Replace(string(good), `"action":"activate"`, `"action":"rollback"`, 1)), 0o600)
	bad("action edited")
	os.WriteFile(logPath(e), []byte(strings.Replace(string(good), `"policy_version":1`, `"policy_version":2`, 1)), 0o600)
	bad("version edited")
	os.WriteFile(logPath(e), []byte(lines[1]+lines[0]), 0o600)
	bad("reordered")
	os.WriteFile(logPath(e), []byte(lines[1]), 0o600)
	bad("first record removed")
	os.WriteFile(logPath(e), []byte(lines[0]), 0o600) // newest dropped but head still records seq 2
	bad("tail truncated while the head remembers")
	os.Remove(filepath.Join(e.store.LogDir(), logHeadFile))
	bad("head deleted")
	os.Remove(logPath(e))
	bad("log deleted")
	os.WriteFile(logPath(e), []byte(strings.Replace(string(good), `"policy_version":1`, `"policy_version":1,"policy_version":1`, 1)), 0o600)
	bad("duplicate key")
	os.WriteFile(logPath(e), append(append([]byte(nil), good...), lines[0]...), 0o600)
	bad("record duplicated")
	if v, _ := e.store.Verify(tUnit, tSHA); !v.OK {
		t.Fatalf("restore failed %+v", v)
	}
	// a record signed by a key that is no longer trusted fails closed
	e.trusted = map[string]ed25519.PublicKey{}
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("signature of an untrusted key accepted")
	}
}

func TestActivationTornTailPreservedAtOpen(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	f, _ := os.OpenFile(logPath(e), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"v":1,"seq":2,"time":"2026-11-30T`)
	f.Close()
	// offline verification reports the torn record and never repairs it
	if rep, _ := VerifyLog(e.store.LogDir(), VerifyCtx{}); rep.OK || !strings.Contains(rep.Error, "torn") {
		t.Fatalf("offline %+v", rep)
	}
	e.open() // the daemon preserves the evidence, truncates and carries on
	if len(e.store.Notes()) == 0 {
		t.Fatal("no note about the torn tail")
	}
	side, _ := filepath.Glob(filepath.Join(e.store.LogDir(), "torn-activations-*.partial"))
	if len(side) != 1 {
		t.Fatalf("sidecar %v", side)
	}
	if raw, _ := os.ReadFile(side[0]); !strings.Contains(string(raw), `"seq":2`) {
		t.Fatal("evidence not preserved")
	}
	if _, err := e.store.Active(tUnit, tSHA); err != nil {
		t.Fatal(err)
	}
	mustAct(t, e, 2, ActionActivate)
}

func TestActivePolicyFileReplacedAfterActivation(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 2, ActionActivate)
	vdir, _ := e.store.VersionDir(tUnit, tSHA)
	// an attacker replaces v2 with a differently compiled (but self-consistent) older policy: v1's bytes under v2's name
	r1, _ := os.ReadFile(filepath.Join(vdir, "policy-v0001.json"))
	f := filepath.Join(vdir, "policy-v0002.json")
	writable(t, f)
	os.WriteFile(f, r1, 0o400)
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("replaced active policy accepted")
	}
	// a destroyed active policy is NOT quarantined as a torn write: it fails loudly
	os.WriteFile(f, []byte("{"), 0o400)
	if _, err := e.store.Active(tUnit, tSHA); err == nil {
		t.Fatal("destroyed active policy accepted")
	}
	if _, err := os.Stat(f + ".torn"); err == nil {
		t.Fatal("a referenced policy must not be quarantined")
	}
}

func TestActiveNeverInventsAuthority(t *testing.T) {
	// compiling or verifying never activates; an empty store has nothing live
	e := twoVersions(t)
	if rep, err := e.store.Active("", ""); err != nil || len(rep.States) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := Open(Config{Dir: t.TempDir(), CandidatesRoot: t.TempDir(), Trusted: func() map[string]ed25519.PublicKey { return nil }}); err == nil {
		t.Fatal("opened without a machine id")
	}
	s, err := Open(Config{Dir: t.TempDir(), CandidatesRoot: t.TempDir(), MachineID: tMach, Trusted: func() map[string]ed25519.PublicKey { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.cfg.Gate.(RefuseGate); !ok {
		t.Fatalf("the default gate must refuse, got %T", s.cfg.Gate)
	}
}

func TestActivationLogFullRefusesAppend(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	f, _ := os.OpenFile(logPath(e), os.O_WRONLY, 0o600)
	f.Truncate(0)
	f.Close()
	// grow beyond the bound (sparse): the log no longer verifies and nothing is appended
	os.WriteFile(logPath(e), make([]byte, 1), 0o600)
	os.Truncate(logPath(e), MaxLogBytes+maxLogRecBytes+10)
	if _, err := e.prepare(2, ActionActivate); err == nil {
		t.Fatal("oversized log accepted")
	}
}

func TestVerifyLogOfflineChecksWindowMachineAndKey(t *testing.T) {
	e := twoVersions(t)
	mustAct(t, e, 1, ActionActivate)
	dir := e.store.LogDir()
	pub := e.pub
	ok, _ := VerifyLog(dir, VerifyCtx{KeyFor: func(string) ed25519.PublicKey { return pub }, Machine: tMach})
	if !ok.OK || ok.Records != 1 || len(ok.States) != 1 || !ok.States[0].Active {
		t.Fatalf("%+v", ok)
	}
	if r, _ := VerifyLog(dir, VerifyCtx{Machine: "machine:ffffffffffffffffffffffffffffffff"}); r.OK {
		t.Fatal("record for another machine verified")
	}
	other, _ := keypair(t)
	if r, _ := VerifyLog(dir, VerifyCtx{KeyFor: func(string) ed25519.PublicKey { return other }}); r.OK {
		t.Fatal("record verified under another key")
	}
	if r, _ := VerifyLog(dir, VerifyCtx{KeyFor: func(string) ed25519.PublicKey { return nil }}); r.OK {
		t.Fatal("record verified with an untrusted signer")
	}
	// a record whose commit time is outside the signed window (a backdated or
	// replayed record) is refused: rewrite the log with a shifted record time
	raw, _ := os.ReadFile(logPath(e))
	var rec LogRec
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Time = rec.Act.ExpiresAt.Add(time.Hour)
	rec.Hash = recHash(rec)
	line, _ := json.Marshal(rec)
	os.WriteFile(logPath(e), append(line, '\n'), 0o600)
	h, _ := json.Marshal(logHead{Seq: 1, Hash: rec.Hash})
	os.WriteFile(filepath.Join(dir, logHeadFile), h, 0o600)
	if r, _ := VerifyLog(dir, VerifyCtx{}); r.OK || !strings.Contains(r.Error, "window") {
		t.Fatalf("late record: %+v", r)
	}
}
