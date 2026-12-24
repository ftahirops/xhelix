package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/xhelix/xhelix/internal/testgate"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tier"
)

type policyFixture struct {
	*reviewFixture
	svc    *policyService
	client *localapi.Client
	gate   *policyGateBox
	unit   string
}

type policyGateBox struct{ g cagepolicy.GateVerifier }

func (b *policyGateBox) Gate(ctx context.Context, u, s string, p cagepolicy.Policy, a *cagepolicy.Policy) (cagepolicy.GateReport, error) {
	return b.g.Gate(ctx, u, s, p, a)
}

func newPolicyFixture(t *testing.T) *policyFixture {
	t.Helper()
	rf := newReviewFixture(t, "worker.service", false)
	gate := &policyGateBox{g: cagepolicy.RefuseGate{}} // the production default
	st, err := cagepolicy.Open(cagepolicy.Config{Dir: filepath.Join(rf.ul.dir, policySubdir), CandidatesRoot: filepath.Join(rf.ul.dir, reviewSubdir, "candidates"),
		MachineID: reviewTestMachine, Trusted: func() map[string]ed25519.PublicKey { return map[string]ed25519.PublicKey{"alice": rf.pub} }, Gate: gate})
	if err != nil {
		t.Fatal(err)
	}
	svc := &policyService{store: st, acquire: newUnitAPILimiter(2), now: testgate.Now}
	sock := filepath.Join(t.TempDir(), "policy.sock")
	srv := localapi.NewServer(sock)
	registerPolicyHandlers(srv, svc, true, "", nil)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	c, err := localapi.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &policyFixture{reviewFixture: rf, svc: svc, client: c, gate: gate, unit: "worker"}
}

func (f *policyFixture) pcall(method string, req map[string]any) (policyResponse, error) {
	var resp policyResponse
	err := f.client.Call("policy."+method, req, &resp)
	return resp, err
}

func (f *policyFixture) pmust(method string, req map[string]any) policyResponse {
	f.t.Helper()
	r, err := f.pcall(method, req)
	if err != nil {
		f.t.Fatalf("policy.%s: %v", method, err)
	}
	return r
}

// finalizeReview runs a full P3 review: SAFE and NEUTRAL accepted, WARN
// accepted with reasons (or rejected), then prepare/sign/finalize.
func (f *policyFixture) finalizeReview(acceptWarn bool) {
	f.t.Helper()
	unit := map[string]any{"unit": f.unit}
	f.must("start", unit)
	show := f.must("show", unit)
	f.bulk(f.unit, "safe", "")
	f.bulk(f.unit, "all_neutral", "")
	for _, w := range itemByTier(show, tier.Warn) {
		if acceptWarn {
			f.must("decide", map[string]any{"unit": f.unit, "op": "accept", "scope": "items", "items": []string{w.ID}, "reason": "vendor sync API, ticket OPS-1"})
		} else {
			f.must("decide", map[string]any{"unit": f.unit, "op": "reject", "scope": "items", "items": []string{w.ID}})
		}
	}
	prep := f.must("prepare", map[string]any{"unit": f.unit, "signer": "alice"})
	if !prep.OK || prep.Candidate == nil {
		f.t.Fatalf("prepare %+v", prep.Blockers)
	}
	c := *prep.Candidate
	c.Sign(f.priv)
	f.must("finalize", map[string]any{"unit": f.unit, "signer": "alice", "hash": c.Hash, "signature": c.Signature})
}

func (f *policyFixture) signAndCommit(prep policyResponse) (policyResponse, error) {
	a := prep.Prepared.Activation
	if err := a.Sign(f.priv); err != nil {
		f.t.Fatal(err)
	}
	return f.pcall("activate.commit", map[string]any{"hash": a.Hash, "signature": a.Signature, "signer": "alice"})
}

func TestPolicyEndToEndReviewCompileActivateRollback(t *testing.T) {
	f := newPolicyFixture(t)
	unit := map[string]any{"unit": f.unit}
	// nothing finalised yet
	if _, err := f.pcall("compile", unit); err == nil || !strings.Contains(err.Error(), "no candidate") {
		t.Fatalf("compile before review: %v", err)
	}
	f.finalizeReview(true)

	// compile v1 (idempotent)
	c1 := f.pmust("compile", unit)
	if !c1.OK || !c1.Created || c1.Policy == nil || c1.Policy.PolicyVersion != 1 || len(c1.Policy.Egress) == 0 || c1.Policy.Source.MachineID != reviewTestMachine {
		t.Fatalf("compile %+v", c1.Policy)
	}
	if again := f.pmust("compile", unit); again.Created || again.Policy.Hash != c1.Policy.Hash {
		t.Fatal("compile of the same candidate must show the existing policy")
	}
	eps, err := c1.Policy.EgressEndpoints()
	if err != nil || len(eps) == 0 {
		t.Fatalf("P6 tuples %v %v", eps, err)
	}
	t.Logf("v1: egress=%d exec=%d listen=%d files=%d unmapped=%d not_allowed=%d tiers=%v", len(c1.Policy.Egress), len(c1.Policy.Exec), len(c1.Policy.Listen), len(c1.Policy.Files), len(c1.Policy.Unmapped), len(c1.Policy.NotAllowed), c1.Policy.AllowedByTier)
	if sh := f.pmust("show", unit); sh.Policy == nil || sh.Policy.Hash != c1.Policy.Hash {
		t.Fatal("show")
	}
	if l := f.pmust("list", nil); len(l.List) != 1 || l.List[0].Latest != 1 || l.List[0].Error != "" {
		t.Fatalf("list %+v", l.List)
	}
	if v := f.pmust("verify", unit); !v.OK || v.Verify == nil || !v.Verify.Policies.OK || !v.Verify.Log.OK {
		t.Fatalf("verify %+v", v.Verify)
	}
	if d := f.pmust("diff", map[string]any{"unit": f.unit, "version": 0, "version_b": 1}); d.Diff == nil || len(d.Diff.Added) == 0 {
		t.Fatalf("diff %+v", d.Diff)
	}
	if a := f.pmust("active", unit); a.Active == nil || len(a.Active.States) != 0 {
		t.Fatalf("nothing is active yet: %+v", a.Active)
	}

	// the daemon default gate refuses activation (fail closed until P5)
	req := map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": "go live", "signer": "alice"}
	ref := f.pmust("activate.prepare", req)
	if ref.OK || len(ref.Blockers) == 0 || ref.Prepared.Activation.Hash != "" || !strings.Contains(strings.Join(ref.Blockers, " "), "no shadow gate") {
		t.Fatalf("activation without a gate producer: %+v", ref)
	}

	// with the TEST fixture gate: prepare -> local signature -> commit
	f.gate.g = testgate.TestOnlyFixtureGate{}
	prep := f.pmust("activate.prepare", req)
	if !prep.OK || prep.Prepared.Gate == nil || prep.Prepared.Diff == nil || prep.Prepared.Activation.Hash == "" {
		t.Fatalf("prepare %+v", prep)
	}
	// forged: another key's signature
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged := prep.Prepared.Activation
	forged.Sign(other)
	if _, err := f.pcall("activate.commit", map[string]any{"hash": prep.Prepared.Activation.Hash, "signature": forged.Signature, "signer": "alice"}); err == nil {
		t.Fatal("forged activation committed")
	}
	// untrusted signer id
	if _, err := f.pcall("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": "go live", "signer": "mallory"}); err == nil {
		t.Fatal("untrusted signer prepared")
	}
	done, err := f.signAndCommit(prep)
	if err != nil || !done.OK || done.State == nil || !done.State.Active || done.State.PolicyVersion != 1 {
		t.Fatalf("commit %+v %v", done, err)
	}
	if _, err := f.signAndCommit(prep); err == nil {
		t.Fatal("replayed activation")
	}
	act := f.pmust("active", unit)
	if act.Active == nil || len(act.Active.States) != 1 || act.Active.Policy == nil || act.Active.Policy.PolicyVersion != 1 || !act.Active.LogOK {
		t.Fatalf("active %+v", act.Active)
	}

	// second review supersedes: v2, activate it, then roll back to v1
	f.finalizeReview(false)
	c2 := f.pmust("compile", unit)
	if !c2.Created || c2.Policy.PolicyVersion != 2 || c2.Policy.PreviousHash != c1.Policy.Hash || len(c2.Policy.NotAllowed) == 0 {
		t.Fatalf("v2 %+v", c2.Policy)
	}
	d := f.pmust("diff", map[string]any{"unit": f.unit, "version": 1, "version_b": 2})
	if d.Diff == nil || len(d.Diff.Removed) == 0 {
		t.Fatalf("v1->v2 diff %+v", d.Diff)
	}
	prep2 := f.pmust("activate.prepare", map[string]any{"unit": f.unit, "version": 2, "action": "activate", "reason": "narrower policy", "signer": "alice"})
	if !prep2.OK || prep2.Prepared.Diff == nil || len(prep2.Prepared.Diff.Removed) == 0 {
		t.Fatalf("prepare v2 %+v", prep2)
	}
	if _, err := f.signAndCommit(prep2); err != nil {
		t.Fatal(err)
	}
	f.gate.g = cagepolicy.RefuseGate{} // a rollback to a previously live version needs no new gate
	rb := f.pmust("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "rollback", "reason": "v2 broke uploads", "signer": "alice"})
	if !rb.OK || rb.Prepared.Activation.GateReportHash != "" {
		t.Fatalf("rollback %+v", rb)
	}
	if _, err := f.signAndCommit(rb); err != nil {
		t.Fatal(err)
	}
	h := f.pmust("history", unit)
	if len(h.History) != 2 || !h.History[0].Active || len(h.Acts) != 3 {
		t.Fatalf("history %+v acts=%d", h.History, len(h.Acts))
	}
	dd := f.pmust("activate.prepare", map[string]any{"unit": f.unit, "action": "deactivate", "reason": "taking it offline", "signer": "alice"})
	if _, err := f.signAndCommit(dd); err != nil {
		t.Fatal(err)
	}
	if a := f.pmust("active", unit); len(a.Active.States) != 1 || a.Active.States[0].Active || a.Active.Policy != nil {
		t.Fatalf("after deactivate %+v", a.Active)
	}
	if v := f.pmust("verify", unit); !v.OK || v.Verify.Log.Records != 4 {
		t.Fatalf("final verify %+v", v.Verify)
	}
	// files are 0400 and no private material was stored
	for _, p := range []string{filepath.Join(f.ul.dir, policySubdir)} {
		_ = filepath.Walk(p, func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.Contains(path, "policy-v") && info.Mode().Perm() != 0o400 {
				t.Errorf("%s mode %v", path, info.Mode())
			}
			if err == nil && !info.IsDir() {
				raw, _ := os.ReadFile(path)
				if strings.Contains(string(raw), "PRIVATE") {
					t.Errorf("private material in %s", path)
				}
			}
			return nil
		})
	}
}

func TestPolicyAPIBoundsAndStrictness(t *testing.T) {
	f := newPolicyFixture(t)
	f.finalizeReview(true)
	unit := map[string]any{"unit": f.unit}
	f.pmust("compile", unit)
	for name, req := range map[string]map[string]any{
		"unknown field":    {"unit": f.unit, "bogus": 1},
		"bad unit":         {"unit": "../etc/passwd"},
		"bad sha":          {"unit": f.unit, "sha": "XYZ"},
		"huge version":     {"unit": f.unit, "version": 1 << 30},
		"negative version": {"unit": f.unit, "version": -1},
		"huge reason":      {"unit": f.unit, "reason": strings.Repeat("x", 513)},
		"huge signature":   {"unit": f.unit, "signature": strings.Repeat("A", 300)},
		"huge hash":        {"unit": f.unit, "hash": strings.Repeat("a", 65)},
		"huge request":     {"unit": f.unit, "reason": strings.Repeat("y", policyMaxReqBytes)},
	} {
		if _, err := f.pcall("show", req); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := f.pcall("show", map[string]any{"unit": f.unit, "version": 9}); err == nil {
		t.Error("nonexistent version shown")
	}
	for _, r := range []string{"", "  ", "esc\x1b[2J here", "bidi \u202e here"} {
		if _, err := f.pcall("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": r, "signer": "alice"}); err == nil {
			t.Errorf("reason %q accepted", r)
		}
	}
	if _, err := f.pcall("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "bogus", "reason": "reason here", "signer": "alice"}); err == nil {
		t.Error("unknown action accepted")
	}
	// commit with no prepared activation
	if _, err := f.pcall("activate.commit", map[string]any{"hash": strings.Repeat("0", 64), "signature": "AAAA", "signer": "alice"}); err == nil {
		t.Error("commit with nothing prepared")
	}
}

func TestPolicyUnavailableFailsClosed(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	srv := localapi.NewServer(sock)
	registerPolicyHandlers(srv, nil, true, "", os.ErrPermission)
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())
	c, _ := localapi.Dial(sock)
	defer c.Close()
	var r policyResponse
	if err := c.Call("policy.active", map[string]any{}, &r); err == nil || !strings.Contains(err.Error(), "fail closed") {
		t.Fatalf("store down must fail closed: %v", err)
	}
	srv2 := localapi.NewServer(filepath.Join(t.TempDir(), "q.sock"))
	registerPolicyHandlers(srv2, nil, false, "unit learning disabled", nil)
	srv2.Start(context.Background())
	defer srv2.Shutdown(context.Background())
}

// moduleRoot finds the directory holding go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		if d == filepath.Dir(d) {
			t.Fatal("go.mod not found")
		}
	}
}

// The fixture gate fabricates passing reports. It must never be reachable
// from the daemon: no non-test .go file anywhere in the module may name it
// or import internal/testgate, and the built daemon must not contain it.
func TestPolicyFixtureGateNeverInProduction(t *testing.T) {
	root := moduleRoot(t)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch rel {
			// ".claude": agent worktrees under the repo hold copies of these files and are
			// not part of the build (Go itself ignores dot-directories).
			case ".git", ".claude", "vendor", "internal/testgate", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, _ := os.ReadFile(path)
		code := string(raw)
		for _, line := range strings.Split(code, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if strings.Contains(line, "TestOnlyFixtureGate") || strings.Contains(line, "internal/testgate") {
				t.Errorf("%s uses the fixture gate in production code: %s", rel, strings.TrimSpace(line))
			}
		}
		if rel == "cmd/xhelix/policy_api.go" && !strings.Contains(code, "cagepolicy.RefuseGate{}") {
			t.Error("production wiring must use RefuseGate")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if testing.Short() {
		t.Skip("binary symbol scan skipped in -short")
	}
	nm, skip := daemonSymbols(t)
	if skip != "" {
		t.Skip(skip)
	}
	if strings.Contains(nm, "TestOnlyFixtureGate") || strings.Contains(nm, "internal/testgate") {
		t.Error("the production daemon binary contains the test-only fixture gate")
	}
}

var (
	symOnce sync.Once
	symText string
	symSkip string
)

// daemonSymbols builds the production daemon once per test process and
// returns its symbol table.
func daemonSymbols(t *testing.T) (string, string) {
	symOnce.Do(func() {
		dir, err := os.MkdirTemp("", "xhelix-scan")
		if err != nil {
			symSkip = err.Error()
			return
		}
		defer os.RemoveAll(dir)
		bin := filepath.Join(dir, "xhelix-scan")
		build := exec.Command("go", "build", "-o", bin, ".")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			symSkip = "cannot build the daemon here: " + err.Error() + "\n" + string(out)
			return
		}
		nm, err := exec.Command("go", "tool", "nm", bin).Output()
		if err != nil {
			symSkip = "go tool nm unavailable: " + err.Error()
			return
		}
		symText = string(nm)
	})
	return symText, symSkip
}

// A maximal policy's compact show / active reply must fit the local API
// response limit (the daemon would otherwise be unable to answer for the
// biggest policy it accepted).
func TestPolicyMaxSizeRepliesFitTheResponseLimit(t *testing.T) {
	mk := func(i int) cagepolicy.EgressAllow {
		return cagepolicy.EgressAllow{IP: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), Port: 443, Proto: "tcp",
			Basis: []cagepolicy.Basis{{ItemID: fmt.Sprintf("%016x", i), Key: fmt.Sprintf("egress:10.%d.%d.%d|443", i>>16&255, i>>8&255, i&255), Tier: tier.Warn, Mode: "explicit",
				Reason: strings.Repeat("r", 300), DecidedBy: "alice", EvidenceHash: strings.Repeat("e", 64)}}}
	}
	p := cagepolicy.Policy{Format: cagepolicy.PolicyFormat, FormatVersion: cagepolicy.FormatVersion, Unit: "w.service", Egress: []cagepolicy.EgressAllow{mk(0)}}
	// per-entry size from two small encodings, then ONE near-cap encoding
	// (re-encoding a multi-MiB policy in a loop is far too slow under -race)
	enc1, _ := p.Encode()
	p.Egress = append(p.Egress[:0], mk(0), mk(1), mk(2), mk(3), mk(4), mk(5), mk(6), mk(7), mk(8), mk(9))
	enc10, _ := p.Encode()
	per := (len(enc10) - len(enc1)) / 9
	n := (cagepolicy.MaxPolicyBytes - len(enc1)) / per
	for try := 0; try < 20; try++ {
		p.Egress = p.Egress[:0]
		for i := 0; i < n; i++ {
			p.Egress = append(p.Egress, mk(i))
		}
		if _, err := p.Encode(); err == nil {
			break
		}
		n -= n/200 + 1
	}
	enc, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) < cagepolicy.MaxPolicyBytes*9/10 {
		t.Fatalf("test policy too small to be a max-size policy: %d of %d", len(enc), cagepolicy.MaxPolicyBytes)
	}
	for name, v := range map[string]any{
		"show":   policyResponse{Enabled: true, OK: true, Policy: &p},
		"active": policyResponse{Enabled: true, OK: true, Active: &cagepolicy.ActiveReport{LogOK: true, States: []cagepolicy.ActiveState{}, Policy: &p}},
	} {
		raw, _ := json.Marshal(v)
		if len(raw) >= localapi.ContextResponseLimit {
			t.Errorf("%s reply of a max-size policy is %d bytes, over the %d response limit", name, len(raw), localapi.ContextResponseLimit)
		}
	}
}

// F13 / F5 at the API: a recorded activation whose head write failed is a
// SUCCESS reply carrying a loud warning (never a bare error that reads as
// "nothing happened"), and policy.active says explicitly what it knows.
func TestPolicyAPIHeadWriteFailureAndActiveState(t *testing.T) {
	f := newPolicyFixture(t)
	unit := map[string]any{"unit": f.unit}
	f.finalizeReview(true)
	f.pmust("compile", unit)
	if a := f.pmust("active", unit); a.Active == nil || a.Active.State != "never_activated" {
		t.Fatalf("compiled but never activated: %+v", a.Active)
	}
	f.gate.g = testgate.TestOnlyFixtureGate{}
	prep := f.pmust("activate.prepare", map[string]any{"unit": f.unit, "version": 1, "action": "activate", "reason": "go live", "signer": "alice"})
	if err := os.Mkdir(filepath.Join(f.svc.store.LogDir(), "activations.head.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	done, err := f.signAndCommit(prep)
	if err != nil || !done.OK || done.Activation == nil || !strings.Contains(done.Warning, "RECORDED") || !strings.Contains(done.Warning, "do NOT retry") {
		t.Fatalf("%v %+v", err, done)
	}
	if a := f.pmust("active", unit); a.Active == nil || a.Active.State != "active" || a.Active.Policy == nil {
		t.Fatalf("recorded activation is live: %+v", a.Active)
	}
}
