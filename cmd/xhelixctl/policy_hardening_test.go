package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

// signedAnything reports whether any request body sent to the fake daemon
// carried a signature (a commit was attempted).
func (d *policyDaemon) signedAnything(from int) bool {
	for _, b := range d.bodies[from:] {
		if strings.Contains(b, `"signature"`) {
			return true
		}
	}
	return false
}

func reseal(a *cagepolicy.Activation) { a.Hash = a.ComputeHash() }

// F9: a malicious or buggy daemon must not get the operator to sign
// something other than what was asked for.
func TestPolicyCLIRefusesToSignWhatWasNotRequested(t *testing.T) {
	type tc struct {
		name   string
		args   []string
		hook   func(map[string]any) map[string]any
		tamper func(*cagepolicy.Prepared)
	}
	act := func(f func(a *cagepolicy.Activation)) func(*cagepolicy.Prepared) {
		return func(pr *cagepolicy.Prepared) { f(&pr.Activation); reseal(&pr.Activation) }
	}
	asActivateV2 := func(r map[string]any) map[string]any {
		r["action"], r["version"] = "activate", float64(2)
		return r
	}
	cases := []tc{
		{name: "deactivate answered with a prepared activate", args: []string{"deactivate", "web"}, hook: asActivateV2},
		{name: "rollback answered with a prepared activate", args: []string{"rollback", "web", "v1"}, hook: asActivateV2},
		{name: "version differs", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) { a.PolicyVersion = 1 })},
		{name: "unit differs", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) { a.Unit = "evil.service" })},
		{name: "sha differs", args: []string{"activate", "web", "v2", "--sha", pSHA}, tamper: act(func(a *cagepolicy.Activation) { a.SHA256 = strings.Repeat("cd", 32) })},
		{name: "reason differs", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) { a.Reason = "something else entirely" })},
		{name: "signer differs", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) { a.Signer = "bob" })},
		{name: "policy hash differs from the policy summary", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) { a.PolicyHash = strings.Repeat("9", 64) })},
		{name: "hash is not the hash of the fields", args: []string{"activate", "web", "v2"}, tamper: func(pr *cagepolicy.Prepared) { pr.Activation.Hash = strings.Repeat("0", 64) }},
		{name: "prepared in the future", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) {
			a.PreparedAt, a.ExpiresAt = a.PreparedAt.Add(time.Hour), a.ExpiresAt.Add(time.Hour)
		})},
		{name: "already expired", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) {
			a.PreparedAt, a.ExpiresAt = a.PreparedAt.Add(-2*time.Hour), a.ExpiresAt.Add(-2*time.Hour)
		})},
		{name: "window is not 15 minutes", args: []string{"activate", "web", "v2"}, tamper: act(func(a *cagepolicy.Activation) { a.ExpiresAt = a.ExpiresAt.Add(24 * time.Hour) })},
		{name: "daemon already attached a signature", args: []string{"activate", "web", "v2"}, tamper: func(pr *cagepolicy.Prepared) { pr.Activation.Signature = "AAAA" }},
	}
	for _, c := range cases {
		// a fresh daemon per case: a refusal must not depend on state a
		// previous (wrongly signed) case left behind
		d := newPolicyDaemon(t)
		key := d.keyFile()
		d.run("compile", "web")
		d.addCandidate(pStdItems()[:2]...)
		d.run("compile", "web")
		if out, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes"); err != nil {
			t.Fatalf("setup: %v\n%s", err, out)
		}
		d.prepareHook, d.tamper = c.hook, c.tamper
		before := len(d.bodies)
		args := append(append([]string(nil), c.args...), "--key", key, "--signer", "alice", "--reason", "narrower", "--yes")
		out, err := d.run(args...)
		if err == nil {
			t.Errorf("%s: the CLI signed and committed\n%s", c.name, out)
		}
		if d.signedAnything(before) {
			t.Errorf("%s: a signature was sent to the daemon", c.name)
		}
	}
	// control: the genuine reply still works and the summary shows the bound fields
	d := newPolicyDaemon(t)
	key := d.keyFile()
	d.run("compile", "web")
	out, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes")
	if err != nil {
		t.Fatalf("control: %v\n%s", err, out)
	}
	for _, must := range []string{"machine", "expires", "previous activation", "gate report"} {
		if !strings.Contains(out, must) {
			t.Errorf("activation summary does not show %q:\n%s", must, out)
		}
	}
}

// F3: named allows are said to be NOT enforced, everywhere they are shown.
func TestPolicyCLIStatesNamedAllowsAreNotEnforced(t *testing.T) {
	p := &cagepolicy.Policy{PolicyVersion: 1, Unit: "web.service", Defaults: cagepolicy.Defaults{Egress: "deny", Exec: "deny", Listen: "deny"},
		EgressNamed: []cagepolicy.NamedAllow{{Name: "pay.example.com", Port: 443, Proto: "tcp", Basis: []cagepolicy.Basis{{ItemID: "x", Tier: tier.Neutral}}}},
		Listen:      []cagepolicy.ListenAllow{{Proto: "tcp", Port: 8080, PeerClass: "loopback", Basis: []cagepolicy.Basis{{ItemID: "y", Tier: tier.Neutral}}}}}
	var b bytes.Buffer
	renderPolicySummary(&b, p)
	if !strings.Contains(b.String(), "NOT enforced") || !strings.Contains(b.String(), "1 named") {
		t.Errorf("summary:\n%s", b.String())
	}
	b.Reset()
	renderPolicyActivationSummary(&b, &policyReply{Prepared: &cagepolicy.Prepared{Activation: cagepolicy.Activation{Action: "activate"},
		PolicyInfo: cagepolicy.PolicyInfo{NamedNotEnforced: 2, ListenPeerScopedNotEnforced: 1}}})
	if !strings.Contains(b.String(), "NOT enforced") || !strings.Contains(b.String(), "2 named") {
		t.Errorf("activation summary:\n%s", b.String())
	}
	b.Reset()
	renderPolicyDiff(&b, &cagepolicy.Diff{To: 1, Added: []cagepolicy.DiffEntry{{Entry: "tcp pay.example.com:443", Kind: "egress_named", Tier: tier.Neutral}}}, 10)
	if !strings.Contains(b.String(), "NOT ENFORCED") {
		t.Errorf("diff:\n%s", b.String())
	}
}

// F4 / F5: wording and the log-unverifiable rendering.
func TestPolicyCLIActiveAndListWording(t *testing.T) {
	var b bytes.Buffer
	renderPolicyActive(&b, &cagepolicy.ActiveReport{LogOK: true, State: "never_activated", States: []cagepolicy.ActiveState{}})
	out := b.String()
	if lo := strings.ToLower(out); strings.Contains(lo, "default-deny") || !strings.Contains(lo, "no policy is active") || !strings.Contains(lo, "no policy is being enforced by this subsystem") {
		t.Errorf("active wording:\n%s", out)
	}
	b.Reset()
	renderPolicyList(&b, []cagepolicy.ListEntry{{Unit: "web.service", SHA256: pSHA, Versions: 1, Latest: 1, State: "log_unverifiable", Error: "LOG UNVERIFIABLE (fail closed): x"}})
	if !strings.Contains(b.String(), "LOG UNVERIFIABLE") || strings.Contains(b.String(), " - ") && !strings.Contains(b.String(), "LOG UNVERIFIABLE (fail closed)") {
		t.Errorf("list:\n%s", b.String())
	}
	// "not active" must not be rendered for a log-unverifiable entry
	if strings.Contains(b.String(), "not active") {
		t.Errorf("list renders 'not active' for an unverifiable log:\n%s", b.String())
	}
}

// F13: a recorded activation whose head write failed is reported loudly and
// exits non-zero (do not retry).
func TestPolicyCLIReportsRecordedButHeadWriteFailed(t *testing.T) {
	d := newPolicyDaemon(t)
	key := d.keyFile()
	if _, err := d.run("compile", "web"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d.store.LogDir(), "activations.head.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes")
	if err == nil || !strings.Contains(out, "RECORDED") || !strings.Contains(out, "do NOT retry") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// G2: pin + offline expectations.
func TestPolicyCLIPinAndExpectHead(t *testing.T) {
	d := newPolicyDaemon(t)
	key := d.keyFile()
	d.run("compile", "web")
	if out, err := d.run("activate", "web", "v1", "--key", key, "--signer", "alice", "--reason", "go live", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	pinFile := filepath.Join(t.TempDir(), "head.pin")
	out, err := d.run("pin", "--out", pinFile)
	if err != nil || !strings.Contains(out, "seq") {
		t.Fatalf("%v\n%s", err, out)
	}
	st, err := os.Stat(pinFile)
	if err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("pin file %v %v", st, err)
	}
	if _, err := d.run("pin", "--out", pinFile); err == nil {
		t.Fatal("an existing pin was overwritten")
	}
	var pin cagepolicy.LogPin
	raw, _ := os.ReadFile(pinFile)
	if err := json.Unmarshal(raw, &pin); err != nil || pin.Seq != 1 || len(pin.Hash) != 64 {
		t.Fatalf("%s %v", raw, err)
	}
	pubFile := filepath.Join(t.TempDir(), "pub")
	os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(d.pub)), 0o644)
	args := []string{"verify", "--log-dir", d.store.LogDir(), "--pub", pubFile, "--skip-attestation"}
	if out, err := d.run(append(args, "--expect-head", pin.Hash, "--expect-count", "1")...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := d.run(append(args, "--expect-count", "5")...); err == nil {
		t.Fatal("count regression accepted")
	}
	if _, err := d.run(append(args, "--expect-head", strings.Repeat("0", 64))...); err == nil {
		t.Fatal("unknown pinned head accepted")
	}
}
