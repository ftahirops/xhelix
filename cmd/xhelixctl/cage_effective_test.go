package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cageexplain"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

func verifiedPayload() cageEffectivePayload {
	return cageEffectivePayload{
		EffectiveView: cagearm.EffectiveView{Workload: "shop", Verified: true, State: cagearm.StateArmed,
			PolicyHash: "abc123", PolicyVersion: 4, Generation: 9, EntryCount: 2, VerifiedAt: time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC),
			Source:  "kernel_readback",
			Entries: []cagearm.EffectiveEntry{{IP: "192.0.2.10", Port: 443, Proto: "tcp"}, {IP: "198.51.100.7", Port: 443, Proto: "tcp"}}},
		Explained: []cageEffectiveEntry{
			{EffectiveEntry: cagearm.EffectiveEntry{IP: "192.0.2.10", Port: 443, Proto: "tcp"}, Sources: []string{"static policy"}},
			{EffectiveEntry: cagearm.EffectiveEntry{IP: "198.51.100.7", Port: 443, Proto: "tcp"}, Sources: []string{"name api.example.com"}},
		},
		Names: []cagedns.NameStatus{{Host: "api.example.com", Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.7"}, AgeSeconds: 42, KernelAgeSecs: 7}},
		Deep:  &cagearm.DeepResult{Match: true, Missing: []cagearm.EffectiveEntry{}, Extra: []cagearm.EffectiveEntry{}},
	}
}

func effectiveDaemon(t *testing.T, p cageEffectivePayload) string {
	return fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.effective": func(json.RawMessage) (any, error) { return p, nil }})
}

func TestCageEffectivePrintsWhatTheKernelEnforces(t *testing.T) {
	sock := effectiveDaemon(t, verifiedPayload())
	out, err := runCageCmd("effective", "shop", "--sock", sock)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"192.0.2.10:443/tcp", "static policy", "198.51.100.7:443/tcp", "name api.example.com",
		"api.example.com:443/tcp", "answer age 42s", "kernel verified 7s ago", "abc123", "generation 9", "egress and bind only"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	js, err := runCageCmd("effective", "shop", "--sock", sock, "--json")
	var back cageEffectivePayload
	if err != nil || json.Unmarshal([]byte(js), &back) != nil || len(back.Entries) != 2 || back.Generation != 9 {
		t.Fatalf("json: %v %s", err, js)
	}
}

func TestCageEffectiveFailsClosed(t *testing.T) {
	if _, err := runCageCmd("effective", "shop", "--sock", filepath.Join(t.TempDir(), "none.sock")); err == nil || !strings.Contains(err.Error(), "cannot ask the xhelix daemon") {
		t.Fatalf("unreachable daemon must fail with a clear message: %v", err)
	}
	p := verifiedPayload()
	p.Verified, p.Reason, p.Entries = false, "kernel generation 3 != receipt 9", nil
	out, err := runCageCmd("effective", "shop", "--sock", effectiveDaemon(t, p))
	if err == nil || !strings.Contains(err.Error(), "not verified") || !strings.Contains(err.Error(), "kernel generation 3") {
		t.Fatalf("unverified cage must fail with the reason: %v\n%s", err, out)
	}
	if strings.Contains(out, "192.0.2.10") {
		t.Fatalf("an unverified view must print no entries:\n%s", out)
	}
}

func TestCageVerifyDeep(t *testing.T) {
	good := effectiveDaemon(t, verifiedPayload())
	if out, err := runCageCmd("verify", "shop", "--deep", "--sock", good); err != nil || !strings.Contains(out, "MATCH") {
		t.Fatalf("clean cage: %v\n%s", err, out)
	}
	bad := verifiedPayload()
	bad.Deep = &cagearm.DeepResult{Missing: []cagearm.EffectiveEntry{{IP: "192.0.2.11", Port: 25, Proto: "tcp"}},
		Extra: []cagearm.EffectiveEntry{{IP: "203.0.113.66", Port: 4444, Proto: "tcp"}}}
	out, err := runCageCmd("verify", "shop", "--deep", "--sock", effectiveDaemon(t, bad))
	if err == nil || !strings.Contains(out+err.Error(), "203.0.113.66:4444/tcp") || !strings.Contains(out+err.Error(), "192.0.2.11:25/tcp") {
		t.Fatalf("mismatch must fail naming both entries: %v\n%s", err, out)
	}
	// a cage that no longer verifies still names the tampered tuples, and never passes
	tam := verifiedPayload()
	tam.Verified, tam.Reason, tam.State, tam.Entries = false, "active allow tuple set differs from workload receipt", cagearm.StateBroken, nil
	tam.DeepUnverified = true
	tam.Deep = &cagearm.DeepResult{Missing: []cagearm.EffectiveEntry{}, Extra: []cagearm.EffectiveEntry{{IP: "203.0.113.66", Port: 4444, Proto: "tcp"}}}
	out, err = runCageCmd("verify", "shop", "--deep", "--sock", effectiveDaemon(t, tam))
	if err == nil || !strings.Contains(out, "203.0.113.66:4444/tcp") || !strings.Contains(out, "UNVERIFIED") {
		t.Fatalf("tampered cage: %v\n%s", err, out)
	}
	tam.Deep = &cagearm.DeepResult{Match: true}
	if _, err := runCageCmd("verify", "shop", "--deep", "--sock", effectiveDaemon(t, tam)); err == nil {
		t.Fatal("an unverified cage must not pass --deep even when the listing matches")
	}
	none := verifiedPayload()
	none.Deep = nil
	none.ProvenanceError = "static policy unreadable"
	if _, err := runCageCmd("verify", "shop", "--deep", "--sock", effectiveDaemon(t, none)); err == nil {
		t.Fatal("no deep verdict must not pass")
	}
	unv := verifiedPayload()
	unv.Verified, unv.Reason = false, "not armed"
	if _, err := runCageCmd("verify", "shop", "--deep", "--sock", effectiveDaemon(t, unv)); err == nil {
		t.Fatal("an unverified cage must not pass --deep")
	}
	if _, err := runCageCmd("verify", "shop", "--deep", "--sock", filepath.Join(t.TempDir(), "none.sock")); err == nil {
		t.Fatal("unreachable daemon must not pass --deep")
	}
}

// cage explain --decision uses the kernel-verified set: VERIFIED, with the
// source of the matching entry, not the static ADVISORY approximation.
func TestExplainUsesVerifiedEffectiveSource(t *testing.T) {
	sock := effectiveDaemon(t, verifiedPayload())
	src := defaultEffective(sock, cagepolicy.Policy{Hash: "abc123"})
	gen, entries, at, ok := src.EffectiveSet("shop")
	if !ok || gen != 9 || at.IsZero() || len(entries) != 2 || entries[1].Source != "name api.example.com" {
		t.Fatalf("got %v %v %v %v", gen, entries, at, ok)
	}
	var _ cageexplain.EffectiveSource = src
	p := verifiedPayload()
	p.Verified, p.Reason = false, "x"
	if _, _, _, ok := defaultEffective(effectiveDaemon(t, p), cagepolicy.Policy{}).EffectiveSet("shop"); ok {
		t.Fatal("an unverified view must be UNAVAILABLE, never ADVISORY")
	}
}
