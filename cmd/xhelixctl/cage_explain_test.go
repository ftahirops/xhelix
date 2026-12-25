package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cageexplain"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

type testProcs map[string][]cageexplain.Proc

func (p testProcs) Processes(s string) ([]cageexplain.Proc, error) {
	v, ok := p[s]
	if !ok {
		return nil, errors.New("not readable")
	}
	return v, nil
}

func runCageView(t *testing.T, args ...string) string {
	t.Helper()
	cmd := newCageCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out.String())
	}
	return out.String()
}

func TestCageBoundaryCommandSharedVersusIndependent(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"wp", "billing", "reports"} {
		if err := cageworkload.Add(dir, cageworkload.Workload{Name: n, Kind: cageworkload.KindSystemd, Unit: n + ".service"}); err != nil {
			t.Fatal(err)
		}
	}
	var fpm []cageexplain.Proc
	for i := 0; i < 3; i++ {
		fpm = append(fpm, cageexplain.Proc{PID: 10 + i, Exe: "/usr/sbin/php-fpm8.2", Argv: []string{fmt.Sprintf("php-fpm: pool customer%d", i)}})
	}
	oldP, oldF := cageProcSource, cageBoundaryProfiles
	t.Cleanup(func() { cageProcSource, cageBoundaryProfiles = oldP, oldF })
	cageProcSource = testProcs{
		cageworkload.SlicePath("wp"):      fpm,
		cageworkload.SlicePath("billing"): {{PID: 1, Exe: "/usr/bin/billing", Argv: []string{"/usr/bin/billing"}, Cwd: "/opt/billing"}},
		cageworkload.SlicePath("reports"): {{PID: 2, Exe: "/usr/bin/reports", Argv: []string{"/usr/bin/reports"}, Cwd: "/opt/reports"}},
	}
	cageBoundaryProfiles = func(string) func(cageworkload.Workload) ([]cageexplain.Profile, error) {
		return func(cageworkload.Workload) ([]cageexplain.Profile, error) { return nil, errors.New("daemon down") }
	}

	out := runCageView(t, "boundary", "--dir", dir)
	for _, want := range []string{"3 workload(s) = 3 independent isolation boundary(ies): 1 shared boundary suspected", "SHARED BOUNDARY SUSPECTED", "SINGLE APPLICATION VERIFIED", "WARNING: independent isolation", "3 distinct php-fpm pools", "learned data unavailable: daemon down"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// two verified single-app boundaries, listed separately with their own slices
	if !strings.Contains(out, "/xhelix.slice/xhelix-billing.slice") || !strings.Contains(out, "/xhelix.slice/xhelix-reports.slice") {
		t.Errorf("slices not listed:\n%s", out)
	}

	// JSON form, one workload
	var js struct {
		Boundaries []cageexplain.Boundary `json:"boundaries"`
	}
	if err := json.Unmarshal([]byte(runCageView(t, "boundary", "wp", "--dir", dir, "--json")), &js); err != nil {
		t.Fatal(err)
	}
	if len(js.Boundaries) != 1 || js.Boundaries[0].Verdict != cageexplain.VerdictShared || len(js.Boundaries[0].Tenants) != 3 {
		t.Fatalf("json: %+v", js)
	}

	// --no-live: nothing readable, so cannot determine, never "verified"
	if err := json.Unmarshal([]byte(runCageView(t, "boundary", "billing", "--dir", dir, "--json", "--no-live")), &js); err != nil {
		t.Fatal(err)
	}
	if js.Boundaries[0].Verdict != cageexplain.VerdictUnknown {
		t.Fatalf("no evidence must not read as verified: %+v", js.Boundaries[0])
	}

	// unknown name is an error
	cmd := newCageCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"boundary", "nope", "--dir", dir})
	if cmd.Execute() == nil {
		t.Fatal("unregistered workload must error")
	}
}

func TestCageExplainCommand(t *testing.T) {
	dir := t.TempDir()
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "shop", Kind: cageworkload.KindSystemd, Unit: "shop.service"}); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("2", 64)
	pol := cagepolicy.Policy{PolicyVersion: 2, Hash: "ph", SHA256: sha,
		Egress: []cagepolicy.EgressAllow{
			{IP: "192.0.2.10", Port: 443, Proto: "tcp", Basis: []cagepolicy.Basis{{Key: "egress:192.0.2.10:443", DecidedBy: "owner:bob"}}},
			{IP: "192.0.2.11", Port: 25, Proto: "tcp", Basis: []cagepolicy.Basis{{Key: "egress:192.0.2.11:25", DecidedBy: "owner:bob"}}},
		}}
	oldF, oldE := cageExplainFetch, cageEffectiveFor
	t.Cleanup(func() { cageExplainFetch, cageEffectiveFor = oldF, oldE })
	cageExplainFetch = func(_, _ string, _ cageworkload.Workload) (explainData, error) {
		return explainData{Policy: pol, Status: "candidate", Live: map[string]cageexplain.ItemEvidence{
			"egress:192.0.2.10:443": {Key: "egress:192.0.2.10:443", Evidence: map[string]string{"connects": "7"}, Source: "live learned items"},
		}}, nil
	}
	cageEffectiveFor = func(_ string, p cagepolicy.Policy) cageexplain.EffectiveSource {
		return cageexplain.StaticEffective{Lookup: func(string) (uint64, cagepolicy.Policy, bool) { return 5, p, true }}
	}

	out := runCageView(t, "explain", "shop", "--dir", dir)
	for _, want := range []string{"CANDIDATE", "192.0.2.10:443/tcp", "connects=7", "no observation", "owner:bob"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	out = runCageView(t, "explain", "shop", "--dir", dir, "--limit", "1")
	if !strings.Contains(out, "TRUNCATED: 1 of 2 permissions shown, 1 NOT shown") {
		t.Errorf("truncation marker missing:\n%s", out)
	}
	out = runCageView(t, "explain", "shop", "--dir", dir, "--decision", "192.0.2.10:443/tcp")
	for _, want := range []string{"1. Owner      workload shop", "2. Dependency approved egress entry 192.0.2.10:443/tcp", "[ADVISORY]", "Verdict"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	var ans cageexplain.Answer
	if err := json.Unmarshal([]byte(runCageView(t, "explain", "shop", "--dir", dir, "--decision", "192.0.2.99:443/tcp", "--json")), &ans); err != nil {
		t.Fatal(err)
	}
	if ans.Justified || !strings.Contains(ans.Verdict, "default deny") {
		t.Fatalf("unlisted tuple: %+v", ans)
	}
	var ex cageexplain.Explanation
	if err := json.Unmarshal([]byte(runCageView(t, "explain", "shop", "--dir", dir, "--json")), &ex); err != nil {
		t.Fatal(err)
	}
	if ex.Total != 2 || ex.Status != "candidate" {
		t.Fatalf("json: %+v", ex)
	}
}
