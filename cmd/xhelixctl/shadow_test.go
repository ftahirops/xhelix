package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/shadowgate"
)

var shT0 = time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC)

func benignStatus() *shadowgate.Status {
	var ws []shadowgate.WindowBrief
	for h := 0; h < 30; h++ {
		st := shadowgate.StateComplete
		switch h {
		case 0:
			st = shadowgate.StateIncomplete
		case 17:
			st = shadowgate.StateDegraded
		}
		ws = append(ws, shadowgate.WindowBrief{Hour: shT0.Add(time.Duration(h) * time.Hour), State: st, Events: 10})
	}
	sha := strings.Repeat("a", 64)
	g := cagepolicy.GateReport{Unit: "worker.service", SHA256: sha, PolicyVersion: 2, PolicyHash: strings.Repeat("b", 64), Result: cagepolicy.GateFail,
		Blockers: []string{"soak is 12 of 168 required consecutive complete hourly windows"},
		Shadow: &cagepolicy.ShadowEvidence{WindowsTotal: 30, WindowsComplete: 28, WindowsDegraded: 1, WindowsIncomplete: 1, RunWindows: 12, ActiveDays: 2,
			Evaluated: map[string]uint64{"egress": 100, "exec": 3}, Allowed: 90, ExpectedBlocks: 4, UnexpectedBlocks: 5,
			Unexpected: []cagepolicy.ShadowBlock{
				{Kind: "egress", Key: "egress:203.0.113.5|8443", Proto: "tcp", Count: 3, First: shT0.Add(time.Hour), Last: shT0.Add(5 * time.Hour)},
				{Kind: "exec", Key: "exec:" + strings.Repeat("c", 64) + "|/tmp/x", Count: 2, First: shT0, Last: shT0},
				{Kind: "listen", Key: "listen:tcp:9999", Proto: "tcp", Count: 1, First: shT0, Last: shT0},
				{Kind: "file_write", Key: "file_class:write:ssh_keys", Count: 1, First: shT0, Last: shT0},
				{Kind: "egress", Key: "egress:203.0.113.77|443", Proto: "tcp", Marker: cagepolicy.MarkerLearnBlock, Count: 1, First: shT0, Last: shT0},
			},
			Expected: []cagepolicy.ShadowBlock{{Kind: "egress", Key: "egress:203.0.113.9|25", Proto: "tcp", Marker: cagepolicy.MarkerExplicitDeny, Count: 4, First: shT0, Last: shT0}}}}
	return &shadowgate.Status{Record: shadowgate.Record{ID: "v0002-bbbbbbbbbbbb-1893456000", Unit: "worker.service", SHA: sha, PolicyVersion: 2, PolicyHash: strings.Repeat("b", 64), StartedAt: shT0, State: shadowgate.StateActive},
		Active: true, Windows: ws, Report: g, Needed: 156, ETA: shT0.Add(7 * 24 * time.Hour)}
}

func TestShadowStatusGolden(t *testing.T) {
	var b bytes.Buffer
	renderShadowStatus(&b, benignStatus(), false)
	golden := filepath.Join("testdata", "shadow_status.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		os.WriteFile(golden, b.Bytes(), 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		t.Fatalf("golden mismatch\n--- got ---\n%s\n--- want ---\n%s", b.String(), want)
	}
	// would-blocks come with a paste-ready review command, strictly built
	for _, h := range []string{
		"xhelixctl review add-own egress worker.service 203.0.113.5 8443 tcp --reason '<why>'",
		"xhelixctl review add-own exec worker.service /tmp/x " + strings.Repeat("c", 64) + " --reason '<why>'",
		"xhelixctl review add-own listen worker.service 9999 tcp --reason '<why>'",
		"xhelixctl review add-own file worker.service write ssh_keys --reason '<why>'",
	} {
		if !strings.Contains(b.String(), h) {
			t.Errorf("missing hint %q", h)
		}
	}
	if !strings.Contains(b.String(), "DEFERRED") {
		t.Error("deferred items must be flagged as not explained")
	}
}

func TestShadowStatusHostileStringsAreNeutralised(t *testing.T) {
	st := benignStatus()
	evil := "x\x1b[31mRED\x1b]0;title\a\u202eevil\u200b\u2066\u0085end"
	st.Record.Unit = "w" + evil + ".service"
	st.Record.StopReason = evil
	st.Integrity = evil
	st.LastError = evil
	st.Report.Blockers = []string{evil}
	st.Report.Shadow.CannotShadow = []string{evil}
	st.Report.Shadow.Unexpected = append(st.Report.Shadow.Unexpected,
		cagepolicy.ShadowBlock{Kind: "egress" + evil, Key: "egress:" + evil + "|1", Proto: evil, Count: 1, First: shT0, Last: shT0},
		cagepolicy.ShadowBlock{Kind: "exec", Key: "exec:" + strings.Repeat("d", 64) + "|/tmp/" + evil, Count: 1, First: shT0, Last: shT0})
	st.Report.Shadow.Evaluated[evil] = 1
	st.Windows[3].Reasons = []string{evil}
	st.Attested = &cagepolicy.GateReport{Hash: evil, Attest: &cagepolicy.GateAttest{KeyID: evil, Pub: evil}, Shadow: st.Report.Shadow}
	for _, full := range []bool{false, true} {
		var b bytes.Buffer
		renderShadowStatus(&b, st, full)
		for _, r := range b.String() {
			if r == '\n' {
				continue
			}
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x85 {
				t.Fatalf("full=%v: raw control/format rune %U reached the terminal:\n%q", full, r, b.String())
			}
		}
		if !strings.Contains(b.String(), `\u202e`) {
			t.Errorf("full=%v: bidi control must be shown as a visible escape", full)
		}
	}
	// hostile keys never produce a paste-ready command
	for _, bl := range st.Report.Shadow.Unexpected[len(st.Report.Shadow.Unexpected)-2:] {
		if h := shadowHint("worker.service", bl); h != "" {
			t.Errorf("hint built from a hostile key: %q", h)
		}
	}
	if shadowHint("bad unit;rm", cagepolicy.ShadowBlock{Kind: "egress", Key: "egress:1.2.3.4|80", Proto: "tcp"}) != "" {
		t.Error("hint built for a hostile unit")
	}
}

func TestVerifyGateReportFileOffline(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sha := strings.Repeat("a", 64)
	g := cagepolicy.GateReport{Format: cagepolicy.GateReportFormat, Unit: "worker.service", SHA256: sha, PolicyVersion: 1, PolicyHash: strings.Repeat("b", 64),
		ShadowStart: shT0, ShadowEnd: shT0.Add(168 * time.Hour), Days: 7, ZeroLoss: true, Result: cagepolicy.GatePass, MachineID: "m",
		Shadow: &cagepolicy.ShadowEvidence{RecordID: "r", Evaluated: map[string]uint64{}}}
	if err := cagepolicy.AttestGate(&g, cagepolicy.KeySigner{Priv: priv}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(g cagepolicy.GateReport) string {
		raw, _ := jsonMarshalIndent(g)
		p := filepath.Join(dir, "g.json")
		os.WriteFile(p, raw, 0o600)
		return p
	}
	var out bytes.Buffer
	if err := verifyGateReportFile(&out, write(g), pub); err != nil || !strings.Contains(out.String(), "OK:") {
		t.Fatalf("%v %s", err, out.String())
	}
	// the hex and base64 key spellings are both accepted by --gate-pub
	if k, err := readGatePub(base64.StdEncoding.EncodeToString(pub)); err != nil || !k.Equal(pub) {
		t.Fatalf("b64 %v", err)
	}
	// tamper and wrong key
	bad := g
	bad.Result = cagepolicy.GateFail
	out.Reset()
	if err := verifyGateReportFile(&out, write(bad), pub); err == nil || !strings.Contains(out.String(), "FAILED") {
		t.Fatalf("tampered accepted: %s", out.String())
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := verifyGateReportFile(&out, write(g), other); err == nil {
		t.Fatal("verified under the wrong key")
	}
	// the fixture format is not attested
	fx := cagepolicy.GateReport{Format: cagepolicy.GateReportFormat, Unit: "worker.service", Result: cagepolicy.GatePass, Attestation: cagepolicy.AttestationHashOnly}
	fx.Seal()
	if err := verifyGateReportFile(&out, write(fx), pub); err == nil {
		t.Fatal("fixture-format report verified")
	}
}

func jsonMarshalIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
