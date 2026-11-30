package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// F8: an offline log verification that cannot check the attestation must say
// so loudly and fail (non-zero) unless explicitly told to skip it.
func TestPolicyVerifyLogDirWithoutGatePubIsNotAcceptedSilently(t *testing.T) {
	d := newPolicyDaemon(t)
	if _, err := d.run("compile", "web"); err != nil {
		t.Fatal(err)
	}
	d.run("activate", "web", "v1", "--key", d.keyFile(), "--signer", "alice", "--reason", "go live", "--yes")
	pubFile := filepath.Join(t.TempDir(), "op.pub")
	os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(d.pub)), 0o600)
	out, err := d.run("verify", "--log-dir", d.store.LogDir(), "--pub", pubFile)
	if err == nil || !strings.Contains(out, "ATTESTATION NOT VERIFIED") {
		t.Fatalf("log with activations verified without --gate-pub: err=%v\n%s", err, out)
	}
	out, err = d.run("verify", "--log-dir", d.store.LogDir(), "--pub", pubFile, "--skip-attestation")
	if err != nil || !strings.Contains(out, "ATTESTATION NOT VERIFIED") || !strings.Contains(out, "ok=true") {
		t.Fatalf("explicit skip must still warn loudly: err=%v\n%s", err, out)
	}
}

// F8: a correctly attested report whose RESULT is fail is not a pass.
func TestVerifyGateReportFileRequiresPassResult(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := cagepolicy.GateReport{Format: cagepolicy.GateReportFormat, Unit: "worker.service", SHA256: strings.Repeat("a", 64), PolicyVersion: 1, PolicyHash: strings.Repeat("b", 64),
		ShadowStart: shT0, ShadowEnd: shT0.Add(168 * time.Hour), Days: 7, ZeroLoss: true, Result: cagepolicy.GateFail, Blockers: []string{"unexpected would-block"}, MachineID: "m",
		Shadow: &cagepolicy.ShadowEvidence{RecordID: "r", Evaluated: map[string]uint64{}}}
	if err := cagepolicy.AttestGate(&g, cagepolicy.KeySigner{Priv: priv}); err != nil {
		t.Fatal(err)
	}
	raw, _ := jsonMarshalIndent(g)
	p := filepath.Join(t.TempDir(), "g.json")
	os.WriteFile(p, raw, 0o600)
	var out bytes.Buffer
	err := verifyGateReportFile(&out, p, pub)
	if err == nil || !strings.Contains(out.String(), "RESULT: fail") {
		t.Fatalf("a validly attested FAIL report must exit non-zero and print its result: err=%v\n%s", err, out.String())
	}
}

// F9: a unit name starting with '-' must never become a flag of the hint.
func TestShadowHintRejectsLeadingDash(t *testing.T) {
	b := cagepolicy.ShadowBlock{Kind: "egress", Key: "egress:1.2.3.4|80", Proto: "tcp"}
	for _, u := range []string{"--help.service", "-x.service", "-", "--"} {
		if h := shadowHint(u, b); h != "" {
			t.Errorf("unit %q produced a hint: %q", u, h)
		}
	}
	if h := shadowHint("worker.service", b); !strings.Contains(h, "add-own egress worker.service 1.2.3.4 80 tcp") {
		t.Errorf("normal hint lost: %q", h)
	}
	for _, k := range []cagepolicy.ShadowBlock{
		{Kind: "exec", Key: "exec:" + strings.Repeat("a", 64) + "|/-rf"},
		{Kind: "file_write", Key: "file_class:write:-x"},
	} {
		if h := shadowHint("worker.service", k); strings.Contains(h, " -") && !strings.Contains(h, "--reason") {
			t.Errorf("hint with flag-like token: %q", h)
		}
	}
}
