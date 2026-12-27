//go:build !xhelix_vm

package cagepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A hash-only ("fixture") gate report must NEVER be accepted by the production
// attestation path, in any build that is not a VM harness build. These tests
// carry !xhelix_vm so they run in exactly the builds a release uses.

func sealedHashOnly(t *testing.T) GateReport {
	t.Helper()
	now := time.Now().UTC()
	g := GateReport{Format: GateReportFormat, Unit: "worker.service", SHA256: strings.Repeat("a", 64), PolicyVersion: 1, PolicyHash: strings.Repeat("b", 64),
		ShadowStart: now.Add(-9 * 24 * time.Hour), ShadowEnd: now.Add(-time.Hour), Days: 8, ZeroLoss: true,
		Result: GatePass, Attestation: AttestationHashOnly, MachineID: "m", Shadow: &ShadowEvidence{}}
	g.Seal()
	return g
}

func TestReleaseBuildRefusesHashOnlyGateAttestation(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := sealedHashOnly(t)
	if g.Hash != g.ComputeHash() {
		t.Fatal("fixture must be a perfectly well-formed sealed report")
	}
	if err := VerifyGateAttest(g, pub, ""); err == nil || !strings.Contains(err.Error(), "not attested") {
		t.Fatalf("hash-only report accepted by VerifyGateAttest: %v", err)
	}
	if err := GateAttestVerifier(pub, "m")(g); err == nil {
		t.Fatal("hash-only report accepted by the production verifier")
	}
	// relabelling a daemon report as hash-only, or hash-only as daemon-signed
	// without a signature, must not slip through either
	g2 := sealedHashOnly(t)
	g2.Attestation = AttestationEd25519
	g2.Seal()
	if err := VerifyGateAttest(g2, pub, ""); err == nil {
		t.Fatal("ed25519-labelled report without a signature accepted")
	}
}

// The hash-only value may appear in non-test source ONLY where it is defined
// and where CheckGate documents its refusal path. A new production file that
// builds or accepts such a report would make the exemption reachable in a
// release build.
func TestHashOnlyAttestationNotReferencedByProductionCode(t *testing.T) {
	allowed := map[string]bool{
		filepath.Join("pkg", "cagepolicy", "gate_attest.go"): true, // the constant + VerifyGateAttest (rejects it)
		filepath.Join("pkg", "cagepolicy", "gate.go"):        true, // CheckGate's documented fixture exemption
		filepath.Join("internal", "testgate", "testgate.go"): true, // test-only fixture package
	}
	root := filepath.Join("..", "..")
	var offenders []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", ".claude", "dist", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if allowed[rel] {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if s := string(b); strings.Contains(s, "AttestationHashOnly") || strings.Contains(s, "daemon-hash-only") {
			offenders = append(offenders, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("production sources reference the hash-only fixture attestation (the exemption must stay unreachable in a release build): %v", offenders)
	}
}
