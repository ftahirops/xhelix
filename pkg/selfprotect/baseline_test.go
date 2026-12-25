//go:build linux

package selfprotect

import (
	"os"
	"strings"
	"testing"
)

// The package promises binary AND config integrity. The baseline must record
// both, so a tampered config is actually reported.
func TestRecordBaselineCoversBinaryAndConfig(t *testing.T) {
	p, _, cfg := newP(t)
	p.recordBaseline()
	if p.integrity["binary"] == "" || p.integrity["config"] == "" {
		t.Fatalf("baseline incomplete: %v", p.integrity)
	}
	if f := p.Verify(); len(f) != 0 {
		t.Fatalf("clean state reported: %+v", f)
	}
	if err := os.WriteFile(cfg, []byte("config-TAMPERED"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := p.Verify()
	if len(f) != 1 || f[0].What != "config" || !strings.Contains(f[0].Reason, "modified") {
		t.Fatalf("tampered config not detected: %+v", f)
	}
}

// No baseline recorded means integrity cannot be asserted: report it rather
// than returning a clean (empty) result.
func TestVerifyWithoutBaselineIsAFinding(t *testing.T) {
	p, _, _ := newP(t)
	f := p.Verify()
	if len(f) == 0 || !strings.Contains(f[0].Reason, "no baseline") {
		t.Fatalf("empty baseline reported as clean: %+v", f)
	}
}

// If the binary cannot be hashed at start, the missing baseline must be
// visible later, not silently skipped.
func TestRecordBaselineUnreadableBinaryLeavesFinding(t *testing.T) {
	p, bin, _ := newP(t)
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	p.recordBaseline()
	found := false
	for _, f := range p.Verify() {
		if f.What == "binary" && strings.Contains(f.Reason, "no baseline") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing binary baseline not reported: %+v", p.Verify())
	}
}

// A missing config file at start is legitimate (xhelix runs without one):
// it must not produce a permanent finding.
func TestRecordBaselineMissingConfigIsNotAFinding(t *testing.T) {
	p, _, cfg := newP(t)
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	p.recordBaseline()
	if f := p.Verify(); len(f) != 0 {
		t.Fatalf("absent config produced findings: %+v", f)
	}
}
