package yara

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseSimpleRule(t *testing.T) {
	src := `rule x {
  // $skip = "commented"
  strings:
    $a = "evil-marker"
    $b = "second"
    $c = ""
  condition: any of them
}`
	r := parseSimpleRule("mal.yar", src)
	if r.ID != "mal" {
		t.Errorf("ID = %q", r.ID)
	}
	if len(r.Patterns) != 2 || r.Patterns[0] != "evil-marker" || r.Patterns[1] != "second" {
		t.Errorf("patterns = %q", r.Patterns)
	}
}

func TestScannerDisabledCases(t *testing.T) {
	if NewScanner("", quiet).Enabled() {
		t.Error("empty dir enabled")
	}
	if NewScanner(filepath.Join(t.TempDir(), "missing"), quiet).Enabled() {
		t.Error("missing dir enabled")
	}
	empty := t.TempDir()
	if NewScanner(empty, quiet).Enabled() {
		t.Error("dir without rules enabled")
	}
	// A disabled scanner never matches, even on a matching file.
	f := writeFile(t, t.TempDir(), "bin", "evil-marker")
	if m, ok := NewScanner("", quiet).ScanBinary(f); ok || m != nil {
		t.Error("disabled scanner matched")
	}
}

func TestScanBinaryMatches(t *testing.T) {
	rules := t.TempDir()
	writeFile(t, rules, "a.yar", "$a = \"evil-marker\"\n")
	writeFile(t, rules, "b.yar", "$a = \"other-marker\"\n")
	writeFile(t, rules, "ignored.txt", "$a = \"evil-marker\"\n")
	s := NewScanner(rules, quiet)
	if !s.Enabled() || len(s.rules) != 2 {
		t.Fatalf("enabled=%v rules=%d (only .yar files load)", s.Enabled(), len(s.rules))
	}
	files := t.TempDir()
	hit := writeFile(t, files, "hit", "xx evil-marker yy")
	miss := writeFile(t, files, "miss", "benign")
	both := writeFile(t, files, "both", "evil-marker other-marker")

	if m, ok := s.ScanBinary(hit); !ok || len(m) != 1 || m[0] != "a" {
		t.Errorf("hit: %v %v", m, ok)
	}
	if _, ok := s.ScanBinary(miss); ok {
		t.Error("benign file matched")
	}
	if m, _ := s.ScanBinary(both); len(m) != 2 {
		t.Errorf("both: %v", m)
	}
	if _, ok := s.ScanBinary(filepath.Join(files, "nonexistent")); ok {
		t.Error("unreadable file matched")
	}
}

func TestScanEvent(t *testing.T) {
	rules := t.TempDir()
	writeFile(t, rules, "a.yar", "$a = \"evil-marker\"\n")
	s := NewScanner(rules, quiet)
	f := writeFile(t, t.TempDir(), "hit", "evil-marker")

	ev := model.NewEvent("ebpf", model.SeverityInfo)
	if a := s.ScanEvent(context.Background(), ev); a != nil {
		t.Error("event without path produced alert")
	}
	ev.Tags["path"] = f
	a := s.ScanEvent(context.Background(), ev)
	if a == nil || a.RuleID != "yara.match" || a.Reason != "YARA match: a" || a.Mode != model.ModeDetect {
		t.Fatalf("alert = %+v", a)
	}
	ev.Tags["path"] = writeFile(t, t.TempDir(), "benign", "nothing")
	if a := s.ScanEvent(context.Background(), ev); a != nil {
		t.Error("benign produced alert")
	}
}

func fakeEngine(t *testing.T, script string) *External {
	t.Helper()
	bin := writeFile(t, t.TempDir(), "yara", "#!/bin/sh\n"+script+"\n")
	e := &External{Bin: bin, RuleDir: t.TempDir(), Timeout: 2 * time.Second}
	e.available.Store(true)
	return e
}

func TestExternalUnavailableAndNoRuleDir(t *testing.T) {
	e := &External{RuleDir: "x"}
	if e.Available() {
		t.Error("available by default")
	}
	if _, err := e.Scan(context.Background(), "/x"); err == nil {
		t.Error("unavailable engine must error")
	}
	e2 := fakeEngine(t, "echo should_not_run")
	e2.RuleDir = ""
	if m, err := e2.Scan(context.Background(), "/x"); m != nil || err != nil {
		t.Errorf("empty RuleDir: %v %v", m, err)
	}
}

func TestExternalParsesOutputAndExitCodes(t *testing.T) {
	e := fakeEngine(t, "echo 'rule_one /tmp/f'; echo; echo 'rule_two'")
	m, err := e.Scan(context.Background(), "/tmp/f")
	if err != nil || len(m) != 2 || m[0] != "rule_one" || m[1] != "rule_two" {
		t.Errorf("parse: %v %v", m, err)
	}
	// non-zero exit with empty stderr == "no match"
	e = fakeEngine(t, "exit 1")
	if m, err := e.Scan(context.Background(), "/tmp/f"); m != nil || err != nil {
		t.Errorf("silent nonzero: %v %v", m, err)
	}
	// non-zero exit WITH stderr is a real error
	e = fakeEngine(t, "echo 'boom: bad rule' >&2; exit 2")
	if _, err := e.Scan(context.Background(), "/tmp/f"); err == nil {
		t.Error("engine failure with stderr was swallowed")
	}
}

// A hung engine must be killed at Timeout. The total (not a single-call
// latency) is bounded far below the script's 30s sleep.
func TestExternalTimeoutKillsEngine(t *testing.T) {
	e := fakeEngine(t, "exec sleep 30")
	e.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, _ = e.Scan(context.Background(), "/tmp/f")
	if time.Since(start) > 15*time.Second {
		t.Fatalf("engine not killed on timeout (took %v)", time.Since(start))
	}
}
