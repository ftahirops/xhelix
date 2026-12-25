package yara

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func shellEngine(t *testing.T, body string) *External {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "yara")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := &External{Bin: bin, RuleDir: dir, Timeout: 200 * time.Millisecond}
	e.available.Store(true)
	return e
}

// A scan that times out must be reported as an error (unscanned),
// never as "no match".
func TestExternalScanTimeoutIsNotNoMatch(t *testing.T) {
	e := shellEngine(t, "exec sleep 5")
	m, err := e.Scan(context.Background(), "/bin/true")
	if err == nil {
		t.Fatalf("timeout returned no error (matches=%v): fail-open", m)
	}
}

func TestExternalScanKilledBySignalIsError(t *testing.T) {
	e := shellEngine(t, "kill -9 $$")
	if _, err := e.Scan(context.Background(), "/bin/true"); err == nil {
		t.Fatal("engine killed by signal reported as no match")
	}
}

func TestExternalScanCleanNoMatchAndMatch(t *testing.T) {
	e := shellEngine(t, "exit 1")
	if m, err := e.Scan(context.Background(), "/bin/true"); err != nil || m != nil {
		t.Fatalf("exit1 empty: %v %v", m, err)
	}
	e = shellEngine(t, "echo evil_rule /bin/true")
	if m, err := e.Scan(context.Background(), "/bin/true"); err != nil || len(m) != 1 || m[0] != "evil_rule" {
		t.Fatalf("match: %v %v", m, err)
	}
}
