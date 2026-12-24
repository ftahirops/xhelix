package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadDomainList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.txt")
	os.WriteFile(p, []byte("# comment\n\n  evil.example  \r\n#another\nc2.test\n"), 0o600)
	got, err := readDomainList(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "evil.example" || got[1] != "c2.test" {
		t.Errorf("got %q", got)
	}
	if _, err := readDomainList(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

// A line longer than bufio.Scanner's 64 KiB limit must surface as an error,
// not silently truncate the known-bad list (fail closed: main exits 2).
func TestReadDomainListOverlongLineIsError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "long.txt")
	os.WriteFile(p, []byte("ok.example\n"+strings.Repeat("a", 70000)+"\nafter.example\n"), 0o600)
	got, err := readDomainList(p)
	if err == nil {
		t.Fatalf("overlong line silently accepted: %q", got)
	}
}

func TestOpenLoggerErrorsAndDefaults(t *testing.T) {
	t.Setenv("XHELIX_DNSPOISON_LOG_FD", "x1")
	if _, _, err := openLogger(""); err == nil {
		t.Error("bad fd accepted")
	}
	t.Setenv("XHELIX_DNSPOISON_LOG_FD", "")
	if _, _, err := openLogger(filepath.Join(t.TempDir(), "no", "dir", "x")); err == nil {
		t.Error("unwritable path accepted")
	}
	p := filepath.Join(t.TempDir(), "d.jsonl")
	l, closer, err := openLogger(p)
	if err != nil || l == nil || closer == nil {
		t.Fatalf("file logger: %v", err)
	}
	closer.Close()
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("perms = %v", st.Mode().Perm())
	}
	if l, c, err := openLogger(""); err != nil || l == nil || c != nil {
		t.Errorf("stderr default: %v %v %v", l, c, err)
	}
}
