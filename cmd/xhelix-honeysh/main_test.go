package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/deception/honeysh"
)

func TestEnvHelpers(t *testing.T) {
	t.Setenv("HS_A", "")
	if envOr("HS_A", "def") != "def" {
		t.Error("empty env must use default")
	}
	t.Setenv("HS_A", "set")
	if envOr("HS_A", "def") != "set" {
		t.Error("env ignored")
	}
	for in, want := range map[string]uint64{"": 0, "42": 42, "-1": 0, "abc": 0, "18446744073709551615": 18446744073709551615, "18446744073709551616": 0} {
		t.Setenv("HS_N", in)
		if got := envUint64("HS_N"); got != want {
			t.Errorf("envUint64(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestOpenLoggerFileAppendsWith0600(t *testing.T) {
	t.Setenv("XHELIX_HONEYSH_LOG_FD", "")
	p := filepath.Join(t.TempDir(), "h.jsonl")
	for i := 0; i < 2; i++ {
		l, closer, err := openLogger(p)
		if err != nil || closer == nil {
			t.Fatal(err)
		}
		l.OnSessionStart(honeysh.SessionMeta{SessionID: "s", RemoteIP: "203.0.113.5"})
		closer.Close()
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("log perms = %v", st.Mode().Perm())
	}
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d (must append)", len(lines))
	}
}

func TestOpenLoggerErrors(t *testing.T) {
	t.Setenv("XHELIX_HONEYSH_LOG_FD", "not-a-number")
	if _, _, err := openLogger(""); err == nil {
		t.Error("bad fd string accepted")
	}
	t.Setenv("XHELIX_HONEYSH_LOG_FD", "")
	if _, _, err := openLogger(filepath.Join(t.TempDir(), "no", "such", "dir", "x")); err == nil {
		t.Error("unwritable path accepted")
	}
	l, closer, err := openLogger("")
	if err != nil || closer != nil || l == nil {
		t.Errorf("default stderr logger: %v %v %v", l, closer, err)
	}
}

func TestJSONLLoggerEmitsOneValidObjectPerLine(t *testing.T) {
	var buf bytes.Buffer
	l := &jsonlLogger{w: &buf}
	l.OnSessionStart(honeysh.SessionMeta{SessionID: "s1", User: "www-data"})
	l.OnCommand(honeysh.CommandEvent{SessionID: "s1", Raw: "cat /etc/passwd\nwith newline \"quoted\"", Sequence: 1})
	l.OnSessionEnd("eof", honeysh.SessionEnd{SessionID: "s1", Commands: 1})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d: %q", len(lines), buf.String())
	}
	want := []string{"session_start", "command", "session_end"}
	for i, ln := range lines {
		var rec struct {
			Type string          `json:"type"`
			Body json.RawMessage `json:"body"`
		}
		if err := json.Unmarshal([]byte(ln), &rec); err != nil || rec.Type != want[i] {
			t.Errorf("line %d: %v %q", i, err, ln)
		}
	}
	if !strings.Contains(lines[2], `"reason":"eof"`) {
		t.Errorf("session_end lacks reason: %s", lines[2])
	}
}

// End-to-end through the library: attacker input never reaches a real shell
// and a command is forensically logged.
func TestShellSessionLogsCommands(t *testing.T) {
	var logbuf, out bytes.Buffer
	s := honeysh.New(honeysh.Config{User: "www-data", Host: "web", CWD: "/var/www/html"}, &jsonlLogger{w: &logbuf})
	if _, err := s.Serve(strings.NewReader("id\nwhoami\nexit\n"), &out, honeysh.SessionMeta{RemoteIP: "203.0.113.5"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logbuf.String(), `"type":"command"`) || !strings.Contains(logbuf.String(), `"RemoteIP":"203.0.113.5"`) {
		t.Errorf("log: %s", logbuf.String())
	}
	if out.Len() == 0 {
		t.Error("no fake output produced")
	}
}
