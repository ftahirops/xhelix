package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/model"
)

// fakeDaemon starts a process whose /proc/<pid>/comm is "xhelix" (a copy of
// sleep named xhelix) and returns a pidfile pointing at it.
func fakeDaemon(t *testing.T, name string) string {
	t.Helper()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	data, _ := os.ReadFile(sleep)
	d := t.TempDir()
	bin := filepath.Join(d, name)
	if err := os.WriteFile(bin, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	pidf := filepath.Join(d, "pid")
	os.WriteFile(pidf, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600)
	return pidf
}

func TestCheckDaemonAlive(t *testing.T) {
	w := &watchdog{pidPath: filepath.Join(t.TempDir(), "none")}
	if c, _ := w.checkDaemonAlive(); c != 2 {
		t.Errorf("missing pidfile code=%d", c)
	}
	bad := filepath.Join(t.TempDir(), "pid")
	os.WriteFile(bad, []byte("not-a-number"), 0o600)
	w.pidPath = bad
	if c, _ := w.checkDaemonAlive(); c != 2 {
		t.Errorf("garbage pid code=%d", c)
	}
	os.WriteFile(bad, []byte("99999999"), 0o600)
	if c, _ := w.checkDaemonAlive(); c != 2 {
		t.Errorf("nonexistent pid code=%d", c)
	}

	w.pidPath = fakeDaemon(t, "xhelix")
	if c, why := w.checkDaemonAlive(); c != 0 {
		t.Errorf("live xhelix: code=%d %s", c, why)
	}
	// A live PID that is NOT xhelix (pid reuse / wrong pidfile) must fail.
	w.pidPath = fakeDaemon(t, "impostor")
	if c, why := w.checkDaemonAlive(); c != 2 || !strings.Contains(why, "impostor") {
		t.Errorf("impostor: code=%d %s", c, why)
	}
}

func TestCheckSocketReachable(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	w := &watchdog{sockPath: sock}
	if c, _ := w.checkSocketReachable(); c != 5 {
		t.Errorf("no socket code=%d", c)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	defer ln.Close()
	if c, why := w.checkSocketReachable(); c != 0 {
		t.Errorf("listening socket code=%d %s", c, why)
	}
	ln.Close() // stale socket file left behind, nobody listening
	if c, _ := w.checkSocketReachable(); c != 5 {
		t.Errorf("stale socket code=%d", c)
	}
}

func TestCheckAlertsFlowing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alerts.jsonl")
	w := &watchdog{alertsPath: p, staleSecs: 600}
	if c, _ := w.checkAlertsFlowing(); c != 4 {
		t.Errorf("missing file code=%d", c)
	}
	os.WriteFile(p, []byte("{}\n"), 0o600)
	if c, why := w.checkAlertsFlowing(); c != 0 {
		t.Errorf("fresh code=%d %s", c, why)
	}
	old := time.Now().Add(-time.Hour)
	os.Chtimes(p, old, old)
	if c, why := w.checkAlertsFlowing(); c != 4 || !strings.Contains(why, "unchanged") {
		t.Errorf("stale code=%d %s", c, why)
	}
}

func TestRaiseWritesAlarmLogAndWebhook(t *testing.T) {
	var got alarm
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
	}))
	defer srv.Close()
	log := filepath.Join(t.TempDir(), "sub", "watchdog.jsonl")
	w := &watchdog{alarmLog: log, webhook: srv.URL}
	w.raise(alarm{Kind: "alerts-stale", Reason: "r1", ExitCode: 4})
	w.raise(alarm{Kind: "daemon-missing", Reason: "r2", ExitCode: 2})
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("alarm log lines = %d (must append)", len(lines))
	}
	var a alarm
	json.Unmarshal([]byte(lines[0]), &a)
	if a.Kind != "alerts-stale" || a.ExitCode != 4 {
		t.Errorf("line0 = %+v", a)
	}
	if got.Kind != "daemon-missing" {
		t.Errorf("webhook got %+v", got)
	}
	// unreachable webhook must not panic or hang beyond its client timeout
	w.webhook = "http://127.0.0.1:1/x"
	w.raise(alarm{Kind: "k"})
}

func TestRunOnceReportsFirstFailingCheckWithItsExitCode(t *testing.T) {
	d := t.TempDir()
	w := &watchdog{
		pidPath:    filepath.Join(d, "nopid"),
		sockPath:   filepath.Join(d, "nosock"),
		alertsPath: filepath.Join(d, "noalerts"),
		alarmLog:   filepath.Join(d, "alarm.jsonl"),
		staleSecs:  600,
	}
	if c := w.runOnce(); c != 2 {
		t.Fatalf("daemon missing should win: code=%d", c)
	}
	b, _ := os.ReadFile(w.alarmLog)
	if !strings.Contains(string(b), `"kind":"daemon-missing"`) {
		t.Errorf("alarm log = %s", b)
	}
	if kindForCheck(1) != "socket-unreachable" || kindForCheck(2) != "alerts-stale" ||
		kindForCheck(3) != "chain-verify-failed" || kindForCheck(9) != "unknown" {
		t.Error("kindForCheck mapping wrong")
	}
}

func TestChainCheckSkipsAreExplicit(t *testing.T) {
	// No pubkey configured, or verifier not installed: documented skip (0).
	w := &watchdog{chainDir: t.TempDir(), verifyBin: "/nonexistent/xhelix-verify"}
	if c, _ := w.checkChainVerifies(); c != 3 {
		t.Errorf("no pub must fail closed: %d", c)
	}
	w.noChainCheck = true
	if c, _ := w.checkChainVerifies(); c != 0 {
		t.Errorf("explicit opt-out: %d", c)
	}
	w.noChainCheck = false
	w.pubHex = "00"
	if c, _ := w.checkChainVerifies(); c != 3 {
		t.Errorf("no verifier must fail closed: %d", c)
	}
	// verifier present but chain dir missing is a failure
	fake := filepath.Join(t.TempDir(), "v")
	os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o700)
	w.verifyBin = fake
	w.chainDir = filepath.Join(t.TempDir(), "gone")
	if c, _ := w.checkChainVerifies(); c != 3 {
		t.Errorf("missing chain dir: %d", c)
	}
}

// End to end with the REAL xhelix-verify: a valid chain must pass and a
// tampered one must fail.
func TestChainCheckWithRealVerifier(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	verifyBin := filepath.Join(t.TempDir(), "xhelix-verify")
	if out, err := exec.Command("go", "build", "-o", verifyBin, "../xhelix-verify").CombinedOutput(); err != nil {
		t.Fatalf("build verifier: %v\n%s", err, out)
	}
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c, err := chain.New(dir, priv)
	if err != nil {
		t.Fatal(err)
	}
	c.BatchCap = 1
	for i := 0; i < 3; i++ {
		c.Add(model.NewEvent("test", model.SeverityInfo))
	}
	c.Close()

	w := &watchdog{chainDir: dir, pubHex: hex.EncodeToString(pub), verifyBin: verifyBin}
	if code, why := w.checkChainVerifies(); code != 0 {
		t.Fatalf("valid chain rejected: code=%d %s", code, why)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.bin"))
	b, _ := os.ReadFile(files[1])
	b[len(b)-1] ^= 0xff
	os.WriteFile(files[1], b, 0o600)
	if code, _ := w.checkChainVerifies(); code != 3 {
		t.Fatalf("tampered chain accepted: code=%d", code)
	}
}
