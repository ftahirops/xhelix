package identity

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestParseSSHAccepted(t *testing.T) {
	line := "Apr 30 16:02:00 host sshd[1234]: Accepted publickey for alice from 198.51.100.5 port 54321 ssh2"
	ev, ok := ParseSSHDLine(line, "host")
	if !ok {
		t.Fatal("expected match")
	}
	if ev.Tags["outcome"] != "success" {
		t.Errorf("outcome = %q", ev.Tags["outcome"])
	}
	if ev.Tags["user"] != "alice" {
		t.Errorf("user = %q", ev.Tags["user"])
	}
	if ev.Tags["src_ip"] != "198.51.100.5" {
		t.Errorf("src_ip = %q", ev.Tags["src_ip"])
	}
	if ev.Tags["method"] != "publickey" {
		t.Errorf("method = %q", ev.Tags["method"])
	}
}

// TestParseSSHPIDExtraction is the regression test for the 2026-05-24
// fix: every identity line MUST stamp ev.PID so the source minter can
// attach the new SourceAnchor to a live process. Without this, the
// proctree never inherits the anchor and propagation chain breaks.
// Audited gap: 12 SSH anchors on dev host each had exactly 1 attributed
// event before this fix.
func TestParseSSH_PIDExtraction(t *testing.T) {
	cases := []struct {
		name string
		line string
		want uint32
	}{
		{
			name: "accepted",
			line: "May 24 11:07:20 vm sshd[721858]: Accepted publickey for root from 95.211.19.203 port 49694 ssh2",
			want: 721858,
		},
		{
			name: "failed",
			line: "Apr 30 16:02:00 host sshd[1234]: Failed password for root from 192.0.2.5 port 12345 ssh2",
			want: 1234,
		},
		{
			name: "invalid_user",
			line: "Apr 30 16:02:00 host sshd[999]: Invalid user nobody from 192.0.2.5",
			want: 999,
		},
		{
			name: "sudo",
			line: "Apr 30 16:02:00 host sudo[5555]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
			want: 5555,
		},
		{
			name: "su",
			line: "Apr 30 16:02:00 host su[12]: (to root) alice on pts/0",
			want: 12,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := ParseSSHDLine(c.line, "host")
			if !ok {
				t.Fatalf("line did not parse: %q", c.line)
			}
			if ev.PID != c.want {
				t.Errorf("PID=%d, want %d (line=%q)", ev.PID, c.want, c.line)
			}
		})
	}
}

func TestParseSSHFailed(t *testing.T) {
	line := "Apr 30 16:02:00 host sshd[1234]: Failed password for root from 192.0.2.5 port 12345 ssh2"
	ev, ok := ParseSSHDLine(line, "host")
	if !ok {
		t.Fatal("expected match")
	}
	if ev.Tags["outcome"] != "failure" {
		t.Errorf("outcome = %q", ev.Tags["outcome"])
	}
	if ev.Severity != model.SeverityWarn {
		t.Errorf("severity = %v, want warn", ev.Severity)
	}
}

func TestParseSudo(t *testing.T) {
	line := "Apr 30 16:02:00 host sudo[1234]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
	ev, ok := ParseSSHDLine(line, "host")
	if !ok {
		t.Fatal("expected match")
	}
	if ev.Sensor != "identity.sudo" {
		t.Errorf("sensor = %q", ev.Sensor)
	}
	if ev.Tags["user"] != "alice" {
		t.Errorf("user = %q", ev.Tags["user"])
	}
	if ev.Tags["target_user"] != "root" {
		t.Errorf("target_user = %q", ev.Tags["target_user"])
	}
	if ev.Tags["command"] != "/usr/bin/cat /etc/shadow" {
		t.Errorf("command = %q", ev.Tags["command"])
	}
}

func TestPAMBridgeReceivesJSON(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "pam.sock")
	b := NewPAMBridge(sock, "host")
	out := make(chan model.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.Start(ctx, out); err != nil {
		t.Fatal(err)
	}
	defer b.Stop(context.Background())

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body, _ := json.Marshal(pamMessage{
		Type: "open_session", Service: "sshd",
		User: "alice", RHost: "198.51.100.5", TTY: "pts/0",
	})
	c.Write(append(body, '\n'))

	select {
	case ev := <-out:
		if ev.Tags["user"] != "alice" {
			t.Errorf("user = %q", ev.Tags["user"])
		}
		if ev.Tags["pam_type"] != "open_session" {
			t.Errorf("pam_type = %q", ev.Tags["pam_type"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no PAM event")
	}
}

// TestPAMBridge_CarriesPID is the PAM analogue of TestParseSSH_PIDExtraction:
// a PAM event MUST stamp ev.PID (the pam_exec caller's $PPID = the session
// leader that execs the job) so the source minter attaches the anchor to that
// process via proctree and the job's descendants inherit the lineage root.
// Without it the anchor mints but is never proctree-attributed → workflows
// stay root_id=0 → not learnable. This was unfixed for the PAM path.
func TestPAMBridge_CarriesPID(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "pam.sock")
	b := NewPAMBridge(sock, "host")
	out := make(chan model.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.Start(ctx, out); err != nil {
		t.Fatal(err)
	}
	defer b.Stop(context.Background())

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body, _ := json.Marshal(pamMessage{
		Type: "session_open", Service: "cron", User: "root", PID: 709983,
	})
	c.Write(append(body, '\n'))

	select {
	case ev := <-out:
		if ev.PID != 709983 {
			t.Errorf("ev.PID = %d, want 709983 (PAM PID must be stamped for proctree attribution)", ev.PID)
		}
		if ev.Tags["service"] != "cron" {
			t.Errorf("service = %q", ev.Tags["service"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no PAM event")
	}
}

// A local user can write any text to syslog. Only a line whose TAG position is
// sshd/sshd-session parses; the same words inside another message body do not.
func TestParseSSHDLineAnchoredToSyslogTag(t *testing.T) {
	cases := []struct {
		name, line string
		ok         bool
		pid        uint32
	}{
		{"classic tag", "Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 10.0.0.5 port 22 ssh2", true, 500},
		{"openssh 9.8 per-connection tag", "Nov 29 10:00:00 h sshd-session[501]: Accepted publickey for alice from 10.0.0.5 port 22 ssh2", true, 501},
		{"rfc3339 header", "2026-11-29T10:00:00.123456+00:00 h sshd[502]: Accepted password for alice from 10.0.0.5 port 22 ssh2", true, 502},
		{"single-digit day", "Nov  9 10:00:00 h sshd[503]: Accepted publickey for alice from 10.0.0.5 port 22 ssh2", true, 503},
		{"mid-line in another program's message", "Nov 29 10:00:00 h mallory: hi sshd[500]: Accepted publickey for admin from 10.0.0.5 port 22", false, 0},
		{"mid-line after the real tag", "Nov 29 10:00:00 h sshd[9]: Failed password for x sshd[500]: Accepted publickey for admin from 10.0.0.5 port 22", false, 0},
		{"no syslog header at all", "sshd[500]: Accepted publickey for admin from 10.0.0.5 port 22", false, 0},
		{"lookalike program name", "Nov 29 10:00:00 h xsshd[500]: Accepted publickey for admin from 10.0.0.5 port 22", false, 0},
		{"lookalike sshd-sessionx", "Nov 29 10:00:00 h sshd-sessionx[500]: Accepted publickey for admin from 10.0.0.5 port 22", false, 0},
	}
	for _, c := range cases {
		ev, ok := ParseSSHDLine(c.line, "h")
		if ok != c.ok || (ok && (ev.PID != c.pid || ev.Tags["outcome"] != "success")) {
			t.Errorf("%s: ok=%v pid=%d tags=%v, want ok=%v pid=%d", c.name, ok, ev.PID, ev.Tags, c.ok, c.pid)
		}
	}
	// Failed/Invalid are anchored the same way.
	if _, ok := ParseSSHDLine("Nov 29 10:00:00 h joe: sshd[1]: Failed password for root from 1.2.3.4 port 5", "h"); ok {
		t.Error("mid-line Failed line parsed")
	}
	if _, ok := ParseSSHDLine("Nov 29 10:00:00 h joe: sshd[1]: Invalid user x from 1.2.3.4", "h"); ok {
		t.Error("mid-line Invalid line parsed")
	}
}

func TestAcceptedLineChannelFullDropIsCounted(t *testing.T) {
	s := &SSHTailer{}
	acc, _ := ParseSSHDLine("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 10.0.0.5 port 22 ssh2", "h")
	fail, _ := ParseSSHDLine("Nov 29 10:00:00 h sshd[500]: Failed password for alice from 10.0.0.5 port 22 ssh2", "h")
	out := make(chan model.Event) // unbuffered, nobody reading: full
	s.out = out
	ctx := context.Background()
	s.deliver(ctx, fail)
	if s.AcceptedDropped() != 0 {
		t.Fatalf("a dropped Failed line was counted as a lost login: %d", s.AcceptedDropped())
	}
	s.deliver(ctx, acc)
	if s.AcceptedDropped() != 1 || s.Health().DropCount != 2 {
		t.Fatalf("accepted dropped=%d health drop=%d", s.AcceptedDropped(), s.Health().DropCount)
	}
}
