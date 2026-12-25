package lsmaudit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func denial(n int) string {
	return fmt.Sprintf(`Apr 30 16:02:00 host kernel: audit: type=1400 audit(1714492920.123:%d): apparmor="DENIED" operation="open" profile="/usr/sbin/cupsd" name="/etc/shadow%d" pid=1234 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=0`+"\n", n, n)
}

func appendLine(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func startTailer(t *testing.T, path string, buf int) (*Tailer, chan model.Event) {
	t.Helper()
	tl := NewTailer(path, "h1")
	out := make(chan model.Event, buf)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := tl.Start(ctx, out); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tl.Stop(ctx) })
	return tl, out
}

func waitEvent(t *testing.T, out <-chan model.Event, what string) model.Event {
	t.Helper()
	select {
	case ev := <-out:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatalf("no event: %s", what)
		return model.Event{}
	}
}

// New denials appended after start are delivered; history before start is not
// replayed; junk lines are skipped.
func TestTailerDeliversOnlyNewDenials(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendLine(t, p, denial(1)) // before start: must not be replayed
	_, out := startTailer(t, p, 8)
	time.Sleep(200 * time.Millisecond)
	appendLine(t, p, "not an audit line\n"+denial(2))
	ev := waitEvent(t, out, "denial 2")
	if ev.Tags["lsm"] != "apparmor" || ev.Host != "h1" {
		t.Fatalf("%+v", ev)
	}
	select {
	case extra := <-out:
		t.Fatalf("replayed or invented an event: %+v", extra)
	case <-time.After(300 * time.Millisecond):
	}
}

// audit.log is rotated by logrotate/auditd. After rotation the sensor must
// follow the NEW file, not sit forever on the renamed inode.
func TestTailerFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	appendLine(t, p, "")
	_, out := startTailer(t, p, 8)
	time.Sleep(200 * time.Millisecond)
	appendLine(t, p, denial(1))
	waitEvent(t, out, "pre-rotation")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendLine(t, p, denial(2)) // new file, first line already present
	ev := waitEvent(t, out, "post-rotation denial lost: tailer is stuck on the rotated inode")
	if ev.Tags["lsm"] != "apparmor" {
		t.Fatalf("%+v", ev)
	}
}

// A truncation (copytruncate rotation) must also be followed.
func TestTailerFollowsTruncation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendLine(t, p, denial(1)+denial(2))
	_, out := startTailer(t, p, 8)
	time.Sleep(200 * time.Millisecond)
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	appendLine(t, p, denial(3))
	waitEvent(t, out, "denial after truncation")
}

// When the consumer is slow the denial is lost, but it must be COUNTED and
// reported by Health, never dropped silently.
func TestTailerCountsDroppedDenials(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendLine(t, p, "")
	tl, out := startTailer(t, p, 1)
	time.Sleep(200 * time.Millisecond)
	for i := 0; i < 5; i++ {
		appendLine(t, p, denial(i))
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && tl.Health().DropCount < 4 {
		time.Sleep(20 * time.Millisecond)
	}
	h := tl.Health()
	if h.DropCount < 4 || h.Reason == "" {
		t.Fatalf("channel-full drops not reported: %+v (queued=%d)", h, len(out))
	}
}

func TestTailerNoSourceIsHealthyButQuiet(t *testing.T) {
	tl := &Tailer{}
	if err := tl.Start(context.Background(), make(chan model.Event)); err != nil {
		t.Fatal(err)
	}
	if tl.Name() != "lsm.audit" {
		t.Error(tl.Name())
	}
}

func TestTailerDoubleStartRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendLine(t, p, "")
	tl, out := startTailer(t, p, 1)
	if err := tl.Start(context.Background(), out); err == nil {
		t.Fatal("second Start accepted")
	}
}
