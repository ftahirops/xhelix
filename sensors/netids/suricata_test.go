package netids

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestReadEVELineRetainsPartialAndBoundsOversizedRecords(t *testing.T) {
	first := bufio.NewReaderSize(strings.NewReader("part"), 4)
	line, complete, oversized, discarding, err := readEVELine(first, nil, false, 16)
	if !errors.Is(err, io.EOF) || complete || oversized || discarding || string(line) != "part" {
		t.Fatalf("partial record = (%q, %v, %v, %v, %v)", line, complete, oversized, discarding, err)
	}
	second := bufio.NewReaderSize(strings.NewReader("ial\n"), 4)
	line, complete, oversized, discarding, err = readEVELine(second, line, discarding, 16)
	if err != nil || !complete || oversized || discarding || string(line) != "partial\n" {
		t.Fatalf("completed record = (%q, %v, %v, %v, %v)", line, complete, oversized, discarding, err)
	}

	large := bufio.NewReaderSize(strings.NewReader("123456789012345\nnext\n"), 4)
	line, complete, oversized, discarding, err = readEVELine(large, nil, false, 8)
	if err != nil || !complete || !oversized || discarding || line != nil {
		t.Fatalf("oversized record = (%q, %v, %v, %v, %v)", line, complete, oversized, discarding, err)
	}
	line, complete, oversized, discarding, err = readEVELine(large, nil, discarding, 8)
	if err != nil || !complete || oversized || discarding || string(line) != "next\n" {
		t.Fatalf("record after oversized = (%q, %v, %v, %v, %v)", line, complete, oversized, discarding, err)
	}
}

func TestEveTailerBoundsOversizedRecordAndSurfacesDecodeLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eve.json")
	contents := fmt.Sprintf("%s\n{\"event_type\":\"flow\"}\n", strings.Repeat("x", maxEVELineBytes+1))
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	tailer := NewEveTailer(path)
	out := make(chan model.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tailer.tail(ctx, f, out) }()
	deadline := time.Now().Add(time.Second)
	// LinesRead is bumped before the record is projected and delivered, so
	// wait for the delivered event too: cancelling between the two races the
	// tailer's select on ctx.Done() against the send (flaky under -race).
	for (tailer.LinesRead() != 2 || len(out) != 1) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if tailer.DecodeDropped() != 1 {
		t.Fatalf("decode dropped=%d, want 1", tailer.DecodeDropped())
	}
	sensor := NewSensor("", "", "", "test")
	sensor.tailer = tailer
	health := sensor.Health()
	if health.DropDecode != 1 || health.DropCount != 1 || health.EventsReceived != 2 || len(out) != 1 {
		t.Fatalf("health=%+v events=%d", health, len(out))
	}
}

func TestSuricataSupervisorMissingBinaryIsNoOp(t *testing.T) {
	s := &SuricataSupervisor{
		BinaryPath: "/nonexistent/suricata-not-here",
	}
	ctx := context.Background()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start should be no-op when binary missing, got %v", err)
	}
	if s.Healthy() {
		t.Error("missing binary should not be healthy")
	}
	if err := s.Stop(ctx); err != nil {
		t.Errorf("Stop: %v", err)
	}
}

func TestEveTailerProjectsAlerts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eve.json")
	if err := os.WriteFile(path, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}

	tailer := NewEveTailer(path)
	out := make(chan model.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = tailer.Run(ctx, out) }()

	// Give the tailer a moment to open the file and seek to end
	// before we append. Without this, a fast writer can race ahead
	// and the tailer's seek lands past the new bytes.
	time.Sleep(150 * time.Millisecond)

	// Append an alert line.
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	_, _ = f.WriteString(`{"timestamp":"2026-04-30T16:02:01Z","event_type":"alert",` +
		`"src_ip":"10.0.0.5","dest_ip":"203.0.113.7","proto":"TCP",` +
		`"alert":{"action":"allowed","signature_id":2001234,` +
		`"signature":"ET WEB Log4j","severity":2,"category":"Web Attack"}}` + "\n")
	f.Close()

	select {
	case ev := <-out:
		if ev.Tags["sig_id"] != "2001234" {
			t.Errorf("sig_id = %q", ev.Tags["sig_id"])
		}
		if ev.Severity != model.SeverityHigh {
			t.Errorf("severity = %v, want high", ev.Severity)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event received from tailer")
	}
}
