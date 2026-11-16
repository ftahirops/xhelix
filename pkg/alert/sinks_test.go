package alert

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func makeAlert(rule string) model.Alert {
	return model.Alert{
		RuleID: rule,
		Reason: "test reason for " + rule,
		Mode:   model.ModeDetect,
		Event: model.Event{
			Time:     time.Now(),
			Severity: model.SeverityNotice,
			PID:      1234,
			Comm:     "tester",
			Sensor:   "test",
		},
	}
}

func TestFileSink_ZeroOptionsUseSafeBounds(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "alerts.jsonl")
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()

	if fs.maxBytes != DefaultFileSinkMaxSizeBytes || fs.keep != 7 {
		t.Fatalf("zero-value options should use bounded defaults, got max=%d keep=%d", fs.maxBytes, fs.keep)
	}
}

func TestFileSink_DefaultIsBounded(t *testing.T) {
	fs, err := NewFileSink(filepath.Join(t.TempDir(), "alerts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if fs.maxBytes != DefaultFileSinkMaxSizeBytes || fs.keep != 7 {
		t.Fatalf("default retention = (%d bytes, %d files), want (%d bytes, 7 files)", fs.maxBytes, fs.keep, DefaultFileSinkMaxSizeBytes)
	}
}

func TestFileSink_RotatesAtSizeBound(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "alerts.jsonl")
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{
		MaxSizeBytes: 512, // small — easy to overflow
		Keep:         2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()

	// Multiple entries exercise rotation and retention shifting.
	for i := 0; i < 6; i++ {
		if err := fs.Send(context.Background(), makeAlert("rule_x")); err != nil {
			t.Fatal(err)
		}
	}

	// Expected state: active file exists, .1 + .2 exist, .3 must NOT
	// (would exceed Keep=2).
	for _, suffix := range []string{"", ".1", ".2"} {
		if _, err := os.Stat(path + suffix); err != nil {
			t.Errorf("expected file %q to exist: %v", path+suffix, err)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Errorf("file %s should not exist (keep=2)", path+".3")
	}
}

func TestFileSink_ActiveFileNeverExceedsCap(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "alerts.jsonl")
	const cap = 512
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{
		MaxSizeBytes: cap,
		Keep:         3,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()

	for i := 0; i < 200; i++ {
		if err := fs.Send(context.Background(), makeAlert("rule_x")); err != nil {
			t.Fatal(err)
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Every accepted record fits within the configured per-file cap.
	if st.Size() > cap {
		t.Errorf("active file size %d > cap %d", st.Size(), cap)
	}
}

func TestFileSink_PreservesContentJSONOneLinePerEntry(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "alerts.jsonl")
	fs, err := NewFileSink(path)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		if err := fs.Send(context.Background(), makeAlert("rule_y")); err != nil {
			t.Fatal(err)
		}
	}
	fs.Close()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	lines := 0
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			t.Errorf("line %d not JSON-shaped: %q", lines, line)
		}
		if !strings.Contains(line, "rule_y") {
			t.Errorf("line %d missing rule id: %q", lines, line)
		}
		lines++
	}
	if lines != 3 {
		t.Errorf("got %d lines, want 3", lines)
	}
}

func TestFileSink_SeedsCounterFromExistingFile(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "alerts.jsonl")

	// Pre-create a file that's already over cap.
	pre := strings.Repeat("a", 1024) + "\n"
	if err := os.WriteFile(path, []byte(pre), 0o640); err != nil {
		t.Fatal(err)
	}

	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{
		MaxSizeBytes: 1024,
		Keep:         2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()

	// First Send should immediately rotate because the existing file
	// is already past the cap.
	if err := fs.Send(context.Background(), makeAlert("rule_z")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Errorf("first Send on pre-overflow file should rotate: %v", err)
	}
}

func TestFileSink_KeepDefault(t *testing.T) {
	// When MaxSizeBytes > 0 but Keep == 0, the sink should default
	// to a sensible Keep value (we picked 7).
	tmp := t.TempDir()
	path := filepath.Join(tmp, "alerts.jsonl")
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{
		MaxSizeBytes: 512,
		Keep:         0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if fs.keep != 7 {
		t.Errorf("default Keep = %d, want 7", fs.keep)
	}
}

func TestFileSink_RejectsOverlargeAlert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: 128, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if err := fs.Send(context.Background(), makeAlert("oversized")); !errors.Is(err, ErrAlertRecordTooLarge) {
		t.Fatalf("oversized record error = %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 0 {
		t.Fatalf("oversized alert wrote %d bytes", st.Size())
	}
}

func TestFileSink_RotationFailureDoesNotWriteOrLoseWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: 2048, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	// Simulate a file at its configured rotation threshold without relying
	// on a specific serialized Alert length.
	fs.writtenBytes.Store(fs.maxBytes)
	// A non-empty directory cannot be removed as the oldest retained file.
	if err := os.Mkdir(path+".1", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path+".1", "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fs.Send(context.Background(), makeAlert("second")); err == nil {
		t.Fatal("rotation failure was reported as a successful file delivery")
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("writer was not reopened after failed rotation: %v", err)
	}
	if after.Size() != 0 {
		t.Fatalf("failed send wrote into active file: %d bytes", after.Size())
	}
	if fs.w == nil {
		t.Fatal("writer remained unavailable after failed rotation")
	}
}

func TestFileSinkRejectsUnboundedRetentionOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	if _, err := NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: -1, Keep: 1}); err == nil {
		t.Fatal("negative file cap accepted")
	}
	if _, err := NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: MaxFileSinkMaxSizeBytes + 1, Keep: 1}); err == nil {
		t.Fatal("oversized file cap accepted")
	}
	if _, err := NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: 1, Keep: MaxFileSinkKeep + 1}); err == nil {
		t.Fatal("unbounded retention count accepted")
	}
}

type partialFileSinkWriter struct {
	n   int
	err error
}

func (w partialFileSinkWriter) Write(p []byte) (int, error) { return w.n, w.err }
func (w partialFileSinkWriter) Close() error                { return nil }

func TestFileSinkPartialWriteKeepsAccurateCapacityAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	fs, err := NewFileSinkWithOptions(path, FileSinkOptions{MaxSizeBytes: 4096, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	fs.w = partialFileSinkWriter{n: 7, err: errors.New("injected write failure")}
	if err := fs.Send(context.Background(), makeAlert("partial")); err == nil {
		t.Fatal("partial write reported success")
	}
	if got := fs.writtenBytes.Load(); got != 7 {
		t.Fatalf("partial bytes not accounted: %d", got)
	}
	fs.w = nil // simulate a failed reopen or interrupted writer lifecycle
	fs.writtenBytes.Store(0)
	if err := fs.Send(context.Background(), makeAlert("recovered")); err != nil {
		t.Fatalf("writer did not recover: %v", err)
	}
}
