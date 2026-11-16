//go:build linux

package baseline

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPinnedEvidenceRejectsUnsafeIndividualFiles(t *testing.T) {
	for _, mode := range []string{"symlink", "hardlink", "group-write", "world-write", "setuid", "setgid", "sticky", "foreign-owner", "fifo", "directory"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			name := "2026-11-15.jsonl"
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), path); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(t.TempDir(), "alias")); err != nil {
					t.Fatal(err)
				}
			case "group-write":
				if err := os.Chmod(path, 0620); err != nil {
					t.Fatal(err)
				}
			case "world-write":
				if err := os.Chmod(path, 0602); err != nil {
					t.Fatal(err)
				}
			case "setuid":
				if err := os.Chmod(path, 0600|os.ModeSetuid); err != nil {
					t.Fatal(err)
				}
			case "setgid":
				if err := os.Chmod(path, 0600|os.ModeSetgid); err != nil {
					t.Fatal(err)
				}
			case "sticky":
				if err := os.Chmod(path, 0600|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
			case "foreign-owner":
				if os.Geteuid() != 0 {
					t.Skip("foreign file ownership fixture requires chown authority")
				}
				if err := os.Chown(path, 23456, -1); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() {
				f, err := openEvidenceFile(dir, name, 1024)
				if f != nil {
					_ = f.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unsafe evidence file accepted", mode)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("special-file admission blocked", mode)
			}
		})
	}
}
func TestPinnedEvidenceRejectsUnsafeRootsAndRelativeNames(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "row"), []byte("row"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dir, name string }{{alias, "row"}, {dir, "../row"}, {dir, "."}, {dir, "/row"}, {dir, ""}, {"relative", "row"}} {
		f, err := openEvidenceFile(tc.dir, tc.name, 1024)
		if f != nil {
			f.Close()
		}
		if err == nil {
			t.Fatal("unsafe root/name accepted", tc)
		}
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if f, err := openEvidenceFile(dir, "row", 1024); err == nil {
		f.Close()
		t.Fatal("writable directory object accepted")
	}
}
func TestEvidenceReadRemainsOnOpenedObjectAfterRename(t *testing.T) {
	for _, mode := range []string{"file-replacement", "directory-replacement"} {
		t.Run(mode, func(t *testing.T) {
			outer := t.TempDir()
			dir := filepath.Join(outer, "evidence")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "row")
			if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			f, err := openEvidenceFile(dir, "row", 1024)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if mode == "file-replacement" {
				if err := os.Rename(path, filepath.Join(dir, "old")); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(dir, filepath.Join(outer, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(f)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != "original" {
				t.Fatal("read followed replaced pathname", string(raw))
			}
		})
	}
}
func TestEvidenceStoredAndGrowingFileBudgetCannotBecomeCleanEOF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "row")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := openEvidenceFile(dir, "row", 4); err == nil {
		f.Close()
		t.Fatal("oversized stored file accepted")
	}
	f, err := openEvidenceFile(dir, "row", 16)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	appendFile, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appendFile.Write([]byte(strings.Repeat("x", 32))); err != nil {
		t.Fatal(err)
	}
	if err := appendFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(f); !errors.Is(err, errEvidenceReadBudget) {
		t.Fatal("growing file truncated into clean EOF", err)
	}
	if _, err := io.ReadAll(boundedEvidenceReader(strings.NewReader("1234"), 4)); err != nil {
		t.Fatal("exact budget rejected", err)
	}
	if _, err := io.ReadAll(boundedEvidenceReader(strings.NewReader("12345"), 4)); !errors.Is(err, errEvidenceReadBudget) {
		t.Fatal("over-budget stream accepted", err)
	}
}
func TestHistoryReadersRejectUnsafeFilesAndPreserveGzipBudgets(t *testing.T) {
	dir := t.TempDir()
	from := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	name := "2026-11-15.jsonl"
	path := filepath.Join(dir, name)
	row := `{"binary":"app","hour":"2026-11-15T00:00:00Z","events":1}` + "\n"
	if err := os.WriteFile(path, []byte(row), 0600); err != nil {
		t.Fatal(err)
	}
	count := 0
	if err := walkHistory(path, func(Window) { count++ }); err != nil || count != 1 {
		t.Fatal("safe history rejected", err, count)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if err := walkHistory(path, func(Window) { t.Fatal("unsafe history visited") }); err == nil {
		t.Fatal("unsafe file became clean scorer history")
	}
	if err := scanProposalHistory(context.Background(), dir, from, from.Add(time.Hour), func([]byte) error { t.Fatal("unsafe proposal history visited"); return nil }); err == nil {
		t.Fatal("unsafe file became clean proposal history")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write([]byte(row)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	path += ".gz"
	if err := os.WriteFile(path, compressed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	count = 0
	if err := walkHistory(path, func(Window) { count++ }); err != nil || count != 1 {
		t.Fatal("safe compressed history rejected", err, count)
	}
	if err := walkHistoryBounded(path, func(Window) {}, 8); !errors.Is(err, errEvidenceReadBudget) {
		t.Fatal("decompressed budget became clean EOF", err)
	}
}

func TestUnsafeHistoryCannotReplaceEstablishedBaseline(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{BaselineDir: dir, WarmupHours: 1})
	s.Score(&Window{Binary: "stable", Hour: now.Add(-4 * time.Hour)}, now)
	s.Score(&Window{Binary: "stable", Hour: now.Add(-2 * time.Hour)}, now)
	path := filepath.Join(dir, now.Format("2006-01-02")+".jsonl")
	if err := os.WriteFile(path, []byte(`{"binary":"untrusted","hour":"2026-11-15T00:00:00Z"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadBaseline(now); err == nil {
		t.Fatal("unsafe history reported a clean rebuild")
	}
	if len(s.baselines) != 1 || s.baselines["stable"] == nil || s.baselines["untrusted"] != nil {
		t.Fatal("failed read replaced established state")
	}
}
