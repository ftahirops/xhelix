//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSumPerCPULossCounters(t *testing.T) {
	if got := sumPerCPU([]uint64{2, 0, 7, 11}); got != 20 {
		t.Fatalf("per-CPU counter sum = %d, want 20", got)
	}
	if sumPerCPU(nil) != 0 {
		t.Fatal("empty counters must sum to zero")
	}
}

func TestResolveObjectRequiresInstalledArtifact(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.o")
	if _, err := resolveObject([]string{missing}); err == nil || !strings.Contains(err.Error(), "object missing") {
		t.Fatalf("missing telemetry must be an error, got %v", err)
	}
	if _, err := resolveObject([]string{dir}); err == nil {
		t.Fatal("directory accepted as telemetry object")
	}
	path := filepath.Join(dir, "present.o")
	if err := os.WriteFile(path, []byte("ELF validation belongs to loader"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveObject([]string{missing, path}); err != nil || got != path {
		t.Fatalf("discovery got %q, %v", got, err)
	}
}

func TestSensorReadinessReportsBackendState(t *testing.T) {
	b := &linuxBackend{}
	s := &Sensor{backend: b}
	if h := s.Health(); h.Healthy || h.Reason == "" || !h.LastEvent.IsZero() {
		t.Fatalf("unstarted backend must not look active: %+v", h)
	}
	b.status.ObjectPath = "/test/telemetry.o"
	b.status.AttachedPrograms = 3
	b.status.SkippedPrograms = 1
	b.status.Reason = "partial coverage: 1 programs skipped"
	b.healthy.Store(true)
	now := time.Now().UTC()
	b.last.Store(now.UnixNano())
	h := s.Health()
	if !h.Healthy || h.AttachedPrograms != 3 || h.SkippedPrograms != 1 || h.ObjectPath == "" || !h.LastEvent.Equal(now) {
		t.Fatalf("attachment state missing: %+v", h)
	}
}
