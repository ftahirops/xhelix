//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/xhelix/xhelix/sensors"
)

func TestValidateObjectABI(t *testing.T) {
	valid := &ebpf.CollectionSpec{
		Maps: map[string]*ebpf.MapSpec{
			"xh_events":        {Type: ebpf.RingBuf, MaxEntries: 8 * 1024 * 1024},
			"xh_reserve_stats": {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 2},
		},
		Programs: map[string]*ebpf.ProgramSpec{
			"exec": {SectionName: "tp/sched/sched_process_exec"},
			"exit": {SectionName: "tp/sched/sched_process_exit"},
		},
	}
	if err := validateObjectABI(valid); err != nil {
		t.Fatalf("valid object contract rejected: %v", err)
	}

	missingMap := *valid
	missingMap.Maps = map[string]*ebpf.MapSpec{"xh_events": {Type: ebpf.RingBuf, MaxEntries: 8 * 1024 * 1024}}
	if err := validateObjectABI(&missingMap); err == nil || !strings.Contains(err.Error(), "xh_reserve_stats") {
		t.Fatalf("missing required map was not identified: %v", err)
	}

	wrongMapType := *valid
	wrongMapType.Maps = map[string]*ebpf.MapSpec{
		"xh_events":        {Type: ebpf.Hash, MaxEntries: 8 * 1024 * 1024},
		"xh_reserve_stats": {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8, MaxEntries: 2},
	}
	if err := validateObjectABI(&wrongMapType); err == nil || !strings.Contains(err.Error(), "xh_events") {
		t.Fatalf("wrong map type was not identified: %v", err)
	}

	missingHook := *valid
	missingHook.Programs = map[string]*ebpf.ProgramSpec{"exec": {SectionName: "tp/sched/sched_process_exec"}}
	if err := validateObjectABI(&missingHook); err == nil || !strings.Contains(err.Error(), "sched_process_exit") {
		t.Fatalf("missing required process hook was not identified: %v", err)
	}
}

func TestValidateBuiltObjectABIWhenAvailable(t *testing.T) {
	path := filepath.Join("..", "..", "dist", "bpf", "xhelix-progs.o")
	if _, err := os.Stat(path); err != nil {
		t.Skip("fresh BPF object is not present; run make ebpf to exercise the artifact contract")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatalf("load freshly built BPF object: %v", err)
	}
	if err := validateObjectABI(spec); err != nil {
		t.Fatalf("freshly built object violates runtime ABI: %v", err)
	}
}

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
	b.status.Programs = []sensors.ProgramHealth{{Name: "exec", Hook: "tp/sched/sched_process_exec", State: "attached"}}
	b.status.Reason = "partial coverage: 1 programs skipped"
	b.healthy.Store(true)
	now := time.Now().UTC()
	b.last.Store(now.UnixNano())
	h := s.Health()
	if !h.Healthy || h.AttachedPrograms != 3 || h.SkippedPrograms != 1 || h.ObjectPath == "" || !h.LastEvent.Equal(now) {
		t.Fatalf("attachment state missing: %+v", h)
	}
	if len(h.Programs) != 1 || h.Programs[0].State != "attached" {
		t.Fatalf("per-program status missing: %+v", h.Programs)
	}
	h.Programs[0].State = "mutated-copy"
	if b.status.Programs[0].State != "attached" {
		t.Fatal("Health returned an aliased program status slice")
	}
}

func TestCoverageGapAndLossAccountingReasonsAreBothVisible(t *testing.T) {
	b := &linuxBackend{}
	b.recordCoverageGap(2, "TLS plaintext uprobe coverage unavailable: no supported libssl library found")
	b.healthy.Store(true)

	h := b.Health()
	if h.SkippedPrograms != 2 {
		t.Fatalf("skipped TLS probes = %d, want 2", h.SkippedPrograms)
	}
	if !strings.Contains(h.Reason, "TLS plaintext uprobe coverage unavailable") {
		t.Fatalf("coverage reason missing: %q", h.Reason)
	}
	if !strings.Contains(h.Reason, "kernel loss accounting unavailable") {
		t.Fatalf("loss-accounting reason hid or replaced coverage reason: %q", h.Reason)
	}
}

func TestAppendHealthReasonDoesNotDuplicate(t *testing.T) {
	got := appendHealthReason("partial coverage; reader failed", "reader failed")
	if got != "partial coverage; reader failed" {
		t.Fatalf("duplicate reason = %q", got)
	}
}
