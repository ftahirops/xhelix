package ebpf

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
)

func spawnArgvPayload(argv []byte, flags uint32, withField bool) []byte {
	n := 296
	if withField {
		n = spawnArgvOff + 8 + spawnArgvMax
	}
	b := make([]byte, n)
	copy(b, "/bin/x")
	if withField {
		binary.LittleEndian.PutUint32(b[spawnArgvOff:], uint32(len(argv)))
		binary.LittleEndian.PutUint32(b[spawnArgvOff+4:], flags)
		copy(b[spawnArgvOff+8:], argv)
	}
	return b
}

func TestSpawnArgvFromKernelSurvivesExitedProcess(t *testing.T) {
	old := osReadFile
	defer func() { osReadFile = old }()
	osReadFile = func(string) ([]byte, error) { return nil, errors.New("process gone") }
	k0, p0, u0 := SpawnArgvCounts()

	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev.PID = 4242
	decodeProcSpawn(spawnArgvPayload([]byte("ab-7\x00--flag\x00v\x00"), 0, true), &ev)
	if ev.Tags["argv"] != "ab-7 --flag v" || ev.Tags["argv_source"] != "kernel" || ev.Tags["argc"] != "3" {
		t.Fatalf("argv=%q source=%q argc=%q", ev.Tags["argv"], ev.Tags["argv_source"], ev.Tags["argc"])
	}
	k1, p1, u1 := SpawnArgvCounts()
	if k1-k0 != 1 || p1 != p0 || u1 != u0 {
		t.Fatalf("counters kernel+%d proc+%d unavailable+%d", k1-k0, p1-p0, u1-u0)
	}
}

func TestSpawnArgvTruncatedFlag(t *testing.T) {
	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev.PID = 1
	decodeProcSpawn(spawnArgvPayload([]byte("a\x00b\x00"), 1, true), &ev)
	if ev.Tags["argv_truncated"] != "true" || ev.Tags["argv_source"] != "kernel" {
		t.Fatalf("tags=%v", ev.Tags)
	}
}

func TestSpawnArgvFallsBackToProcThenUnavailable(t *testing.T) {
	old := osReadFile
	defer func() { osReadFile = old }()

	osReadFile = func(string) ([]byte, error) { return []byte("old\x00style\x00"), nil }
	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev.PID = 77
	decodeProcSpawn(spawnArgvPayload(nil, 0, false), &ev) // object without the kernel capture
	if ev.Tags["argv"] != "old style" || ev.Tags["argv_source"] != "proc" {
		t.Fatalf("proc fallback: %v", ev.Tags)
	}

	osReadFile = func(string) ([]byte, error) { return nil, nil } // zombie: empty cmdline
	ev2 := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev2.PID = 78
	decodeProcSpawn(spawnArgvPayload(nil, 0, true), &ev2) // kernel read failed (argv_len 0)
	if _, has := ev2.Tags["argv"]; has || ev2.Tags["argv_source"] != "unavailable" {
		t.Fatalf("unavailable: %v", ev2.Tags)
	}
}
