package ebpf

import (
	"encoding/binary"
	"strings"
	"testing"
)

func fcWritePayloadBytes(ino uint64, dev, gen uint32, first, last uint64, flags, op, class uint32) []byte {
	b := make([]byte, 48)
	le := binary.LittleEndian
	le.PutUint64(b[0:], ino)
	le.PutUint32(b[8:], dev)
	le.PutUint32(b[12:], gen)
	le.PutUint64(b[16:], first)
	le.PutUint64(b[24:], last)
	le.PutUint32(b[32:], flags)
	le.PutUint32(b[36:], op)
	le.PutUint32(b[40:], class)
	return b
}

func fcHitPayloadBytes(path string, op uint32) []byte {
	b := make([]byte, 96+256)
	le := binary.LittleEndian
	le.PutUint64(b[0:], 77)       // ino
	le.PutUint32(b[8:], 26)       // dev
	le.PutUint32(b[12:], 9)       // gen
	le.PutUint64(b[16:], 1000)    // first
	le.PutUint64(b[24:], 2000)    // last
	le.PutUint64(b[32:], 31337)   // writer_start
	le.PutUint64(b[40:], 555)     // writer_cgroup
	le.PutUint64(b[48:], 40000)   // chmod_start
	le.PutUint32(b[56:], 4321)    // writer_pid
	le.PutUint32(b[60:], 4026531) // writer_pidns
	le.PutUint32(b[64:], 4400)    // chmod_pid
	le.PutUint32(b[68:], 4026531) // chmod_pidns
	le.PutUint32(b[72:], FCFlagChmodX|FCFlagRewritten)
	le.PutUint32(b[76:], op)
	le.PutUint32(b[80:], 3)
	le.PutUint64(b[88:], 9000)
	copy(b[96:], path)
	return b
}

func TestDecodeFileWrite(t *testing.T) {
	h := v3Hdr{kind: KindFileWrite, pid: 4321, ppid: 1, cgroup: 555, start: 31337, event: 9000, parentStart: 10, pidns: 4, parentPidns: 4, comm: "curl"}
	ev, err := Decode(h.bytes(fcWritePayloadBytes(77, 26, 9, 1000, 2000, FCFlagRewritten|FCFlagMultiWriter, 1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf.filechain" || ev.Tags["kind"] != "file_write" || ev.Tags["fc_op"] != "write" {
		t.Fatalf("sensor/kind/op: %s %s %s", ev.Sensor, ev.Tags["kind"], ev.Tags["fc_op"])
	}
	for k, want := range map[string]string{"fc_ino": "77", "fc_dev": "26", "fc_gen": "9", "fc_first_write_ns": "1000", "fc_last_write_ns": "2000",
		"fc_flags": "rewritten,multi_writer", "fc_class": "2"} {
		if ev.Tags[k] != want {
			t.Errorf("%s=%q want %q", k, ev.Tags[k], want)
		}
	}
	if _, has := ev.Tags["path"]; has {
		t.Fatal("a file_write record must never carry a path")
	}
	chmod, err := Decode(h.bytes(fcWritePayloadBytes(77, 26, 9, 1, 2, FCFlagChmodX|FCFlagWriterUnknown, 2, 255)))
	if err != nil || chmod.Tags["fc_op"] != "chmod" || chmod.Tags["fc_flags"] != "chmod_x,writer_unknown" {
		t.Fatalf("chmod decode: %v %v", err, chmod.Tags)
	}
}

func TestDecodeFileTaintHit(t *testing.T) {
	h := v3Hdr{kind: KindFileTaintHit, pid: 5000, ppid: 1, cgroup: 1, start: 50000, event: 60000, parentStart: 10, pidns: 4, parentPidns: 4, comm: "sh"}
	for op, want := range map[uint32]string{0: "exec_open", 1: "read_open", 2: "mmap_exec"} {
		ev, err := Decode(h.bytes(fcHitPayloadBytes("/tmp/x", op)))
		if err != nil {
			t.Fatal(err)
		}
		if ev.Sensor != "ebpf.filechain" || ev.Tags["kind"] != "file_taint_hit" || ev.Tags["fc_op"] != want {
			t.Fatalf("op %d: %s %s %s", op, ev.Sensor, ev.Tags["kind"], ev.Tags["fc_op"])
		}
		for k, w := range map[string]string{"fc_ino": "77", "fc_dev": "26", "fc_gen": "9", "fc_writer_pid": "4321", "fc_writer_start": "31337",
			"fc_writer_pidns": "4026531", "fc_writer_cgroup": "555", "fc_chmod_pid": "4400", "fc_chmod_start": "40000", "fc_now_ns": "9000",
			"fc_flags": "rewritten,chmod_x", "fc_class": "3", "path": "/tmp/x"} {
			if ev.Tags[k] != w {
				t.Errorf("%s=%q want %q", k, ev.Tags[k], w)
			}
		}
	}
	// an mmap hit has no path: the tag is absent, not stale garbage
	b := fcHitPayloadBytes("", 2)
	for i := 96; i < len(b); i++ {
		b[i] = 0
	}
	ev, err := Decode(h.bytes(b))
	if err != nil {
		t.Fatal(err)
	}
	if _, has := ev.Tags["path"]; has {
		t.Fatalf("empty path must not produce a path tag: %q", ev.Tags["path"])
	}
}

func TestDecodeFileChainTruncatedRecordsRefused(t *testing.T) {
	h := v3Hdr{kind: KindFileTaintHit, pid: 5000, ppid: 1, cgroup: 1, start: 50000, event: 60000, parentStart: 10, pidns: 4, parentPidns: 4, comm: "sh"}
	if _, err := Decode(h.bytes(make([]byte, 40))); err == nil || !strings.Contains(err.Error(), "file_taint_hit") {
		t.Fatalf("truncated hit accepted: %v", err)
	}
	h.kind = KindFileWrite
	if _, err := Decode(h.bytes(make([]byte, 20))); err == nil || !strings.Contains(err.Error(), "file_write") {
		t.Fatalf("truncated write accepted: %v", err)
	}
}

func TestDecodeExecWrittenHit(t *testing.T) {
	h := v3Hdr{kind: KindProcSpawn, pid: 200, ppid: 100, cgroup: 7, start: 5_000, event: 9_000, parentStart: 1_000, pidns: 4, parentPidns: 4, comm: "x"}
	p := make([]byte, 296)
	copy(p, "/tmp/x")
	binary.LittleEndian.PutUint64(p[280:], 4242)
	binary.LittleEndian.PutUint32(p[288:], 26)
	binary.LittleEndian.PutUint32(p[292:], 1)
	ev, err := Decode(h.bytes(p))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tags["written_hit"] != "true" || ev.Tags["exe_ino"] != "4242" || ev.Tags["exe_dev"] != "26" {
		t.Fatalf("tags: %v", ev.Tags)
	}
	p[292] = 0
	if ev, _ = Decode(h.bytes(p)); ev.Tags["written_hit"] == "true" {
		t.Fatal("written_hit set without the kernel flag")
	}
	// a pre-P2b-G object (payload 280 bytes) carries no inode/hit fields
	old, _ := Decode(h.bytes(spawnPayloadAudit("/bin/sh", 1, 2)))
	if _, has := old.Tags["exe_ino"]; has || old.Tags["written_hit"] == "true" {
		t.Fatalf("old object grew file-chain tags: %v", old.Tags)
	}
}

func TestFCFlagNamesStable(t *testing.T) {
	if got := FCFlagNames(0x1f); got != "rewritten,chmod_x,writer_unknown,exec_at_write,multi_writer" {
		t.Fatalf("flag names: %q", got)
	}
	if FCFlagNames(0) != "" {
		t.Fatal("zero flags must render empty")
	}
}

func TestDecodeFileWriteFloodOp(t *testing.T) {
	h := v3Hdr{kind: KindFileWrite, pid: 4321, ppid: 1, cgroup: 555, start: 31337, event: 9000, parentStart: 10, pidns: 4, parentPidns: 4, comm: "flooder"}
	ev, err := Decode(h.bytes(fcWritePayloadBytes(0, 0, 0, 5, 5, 0, 3, 255)))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Tags["fc_op"] != "write_flood" || ev.Tags["kind"] != "file_write" || ev.PID != 4321 {
		t.Fatalf("flood op: %v", ev.Tags)
	}
}
