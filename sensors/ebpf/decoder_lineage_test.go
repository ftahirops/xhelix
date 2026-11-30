package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// v3Rec builds a record with the full v3 lineage header (88 bytes, matching
// struct xh_event_hdr in all.bpf.c) followed by payload.
type v3Hdr struct {
	kind                      EventKind
	pid, ppid                 uint32
	cgroup                    uint64
	start, event, parentStart uint64
	pidns, parentPidns        uint32
	comm                      string
}

func (h v3Hdr) bytes(payload []byte) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, uint64(0xdeadbeef))
	binary.Write(&buf, binary.LittleEndian, uint32(h.kind)|hdrV2Flag|hdrV3Flag)
	binary.Write(&buf, binary.LittleEndian, h.pid)
	binary.Write(&buf, binary.LittleEndian, h.pid) // tid
	binary.Write(&buf, binary.LittleEndian, h.ppid)
	binary.Write(&buf, binary.LittleEndian, uint32(33)) // uid
	binary.Write(&buf, binary.LittleEndian, uint32(33)) // gid
	binary.Write(&buf, binary.LittleEndian, h.cgroup)
	var c [16]byte
	copy(c[:], h.comm)
	buf.Write(c[:])
	binary.Write(&buf, binary.LittleEndian, h.start)
	binary.Write(&buf, binary.LittleEndian, h.event)
	binary.Write(&buf, binary.LittleEndian, h.parentStart)
	binary.Write(&buf, binary.LittleEndian, h.pidns)
	binary.Write(&buf, binary.LittleEndian, h.parentPidns)
	if buf.Len() != 88 {
		panic("v3 header must be 88 bytes")
	}
	buf.Write(payload)
	return buf.Bytes()
}

func spawnPayload(image string) []byte {
	p := make([]byte, 256+12)
	copy(p, image)
	return p
}

func TestDecodeV3HeaderCarriesNamespaceAndParentGeneration(t *testing.T) {
	h := v3Hdr{kind: KindProcSpawn, pid: 200, ppid: 100, cgroup: 7, start: 5_000, event: 9_000, parentStart: 1_000, pidns: 4026531836, parentPidns: 4026531836, comm: "curl"}
	ev, err := Decode(h.bytes(spawnPayload("/usr/bin/curl")))
	if err != nil {
		t.Fatal(err)
	}
	k := ev.KernelIdentity
	if k == nil || k.StartBootNS != 5_000 || k.EventBootNS != 9_000 || k.PIDNamespaceID != 4026531836 ||
		k.ParentStartBootNS != 1_000 || k.ParentPIDNamespaceID != 4026531836 || k.ParentCGroupID != 0 {
		t.Fatalf("v3 identity not decoded: %+v", k)
	}
	if ev.Image != "/usr/bin/curl" || ev.Tags["kind"] != "proc_spawn" || ev.Sensor != "ebpf.proc" {
		t.Fatalf("payload offset broken by v3 header: image=%q tags=%v", ev.Image, ev.Tags)
	}
	if k.Observed || k.BootID != "" {
		t.Fatal("decoder must not invent backend trust")
	}

	// A parent generation newer than the child is a torn read: unknown.
	h.parentStart = 6_000
	ev, err = Decode(h.bytes(spawnPayload("/usr/bin/curl")))
	if err != nil {
		t.Fatal(err)
	}
	if ev.KernelIdentity.ParentStartBootNS != 0 || ev.KernelIdentity.PIDNamespaceID != 4026531836 {
		t.Fatalf("impossible parent generation must be dropped: %+v", ev.KernelIdentity)
	}
}

func TestDecodeV3FlagRequiresV2AndFullHeader(t *testing.T) {
	h := v3Hdr{kind: KindProcExit, pid: 2, ppid: 1, start: 10, event: 20, comm: "x"}
	rec := h.bytes(make([]byte, 4))
	if _, err := Decode(rec[:hdrSize+24]); err == nil {
		t.Fatal("truncated v3 header accepted")
	}
	bad := append([]byte(nil), rec...)
	binary.LittleEndian.PutUint32(bad[8:12], uint32(KindProcExit)|hdrV3Flag)
	if _, err := Decode(bad); err == nil {
		t.Fatal("v3 flag without v2 flag accepted")
	}
}

func forkPayload(childPID, childNS uint32, childStart, childCG uint64) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, childPID)
	binary.Write(&b, binary.LittleEndian, childNS)
	binary.Write(&b, binary.LittleEndian, childStart)
	binary.Write(&b, binary.LittleEndian, childCG)
	return b.Bytes()
}

func TestDecodeProcForkProjectsOntoChild(t *testing.T) {
	// Header = the forking parent (php-fpm master, pid 100, its parent pid 1).
	h := v3Hdr{kind: KindProcFork, pid: 100, ppid: 1, cgroup: 42, start: 1_000, event: 9_000, parentStart: 10, pidns: 0xEFFFFFFC, parentPidns: 0xEFFFFFFC, comm: "php-fpm"}
	ev, err := Decode(h.bytes(forkPayload(101, 0xEFFFFFFC, 8_000, 43)))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Sensor != "ebpf.fork" || ev.Tags["kind"] != "proc_fork" || ev.Tags["fork_only"] != "true" {
		t.Fatalf("fork classification: sensor=%q tags=%v", ev.Sensor, ev.Tags)
	}
	if ev.PID != 101 || ev.TID != 101 || ev.ParentPID != 100 || ev.CGroupID != 43 || ev.Comm != "php-fpm" {
		t.Fatalf("fork not projected onto child: pid=%d tid=%d ppid=%d cg=%d comm=%q", ev.PID, ev.TID, ev.ParentPID, ev.CGroupID, ev.Comm)
	}
	k := ev.KernelIdentity
	if k == nil || k.StartBootNS != 8_000 || k.EventBootNS != 9_000 || k.PIDNamespaceID != 0xEFFFFFFC ||
		k.ParentStartBootNS != 1_000 || k.ParentPIDNamespaceID != 0xEFFFFFFC || k.ParentCGroupID != 42 {
		t.Fatalf("fork generations wrong: %+v", k)
	}
	// Inconsistent generations are rejected rather than producing a PID-only node.
	for name, rec := range map[string][]byte{
		"child-older-than-parent": h.bytes(forkPayload(101, 1, 500, 43)),
		"child-start-zero":        h.bytes(forkPayload(101, 1, 0, 43)),
		"child-is-parent":         h.bytes(forkPayload(100, 1, 8_000, 43)),
		"truncated":               h.bytes(forkPayload(101, 1, 8_000, 43)[:16]),
	} {
		if _, err := Decode(rec); err == nil {
			t.Fatalf("%s: inconsistent fork record accepted", name)
		}
	}
}

// clone(CLONE_PARENT): the child's real_parent is the forker's PARENT. The
// header names the forker, which would be a wrong parent; the extended payload
// carries the true one.
func TestDecodeProcForkCloneParentUsesRealParent(t *testing.T) {
	h := v3Hdr{kind: KindProcFork, pid: 100, ppid: 1, cgroup: 42, start: 1_000, event: 9_000, parentStart: 10, pidns: 5, parentPidns: 5, comm: "helper"}
	ext := func(realPPID, realNS uint32, realStart uint64) []byte {
		var b bytes.Buffer
		b.Write(forkPayload(101, 5, 8_000, 43))
		binary.Write(&b, binary.LittleEndian, realPPID)
		binary.Write(&b, binary.LittleEndian, realNS)
		binary.Write(&b, binary.LittleEndian, realStart)
		return b.Bytes()
	}
	// Plain fork: real parent == forker.
	ev, err := Decode(h.bytes(ext(100, 5, 1_000)))
	if err != nil || ev.ParentPID != 100 || ev.Tags["fork_clone_parent"] != "" || ev.KernelIdentity.ParentCGroupID != 42 {
		t.Fatalf("plain fork changed: err=%v ppid=%d tags=%v", err, ev.ParentPID, ev.Tags)
	}
	// CLONE_PARENT: real parent is pid 1 (start 10).
	ev, err = Decode(h.bytes(ext(1, 5, 10)))
	if err != nil {
		t.Fatal(err)
	}
	k := ev.KernelIdentity
	if ev.ParentPID != 1 || k.ParentStartBootNS != 10 || k.ParentPIDNamespaceID != 5 || k.ParentCGroupID != 0 || ev.Tags["fork_clone_parent"] != "true" {
		t.Fatalf("clone-parent not attributed to real parent: ppid=%d k=%+v tags=%v", ev.ParentPID, k, ev.Tags)
	}
	if ev.Tags["fork_forker_pid"] != "100" || ev.Tags["fork_forker_start_boot_ns"] != "1000" || ev.Tags["fork_forker_pid_ns"] != "5" {
		t.Fatalf("forker identity not carried for clone-parent: %v", ev.Tags)
	}
	// A real parent that started after the child is inconsistent.
	if _, err := Decode(h.bytes(ext(1, 5, 9_000))); err == nil {
		t.Fatal("real parent younger than child accepted")
	}
}

func TestDecodeNetAcceptIsInboundSocketPerspective(t *testing.T) {
	h := v3Hdr{kind: KindNetAccept, pid: 300, ppid: 1, cgroup: 9, start: 1_000, event: 9_000, parentStart: 10, pidns: 5, parentPidns: 5, comm: "nginx"}
	var p bytes.Buffer
	binary.Write(&p, binary.LittleEndian, uint32(2))
	p.Write(make([]byte, 12))
	p.Write([]byte{198, 51, 100, 7})                     // remote peer
	binary.Write(&p, binary.LittleEndian, uint16(51234)) // peer port
	binary.Write(&p, binary.LittleEndian, uint16(443))   // local port
	p.Write(make([]byte, 12))
	p.Write([]byte{10, 0, 0, 5}) // local addr
	ev, err := Decode(h.bytes(p.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"kind": "net_accept", "dst_ip": "198.51.100.7", "dst_port": "51234", "src_port": "443",
		"peer_ip": "198.51.100.7", "local_ip": "10.0.0.5", "local_port": "443",
		"direction": "inbound", "outbound": "false", "protocol": "tcp", "family": "inet",
	}
	for k, v := range want {
		if ev.Tags[k] != v {
			t.Fatalf("tag %s=%q want %q (all=%v)", k, ev.Tags[k], v, ev.Tags)
		}
	}
	if ev.Sensor != "ebpf.net" || ev.PID != 300 || ev.Comm != "nginx" {
		t.Fatalf("accept attribution: sensor=%q pid=%d comm=%q", ev.Sensor, ev.PID, ev.Comm)
	}
}
