package pipeline

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

// Phase L0 observation-correctness tests. Events are produced by the real
// eBPF decoder from raw records so sensor names and tags cannot drift from
// what the kernel object actually emits.

const (
	l0Boot   = "11111111-2222-3333-4444-555555555555"
	l0HostNS = 4026531836
)

type l0Rec struct {
	kind                      uint32
	pid, ppid                 uint32
	cgroup                    uint64
	start, event, parentStart uint64
	pidns, parentPidns        uint32
	comm                      string
	v3                        bool
}

func (h l0Rec) raw(payload []byte) []byte {
	var b bytes.Buffer
	kind := h.kind
	if h.v3 {
		kind |= 1<<31 | 1<<30
	}
	binary.Write(&b, binary.LittleEndian, uint64(1))
	binary.Write(&b, binary.LittleEndian, kind)
	binary.Write(&b, binary.LittleEndian, h.pid)
	binary.Write(&b, binary.LittleEndian, h.pid)
	binary.Write(&b, binary.LittleEndian, h.ppid)
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, h.cgroup)
	var c [16]byte
	copy(c[:], h.comm)
	b.Write(c[:])
	if h.v3 {
		for _, v := range []uint64{h.start, h.event, h.parentStart} {
			binary.Write(&b, binary.LittleEndian, v)
		}
		binary.Write(&b, binary.LittleEndian, h.pidns)
		binary.Write(&b, binary.LittleEndian, h.parentPidns)
	}
	b.Write(payload)
	return b.Bytes()
}

// decodeObserved runs the production decoder and then the two fields the
// backend reader stamps (boot id + trusted-boundary flag).
func decodeObserved(t *testing.T, raw []byte) model.Event {
	t.Helper()
	ev, err := ebpf.Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if ev.KernelIdentity != nil {
		ev.KernelIdentity.BootID = l0Boot
		ev.KernelIdentity.Observed = true
	}
	return ev
}

func spawnRaw(image string) []byte {
	p := make([]byte, 268)
	copy(p, image)
	return p
}

// Task 4: file_open records from the decoder carry sensor "ebpf.file"; the
// taint read side previously required "ebpf" and never fired.
func TestFileTaintReadSideFiresForDecodedEBPFFileOpen(t *testing.T) {
	ctx := context.Background()
	pt := proctree.New(0)
	ft := source.NewFileTaint(0, 0)
	p := &Pipeline{ProcTree: pt, FileTaint: ft}
	pt.OnSpawn(proctree.Node{PID: 100, PPID: 1, Comm: "wget"})
	pt.OnSpawn(proctree.Node{PID: 200, PPID: 1, Comm: "sh"})
	pt.AttributeSource(100, 42)

	write := model.NewEvent("fim", model.SeverityInfo)
	write.PID = 100
	write.Tags = map[string]string{"path": "/tmp/payload", "write": "true"}
	p.Handle(ctx, write)
	if _, ok := ft.Lookup("/tmp/payload"); !ok {
		t.Fatal("write side did not record provenance")
	}

	payload := make([]byte, 256+8)
	copy(payload, "/tmp/payload")
	read := decodeObserved(t, l0Rec{kind: uint32(ebpf.KindFileOpen), pid: 200, ppid: 1, comm: "sh"}.raw(payload))
	if read.Sensor != "ebpf.file" || read.Tags["kind"] != "file_open" || read.Tags["path"] != "/tmp/payload" {
		t.Fatalf("decoder contract changed: sensor=%q tags=%v", read.Sensor, read.Tags)
	}
	p.Handle(ctx, read)
	primary, cs := pt.SourceOf(200)
	if primary != 42 || !cs.Contains(42) {
		t.Fatalf("reader did not inherit writer source: primary=%d set=%v", primary, cs.Slice())
	}
	if read.Tags["file_writer_primary"] != "42" {
		t.Fatalf("writer hint missing: %v", read.Tags)
	}
	if got := classifyEventKind(read); got != source.KindFileRead {
		t.Fatalf("source graph kind = %q, want file_read", got)
	}
}

// Tasks 1+2: an exec'd child of an exec'd parent links under the v3 header,
// and a fork-only child becomes a node inheriting the parent's source.
func TestDecodedExecAndForkRecordsBuildInheritingTree(t *testing.T) {
	ctx := context.Background()
	pt := proctree.New(0)
	p := &Pipeline{ProcTree: pt}

	parent := l0Rec{kind: uint32(ebpf.KindProcSpawn), pid: 100, ppid: 1, cgroup: 7, start: 1_000, event: 1_100, parentStart: 10, pidns: l0HostNS, parentPidns: l0HostNS, comm: "server", v3: true}
	pev := decodeObserved(t, parent.raw(spawnRaw("/usr/sbin/server")))
	p.Handle(ctx, pev)
	pid, ok := proctree.IdentityFromEvent(pev)
	if !ok || !pt.AttributeSourceProcess(pid, 7, 77) {
		t.Fatal("parent generation not graphed")
	}

	child := l0Rec{kind: uint32(ebpf.KindProcSpawn), pid: 200, ppid: 100, cgroup: 7, start: 2_000, event: 2_100, parentStart: 1_000, pidns: l0HostNS, parentPidns: l0HostNS, comm: "child", v3: true}
	cev := decodeObserved(t, child.raw(spawnRaw("/usr/bin/child")))
	p.Handle(ctx, cev)
	if got, _ := p.sourceOfProcessEvent(cev); got != 77 {
		t.Fatalf("exec'd child source = %d, want inherited 77", got)
	}

	fork := l0Rec{kind: uint32(ebpf.KindProcFork), pid: 100, ppid: 1, cgroup: 7, start: 1_000, event: 3_100, parentStart: 10, pidns: l0HostNS, parentPidns: l0HostNS, comm: "server", v3: true}
	var fp bytes.Buffer
	binary.Write(&fp, binary.LittleEndian, uint32(300))
	binary.Write(&fp, binary.LittleEndian, uint32(l0HostNS))
	binary.Write(&fp, binary.LittleEndian, uint64(3_000))
	binary.Write(&fp, binary.LittleEndian, uint64(7))
	fev := decodeObserved(t, fork.raw(fp.Bytes()))
	p.Handle(ctx, fev)
	if fev.PID != 300 || fev.Sensor != "ebpf.fork" {
		t.Fatalf("fork event shape: pid=%d sensor=%q", fev.PID, fev.Sensor)
	}
	if got, _ := p.sourceOfProcessEvent(fev); got != 77 {
		t.Fatalf("fork-only child source = %d, want inherited 77", got)
	}
	// A later ordinary event from the fork-only worker resolves too.
	later := l0Rec{kind: uint32(ebpf.KindNetBytes), pid: 300, ppid: 100, cgroup: 7, start: 3_000, event: 4_000, parentStart: 1_000, pidns: l0HostNS, parentPidns: l0HostNS, comm: "server", v3: true}
	lev := decodeObserved(t, later.raw(make([]byte, 32)))
	if got, _ := p.sourceOfProcessEvent(lev); got != 77 {
		t.Fatalf("fork-only worker event source = %d, want 77", got)
	}
	if anc := pt.Ancestors(300, 0); len(anc) < 2 || anc[1].PID != 100 {
		t.Fatalf("fork-only worker has no parent edge: %+v", anc)
	}
}

// Task 3: an accepted connection reaches connstate as an inbound flow
// attributed to the accepting server process.
func TestDecodedNetAcceptFeedsConnTableInbound(t *testing.T) {
	tab := connstate.New(0)
	p := &Pipeline{ConnTable: tab}
	var ap bytes.Buffer
	binary.Write(&ap, binary.LittleEndian, uint32(2))
	ap.Write(make([]byte, 12))
	ap.Write([]byte{127, 0, 0, 1})
	binary.Write(&ap, binary.LittleEndian, uint16(40000))
	binary.Write(&ap, binary.LittleEndian, uint16(8080))
	ap.Write(make([]byte, 12))
	ap.Write([]byte{127, 0, 0, 1})
	rec := l0Rec{kind: uint32(ebpf.KindNetAccept), pid: 500, ppid: 1, cgroup: 9, start: 1_000, event: 2_000, parentStart: 10, pidns: l0HostNS, parentPidns: l0HostNS, comm: "server", v3: true}
	ev := decodeObserved(t, rec.raw(ap.Bytes()))
	p.Handle(context.Background(), ev)
	conn, ok := tab.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 8080, DstAddr: netip.MustParseAddr("127.0.0.1"), DstPort: 40000})
	if !ok {
		t.Fatalf("accept did not create a flow: %+v", tab.Snapshot())
	}
	if conn.Direction != connstate.DirInbound || conn.State != connstate.StateEstablished || conn.PID != 500 || conn.Comm != "server" {
		t.Fatalf("inbound flow wrong: %+v", conn)
	}
	if got := classifyEventKind(ev); got != source.KindNetAccept {
		t.Fatalf("source graph kind = %q, want net_accept", got)
	}
}
