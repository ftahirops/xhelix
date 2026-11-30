package pipeline

import (
	"strconv"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
)

// P2b-G pipeline wiring: kernel file_write / file_taint_hit records become
// writer snapshots, per-generation taints and dropped_* tags.

// fcFakeStat: system dirs are root-owned 0755, /tmp is sticky world-writable,
// anything under /opt/user is user-owned. Tests never depend on the host fs.
func fcFakeStat(p string) (filechain.FileStat, bool) {
	switch {
	case p == "/tmp" || p == "/var/tmp":
		return filechain.FileStat{UID: 0, Mode: 0o041777}, true
	case strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/opt/user"):
		return filechain.FileStat{UID: 1000, Mode: 0o100755}, true
	case p == "/" || p == "/usr" || p == "/bin" || p == "/usr/bin" || p == "/usr/sbin":
		return filechain.FileStat{UID: 0, Mode: 0o040755}, true
	case strings.HasPrefix(p, "/usr/") || strings.HasPrefix(p, "/bin/"):
		return filechain.FileStat{UID: 0, Mode: 0o100755}, true
	}
	return filechain.FileStat{}, false
}

type fcEnv struct {
	*rqEnv
	eng  *filechain.Engine
	next uint64
}

func newFCEnv(t *testing.T) *fcEnv {
	e := newRQEnv(t, false)
	eng := filechain.New(filechain.Config{Stat: fcFakeStat, EvalSymlinks: func(p string) (string, error) { return p, nil }})
	e.p.FileChain = eng
	return &fcEnv{rqEnv: e, eng: eng, next: 1}
}

func (e *fcEnv) writeEv(writer uint32, ino uint64, op string, flags string) model.Event {
	ev := e.newEvent("ebpf.filechain", writer, "file_write")
	ev.Tags["fc_op"], ev.Tags["fc_ino"], ev.Tags["fc_dev"], ev.Tags["fc_gen"] = op, strconv.FormatUint(ino, 10), "26", "7"
	ev.Tags["fc_flags"], ev.Tags["fc_class"] = flags, "0"
	ev.Tags["fc_first_write_ns"] = strconv.FormatUint(e.now, 10)
	ev.Tags["fc_last_write_ns"] = strconv.FormatUint(e.now, 10)
	e.p.Handle(e.ctx, ev)
	return ev
}

// hitEv: reader opens inode ino whose recorded writer is (writer, wStart).
func (e *fcEnv) hitEv(reader uint32, ino uint64, op string, writer uint32, wStart uint64, lastWrite uint64) model.Event {
	ev := e.newEvent("ebpf.filechain", reader, "file_taint_hit")
	t := ev.Tags
	t["fc_op"], t["fc_ino"], t["fc_dev"], t["fc_gen"] = op, strconv.FormatUint(ino, 10), "26", "7"
	t["fc_writer_pid"], t["fc_writer_start"] = strconv.FormatUint(uint64(writer), 10), strconv.FormatUint(wStart, 10)
	t["fc_chmod_pid"], t["fc_chmod_start"] = "0", "0"
	t["fc_flags"], t["fc_class"] = "", "0"
	t["fc_first_write_ns"], t["fc_last_write_ns"] = strconv.FormatUint(lastWrite, 10), strconv.FormatUint(lastWrite, 10)
	t["fc_now_ns"] = strconv.FormatUint(e.now+1000, 10)
	t["path"] = "/tmp/x"
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *fcEnv) pid(pid uint32) proctree.ProcessIdentity {
	return proctree.ProcessIdentity{BootID: "boot", PID: pid, StartBootNS: e.start[pid], PIDNamespaceID: rqNS}
}

func (e *fcEnv) rootOf(pid uint32) (lineage.LineageID, []lineage.LineageID) {
	r, set := e.tree.SourceOfProcess(e.pid(pid), rqCG)
	return r, set.Slice()
}

func has(l []lineage.LineageID, id lineage.LineageID) bool {
	for _, x := range l {
		if x == id {
			return true
		}
	}
	return false
}

// A pool worker serves request A then request B; each file it writes is tied to
// the request it was written in, not to the worker or the latest request.
func TestFileChainPoolWorkerWritesCarryTheirOwnRequest(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1) // worker
	pA := e.request(100, "wp.test", "/a")
	e.writeEv(100, 500, "write", "")
	e.end(100, 1)
	pB := e.request(100, "wp.test", "/b")
	e.writeEv(100, 501, "write", "")
	e.end(100, 1)
	ridA, ridB := pA.Tags["request_id"], pB.Tags["request_id"]
	if ridA == "" || ridB == "" || ridA == ridB {
		t.Fatalf("setup: request ids %q %q", ridA, ridB)
	}
	for _, c := range []struct {
		pid uint32
		ino uint64
		rid string
	}{{200, 500, ridA}, {201, 501, ridB}} {
		e.spawn(false, c.pid, 1) // fork child of an untracked parent
		e.hitEv(c.pid, c.ino, "exec_open", 100, e.start[100], e.now)
		ex := e.exec(c.pid, 1)
		if ex.Tags["dropped_by_request_id"] != c.rid || ex.Tags["dropped_by_pid"] != "100" || ex.Tags["dropped_resolution"] != "full" || ex.Tags["dropped_hop"] != "1" {
			t.Fatalf("exec of inode %d: %v (want request %s)", c.ino, ex.Tags, c.rid)
		}
		root, _ := strconv.ParseUint(ex.Tags["dropped_by_root_id"], 10, 64)
		if got, set := e.rootOf(c.pid); got != lineage.LineageID(root) || root == 0 || !has(set, lineage.LineageID(root)) {
			t.Fatalf("executor %d primary=%d writer-request root=%d set=%v", c.pid, got, root, set)
		}
	}
	if st := e.p.FileChainStats(); st.Counters["taint_merged"] != 2 || st.Counters["hits"] != 2 {
		t.Fatalf("counters: %v", st.Counters)
	}
}

func TestFileChainExecutorKeepsItsOwnRoot(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.request(100, "wp.test", "/a")
	e.writeEv(100, 500, "write", "")
	// an ssh-session-like executor root that is NOT the request root
	e.spawn(false, 200, 1)
	e.tree.AttributeSourceProcess(e.pid(200), rqCG, 4242)
	e.hitEv(200, 500, "exec_open", 100, e.start[100], e.now)
	ex := e.exec(200, 1)
	prim, set := e.rootOf(200)
	if prim != 4242 || len(set) != 1 || ex.Tags["dropped_by_pid"] != "100" || ex.Tags["dropped_by_root_id"] == "" || ex.Tags["dropped_by_root_id"] == "4242" {
		t.Fatalf("a rooted executor keeps its causal set untouched; the writer's root rides as a tag only: primary=%d set=%v tags=%v", prim, set, ex.Tags)
	}
	if e.eng.Ctr.MergeSkippedHasRoot.Load() != 1 || e.eng.Ctr.TaintMerged.Load() != 0 {
		t.Fatalf("merge_skipped_has_root=%d merged=%d", e.eng.Ctr.MergeSkippedHasRoot.Load(), e.eng.Ctr.TaintMerged.Load())
	}
	if ex.Tags["root_id"] != "4242" {
		t.Fatalf("event root_id must stay the executor's own: %q", ex.Tags["root_id"])
	}
}

func TestFileChainBenignWriterTaggedNeverMerged(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.tree.AttributeSourceProcess(e.pid(100), rqCG, 777)
	gcc := e.newEvent("ebpf.proc", 100, "proc_spawn")
	gcc.Image, gcc.ParentPID = "/usr/bin/gcc", 1
	e.p.Handle(e.ctx, gcc)
	e.writeEv(100, 600, "write", "")
	e.spawn(false, 200, 1)
	e.hitEv(200, 600, "exec_open", 100, e.start[100], e.now)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_benign_writer"] != "true" || ex.Tags["dropped_writer_class"] != "gcc" || ex.Tags["dropped_by_pid"] != "100" {
		t.Fatalf("benign writer tags: %v", ex.Tags)
	}
	if prim, set := e.rootOf(200); prim != 0 || len(set) != 0 {
		t.Fatalf("a benign writer's root leaked into the executor: %d %v", prim, set)
	}
	if e.eng.Ctr.BenignSuppressed.Load() != 1 || e.eng.Ctr.TaintMerged.Load() != 0 {
		t.Fatalf("counters: suppressed=%d merged=%d", e.eng.Ctr.BenignSuppressed.Load(), e.eng.Ctr.TaintMerged.Load())
	}
}

func TestFileChainBenignByAncestor(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 50, 1)
	dp := e.newEvent("ebpf.proc", 50, "proc_spawn")
	dp.Image, dp.ParentPID = "/usr/bin/dpkg", 1
	dp.KernelIdentity.ParentStartBootNS, dp.KernelIdentity.ParentPIDNamespaceID = e.start[1], rqNS
	e.p.Handle(e.ctx, dp)
	e.spawn(true, 51, 50) // postinst under dpkg, running its own image
	sh := e.newEvent("ebpf.proc", 51, "proc_spawn")
	sh.Image, sh.ParentPID = "/bin/sh", 50
	sh.KernelIdentity.ParentStartBootNS, sh.KernelIdentity.ParentPIDNamespaceID = e.start[50], rqNS
	e.p.Handle(e.ctx, sh)
	e.writeEv(51, 610, "write", "")
	e.spawn(false, 200, 1)
	e.hitEv(200, 610, "exec_open", 51, e.start[51], e.now)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_benign_writer"] != "true" || ex.Tags["dropped_writer_class"] != "under_dpkg" {
		t.Fatalf("ancestor-benign: %v", ex.Tags)
	}
}

func TestFileChainUnresolvedWriterIsTagsOnly(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.tree.AttributeSourceProcess(e.pid(100), rqCG, 777)
	// no file_write event was ever delivered for inode 700 (lost / rate-limited)
	e.spawn(false, 200, 1)
	e.hitEv(200, 700, "exec_open", 100, e.start[100], e.now)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_resolution"] != "generation_only" || ex.Tags["dropped_by_pid"] != "100" || ex.Tags["dropped_by_exe"] != "" || ex.Tags["dropped_by_root_id"] != "" {
		t.Fatalf("unresolved: %v", ex.Tags)
	}
	if prim, set := e.rootOf(200); prim != 0 || len(set) != 0 {
		t.Fatalf("an unresolved writer must never be merged: %d %v", prim, set)
	}
	if e.eng.Ctr.WriterUnresolved.Load() != 1 {
		t.Fatal("writer_unresolved not counted")
	}
}

func TestFileChainGuardExecOfWrittenButUntainted(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	// the kernel says the exec image was in the written map but no hit arrived
	e.spawn(false, 200, 1)
	ev := e.newEvent("ebpf.proc", 200, "proc_spawn")
	ev.ParentPID = 1
	ev.Image = "/tmp/x"
	ev.Tags["written_hit"], ev.Tags["exe_dev"], ev.Tags["exe_ino"] = "true", "26", "900"
	e.p.Handle(e.ctx, ev)
	if ev.Tags["filechain_guard"] != "exec_of_written_but_untainted" || e.eng.Ctr.ExecsUntainted.Load() != 1 || e.eng.Ctr.ExecsOfWritten.Load() != 1 {
		t.Fatalf("guard: %v untainted=%d", ev.Tags, e.eng.Ctr.ExecsUntainted.Load())
	}
	st := e.p.FileChainStats()
	if !st.Guard.RatioDefined || st.Guard.UntaintedRatio != 1 || st.Guard.ExecOfWrittenUntaint != 1 {
		t.Fatalf("guard report: %+v", st.Guard)
	}
	// with the hit delivered first the same shape is covered
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.writeEv(100, 901, "write", "")
	e.spawn(false, 201, 1)
	e.hitEv(201, 901, "exec_open", 100, e.start[100], e.now)
	ev2 := e.newEvent("ebpf.proc", 201, "proc_spawn")
	ev2.ParentPID, ev2.Image = 1, "/tmp/y"
	ev2.Tags["written_hit"], ev2.Tags["exe_dev"], ev2.Tags["exe_ino"] = "true", "26", "901"
	e.p.Handle(e.ctx, ev2)
	if ev2.Tags["filechain_guard"] != "" || e.eng.Ctr.ExecsOfWrittenTaint.Load() != 1 || e.eng.Ctr.ExecsUntainted.Load() != 1 {
		t.Fatalf("covered exec: %v tainted=%d untainted=%d", ev2.Tags, e.eng.Ctr.ExecsOfWrittenTaint.Load(), e.eng.Ctr.ExecsUntainted.Load())
	}
}

func TestFileChainForgedTagsAreScrubbed(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	ev := e.newEvent("ebpf.net", 1, "net_connect")
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "1.2.3.4", "80"
	ev.Tags["dropped_by_pid"], ev.Tags["dropped_by_root_id"], ev.Tags["filechain_guard"] = "1", "2", "x"
	e.p.Handle(e.ctx, ev)
	for _, k := range []string{"dropped_by_pid", "dropped_by_root_id", "filechain_guard"} {
		if _, ok := ev.Tags[k]; ok {
			t.Fatalf("forged %s survived: %v", k, ev.Tags)
		}
	}
}

func TestFileChainPIDReuseReaderIsNotTheWriter(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.request(100, "wp.test", "/a")
	e.writeEv(100, 800, "write", "")
	oldStart := e.start[100]
	e.exit(100)
	// pid 100 is reused by a new process, which then execs the dropped file
	e.spawn(false, 100, 1)
	if e.start[100] == oldStart {
		t.Fatal("test setup: reused pid kept its start time")
	}
	e.hitEv(100, 800, "exec_open", 100, oldStart, e.now)
	ex := e.exec(100, 1)
	if ex.Tags["dropped_by_start"] != strconv.FormatUint(oldStart, 10) || ex.Tags["dropped_resolution"] != "full" || e.eng.Ctr.SelfRead.Load() != 0 {
		t.Fatalf("reused pid: %v self=%d", ex.Tags, e.eng.Ctr.SelfRead.Load())
	}
}

func TestFileChainPropagationHop2AndOrigin(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.request(100, "wp.test", "/a")
	e.writeEv(100, 500, "write", "")
	// cp (pid 300) reads the dropped file (interpreter/copier read) and writes inode 501
	e.spawn(false, 300, 1)
	cp := e.newEvent("ebpf.proc", 300, "proc_spawn")
	cp.ParentPID, cp.Image = 1, "/bin/cp"
	e.p.Handle(e.ctx, cp)
	e.hitEv(300, 500, "read_open", 100, e.start[100], e.now)
	e.writeEv(300, 501, "write", "")
	e.spawn(false, 400, 1)
	e.hitEv(400, 501, "exec_open", 300, e.start[300], e.now)
	ex := e.exec(400, 1)
	// the copier is NOT merged by a plain read, so it carries no request of its
	// own; the chain's origin (the request writer) is stamped from the origin.
	if ex.Tags["dropped_hop"] != "2" || ex.Tags["dropped_by_pid"] != "300" || ex.Tags["dropped_origin_pid"] != "100" ||
		ex.Tags["dropped_origin_request_id"] == "" || ex.Tags["dropped_by_request_id"] != "" || ex.Tags["dropped_origin_net"] == "" {
		t.Fatalf("hop 2: %v", ex.Tags)
	}
	if st := e.eng.Stats(); st.HitsByHop["1"] != 1 || st.HitsByHop["2"] != 1 {
		t.Fatalf("hits_by_hop: %v", st.HitsByHop)
	}
}

func TestFileChainNonInterpreterReadIgnored(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.writeEv(100, 500, "write", "")
	e.spawn(false, 300, 1)
	av := e.newEvent("ebpf.proc", 300, "proc_spawn")
	av.ParentPID, av.Image = 1, "/usr/bin/clamscan"
	e.p.Handle(e.ctx, av)
	e.hitEv(300, 500, "read_open", 100, e.start[100], e.now)
	later := e.newEvent("ebpf.net", 300, "net_connect")
	later.Tags["dst_ip"], later.Tags["dst_port"] = "1.1.1.1", "443"
	e.p.Handle(e.ctx, later)
	if _, ok := later.Tags["dropped_by_pid"]; ok || e.eng.Ctr.ReadsIgnored.Load() != 1 {
		t.Fatalf("a scanner reading a dropped file must not become tainted: %v ignored=%d", later.Tags, e.eng.Ctr.ReadsIgnored.Load())
	}
}

func TestFileChainDescendantsInheritTags(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.writeEv(100, 500, "write", "")
	e.spawn(false, 200, 1)
	e.hitEv(200, 500, "exec_open", 100, e.start[100], e.now)
	e.exec(200, 1)
	kid := e.spawn(false, 210, 200)
	if kid.Tags["dropped_inherited"] != "true" || kid.Tags["dropped_by_pid"] != "100" {
		t.Fatalf("fork child: %v", kid.Tags)
	}
	conn := e.connect(210)
	if conn.Tags["dropped_by_pid"] != "100" || conn.Tags["dropped_inherited"] != "true" || conn.Tags["dropped_origin_root_id"] == "" {
		t.Fatalf("descendant connect: %v", conn.Tags)
	}
	// later events carry the compact subset only (the full chain is on the
	// spawn/hit/exec events)
	for _, k := range []string{"dropped_writer_net", "dropped_path", "dropped_by_exe", "dropped_flags", "dropped_by_comm"} {
		if _, ok := conn.Tags[k]; ok {
			t.Fatalf("compact stamp leaked %s: %v", k, conn.Tags)
		}
	}
	// P2b-H review: the op rides on EVERY event (chainkey must refuse to link a
	// read-open taint), but dropped_link_event marks only the exec/hit event
	if conn.Tags["dropped_op"] != "exec_open" || conn.Tags["dropped_link_event"] != "" {
		t.Fatalf("compact stamp must carry dropped_op and no link-event marker: %v", conn.Tags)
	}
	e.exit(210)
	if e.eng.TaintOf(filechain.GenKey{BootID: "boot", PID: 210, Start: e.start[210]}) != nil {
		t.Fatal("exit must forget the generation's taint")
	}
}

func TestFileChainWriterNetActiveFromConnect(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.connect(100)
	e.writeEv(100, 500, "write", "")
	e.spawn(false, 200, 1)
	e.hitEv(200, 500, "exec_open", 100, e.start[100], e.now)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_writer_net"] != "true" || ex.Tags["dropped_writer_net_peer"] != "127.0.0.1:8080" {
		t.Fatalf("net evidence: %v", ex.Tags)
	}
}

func TestFileChainChmodRecordedNotMergedAsWriter(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1) // writer
	e.spawn(true, 101, 1) // chmod-er
	e.tree.AttributeSourceProcess(e.pid(101), rqCG, 888)
	e.writeEv(100, 500, "write", "")
	e.writeEv(101, 500, "chmod", "chmod_x")
	e.spawn(false, 200, 1)
	h := e.newEvent("ebpf.filechain", 200, "file_taint_hit")
	for k, v := range map[string]string{"fc_op": "exec_open", "fc_ino": "500", "fc_dev": "26", "fc_gen": "7", "fc_writer_pid": "100",
		"fc_writer_start": strconv.FormatUint(e.start[100], 10), "fc_chmod_pid": "101", "fc_chmod_start": strconv.FormatUint(e.start[101], 10),
		"fc_flags": "chmod_x", "fc_class": "0", "fc_first_write_ns": strconv.FormatUint(e.now, 10), "fc_last_write_ns": strconv.FormatUint(e.now, 10), "fc_now_ns": strconv.FormatUint(e.now+1, 10), "path": "/tmp/x"} {
		h.Tags[k] = v
	}
	e.p.Handle(e.ctx, h)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_by_pid"] != "100" || ex.Tags["dropped_chmod_by_pid"] != "101" || !strings.Contains(ex.Tags["dropped_flags"], "chmod_x") {
		t.Fatalf("both kept: %v", ex.Tags)
	}
	if prim, set := e.rootOf(200); has(set, 888) || prim == 888 {
		t.Fatalf("the chmod-er's root must NOT be merged: %d %v", prim, set)
	}
}

// The ingress context of the writer's request (stamped from the P2b-F join onto
// the writer's own events) rides into the writer snapshot and from there onto the
// exec: the web request that caused the file is named, not just the worker.
func TestFileChainSnapshotCopiesIngressContextFromWriterEvent(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.request(100, "wp.test", "/upload")
	// Deliver the write with the ingress tags a joined request would have given the
	// worker's events (stampWorkflowChain overwrites request tags it knows; ingress
	// tags are only stamped from a valid request ingress, so inject at the snapshot
	// boundary by recording the write through the engine API the pipeline uses).
	w := &filechain.Writer{GenKey: filechain.GenKey{BootID: "boot", PID: 100, Start: e.start[100]}, Exe: "/usr/sbin/php-fpm8.2", RootID: 1234,
		Set: []uint64{1234}, ChainID: "abc", RequestID: "f100.x.1", NetActive: true,
		Ctx: map[string]string{"request_id": "f100.x.1", "ingress_ip": "203.0.113.9", "ingress_port": "51234", "ingress_conn_id": "c1", "root_type": "web"}}
	e.eng.RecordWrite(filechain.WriteObs{Key: filechain.Key{Dev: 26, Ino: 900}, Gen: 7, Writer: w, LastEventNS: e.now})
	e.spawn(false, 200, 1)
	e.hitEv(200, 900, "exec_open", 100, e.start[100], e.now)
	ex := e.exec(200, 1)
	for k, want := range map[string]string{"dropped_by_request_id": "f100.x.1", "dropped_by_ingress_ip": "203.0.113.9", "dropped_by_ingress_port": "51234",
		"dropped_by_ingress_conn_id": "c1", "dropped_by_root_type": "web", "dropped_by_root_id": "1234", "dropped_by_chain_id": "abc"} {
		if ex.Tags[k] != want {
			t.Errorf("%s=%q want %q (tags %v)", k, ex.Tags[k], want, ex.Tags)
		}
	}
	if prim, set := e.rootOf(200); prim != 1234 || !has(set, 1234) {
		t.Fatalf("executor must carry the writer's request root: %d %v", prim, set)
	}
}
