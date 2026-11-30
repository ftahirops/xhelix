package pipeline

import (
	"github.com/xhelix/xhelix/pkg/chainkey"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pkglifecycle"
)

// spawnAs is spawn with an exec image on the record (exec=true) so the process
// tree knows the writer's/reader's image the way the kernel exec record gives it.
func (e *fcEnv) spawnAs(isExec bool, pid, parent uint32, image string) model.Event {
	e.now += 1000
	e.start[pid] = e.now
	ev := e.newEvent("ebpf.proc", pid, "proc_spawn")
	ev.ParentPID, ev.Image = parent, image
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[parent], rqNS
	if !isExec {
		ev.Sensor, ev.Tags["kind"] = "ebpf.fork", "proc_fork"
		ev.KernelIdentity.ParentCGroupID = rqCG
	}
	e.p.Handle(e.ctx, ev)
	return ev
}

// dropAndExec: writer pid 100 writes inode ino; a fresh rootless process 200
// (spawned fresh each call via pid) execs it. Returns the exec record.
func (e *fcEnv) dropAndExec(writer uint32, ino uint64, exec uint32) model.Event {
	e.writeEv(writer, ino, "write", "")
	e.spawn(false, exec, 1)
	e.hitEv(exec, ino, "exec_open", writer, e.start[writer], e.now)
	return e.exec(exec, 1)
}

// POLICY: a writer is benign only by canonical root-owned image path. Every
// attacker-controlled name below must leave the file FULLY tracked: not benign,
// writer root merged into the (rootless) executor, rules not skipped, and the
// lookalike visible as dropped_benign_claimed_unverified.
func TestFileChainSpoofedBenignNamesAreNotBenign(t *testing.T) {
	cases := []struct {
		name  string
		setup func(e *fcEnv, writer uint32)
	}{
		{"copied_to_tmp_named_gcc", func(e *fcEnv, w uint32) { e.spawnAs(true, w, 1, "/tmp/gcc") }},
		{"copied_to_tmp_named_make", func(e *fcEnv, w uint32) { e.spawnAs(true, w, 1, "/tmp/make") }},
		{"not_root_owned_under_opt", func(e *fcEnv, w uint32) { e.spawnAs(true, w, 1, "/opt/user/ld") }},
		{"comm_set_to_make", func(e *fcEnv, w uint32) {
			ev := e.spawnAs(true, w, 1, "/tmp/payload")
			_ = ev
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newFCEnv(t)
			e.spawn(true, 1, 0)
			c.setup(e, 100)
			e.tree.AttributeSourceProcess(e.pid(100), rqCG, 777)
			w := e.newEvent("ebpf.filechain", 100, "file_write")
			if c.name == "comm_set_to_make" {
				w.Comm = "make"
			}
			w.Tags["fc_op"], w.Tags["fc_ino"], w.Tags["fc_dev"], w.Tags["fc_gen"] = "write", "950", "26", "7"
			w.Tags["fc_flags"], w.Tags["fc_class"] = "", "0"
			w.Tags["fc_first_write_ns"], w.Tags["fc_last_write_ns"] = strconv.FormatUint(e.now, 10), strconv.FormatUint(e.now, 10)
			e.p.Handle(e.ctx, w)
			e.spawn(false, 200, 1)
			e.hitEv(200, 950, "exec_open", 100, e.start[100], e.now)
			ex := e.exec(200, 1)
			if ex.Tags["dropped_benign_writer"] != "" || ex.Tags["dropped_writer_class"] != "" {
				t.Fatalf("a spoofed name must not be benign: %v", ex.Tags)
			}
			if ex.Tags["dropped_benign_claimed_unverified"] != "true" && c.name != "not_root_owned_under_opt" {
				t.Fatalf("a lookalike must be visible: %v", ex.Tags)
			}
			if prim, _ := e.rootOf(200); prim != 777 {
				t.Fatalf("a spoofed-benign writer must be merged like any dropper (primary=%d)", prim)
			}
			if e.eng.Ctr.BenignSuppressed.Load() != 0 || e.eng.Ctr.TaintMerged.Load() != 1 {
				t.Fatalf("suppressed=%d merged=%d", e.eng.Ctr.BenignSuppressed.Load(), e.eng.Ctr.TaintMerged.Load())
			}
			if c.name != "not_root_owned_under_opt" && e.eng.Ctr.BenignClaimed.Load() != 1 {
				t.Fatalf("benign_claimed_unverified=%d", e.eng.Ctr.BenignClaimed.Load())
			}
		})
	}
}

func TestFileChainSpoofedBenignAncestorIsNotBenign(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 50, 1, "/tmp/make") // attacker's copy of make as the "driver"
	e.spawnAs(true, 51, 50, "/tmp/payload")
	e.tree.AttributeSourceProcess(e.pid(51), rqCG, 778)
	ex := e.dropAndExec(51, 951, 200)
	if ex.Tags["dropped_benign_writer"] != "" || ex.Tags["dropped_benign_claimed_unverified"] != "true" {
		t.Fatalf("an ancestor at /tmp/make must not make the writer benign: %v", ex.Tags)
	}
	if prim, _ := e.rootOf(200); prim != 778 {
		t.Fatalf("not merged: %d", prim)
	}
}

// npm_lifecycle_event is read from the process ENVIRONMENT (attacker-set). It
// must not make the writer benign.
func TestFileChainEnvNPMLifecycleIsNotBenign(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.Env = []string{"npm_lifecycle_event=postinstall", "npm_package_name=x"}
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sleep: ", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	pid := uint32(cmd.Process.Pid)
	e := newFCEnv(t)
	e.p.PkgLifecycle = pkglifecycle.New(nil)
	e.p.PkgLifecycle.TagSpawn(pid, 0)
	if e.p.PkgLifecycle.Tag(pid) == nil {
		t.Skip("environment lifecycle tag not readable here")
	}
	e.spawn(true, 1, 0)
	e.spawnAs(true, pid, 1, "/tmp/payload")
	e.tree.AttributeSourceProcess(e.pid(pid), rqCG, 779)
	ex := e.dropAndExec(pid, 952, 200)
	if ex.Tags["dropped_benign_writer"] != "" || ex.Tags["dropped_benign_claimed_unverified"] != "true" {
		t.Fatalf("env-derived npm lifecycle must not be benign: %v", ex.Tags)
	}
	if prim, _ := e.rootOf(200); prim != 779 {
		t.Fatalf("not merged: %d", prim)
	}
}

// A new login shell reads ~/.bash_history written by the previous shell (which
// carried the PRIOR ssh session root). It must keep its own session root and
// stay unambiguous: a read is tags only.
func TestFileChainLoginShellReadingHistoryStaysUnambiguous(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 100, 1, "/bin/bash") // previous login shell
	e.tree.AttributeSourceProcess(e.pid(100), rqCG, 5001)
	e.writeEv(100, 960, "write", "")
	e.spawnAs(true, 200, 1, "/bin/bash") // new login shell, its own session root
	e.tree.AttributeSourceProcess(e.pid(200), rqCG, 5002)
	e.hitEv(200, 960, "read_open", 100, e.start[100], e.now)
	prim, set := e.rootOf(200)
	if prim != 5002 || len(set) != 1 || set[0] != 5002 {
		t.Fatalf("session attribution must survive a history read: primary=%d set=%v", prim, set)
	}
	later := e.connect(200)
	if later.Tags["dropped_by_pid"] != "100" || later.Tags["dropped_inherited"] != "false" {
		t.Fatalf("the read is still visible as tags: %v", later.Tags)
	}
	if e.eng.Ctr.MergeSkippedRead.Load() != 1 || e.eng.Ctr.TaintMerged.Load() != 0 {
		t.Fatalf("merge_skipped_read=%d merged=%d", e.eng.Ctr.MergeSkippedRead.Load(), e.eng.Ctr.TaintMerged.Load())
	}
}

// A php-fpm worker serving request A reads a file another request's worker wrote:
// it must not take request B's root (worker_tainted) -- a registered worker is
// never merged into.
func TestFileChainWorkerReadingOtherRequestFileIsNotTainted(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 100, 1, "/usr/sbin/php-fpm8.2")
	e.spawnAs(true, 101, 1, "/usr/sbin/php-fpm8.2")
	e.request(100, "wp.test", "/a")
	e.request(101, "wp.test", "/b")
	rootA, _, _ := e.primary(100)
	rootB, _, _ := e.primary(101)
	if rootA == 0 || rootB == 0 || rootA == rootB {
		t.Fatalf("setup: %d %d", rootA, rootB)
	}
	e.writeEv(101, 961, "write", "")
	e.hitEv(100, 961, "read_open", 101, e.start[101], e.now)
	gotA, n, amb := e.primary(100)
	if gotA != rootA || n != 1 || amb {
		t.Fatalf("worker A must keep its request root alone: primary=%d(want %d) set=%d ambiguous=%v", gotA, rootA, n, amb)
	}
	if e.eng.Ctr.TaintMerged.Load() != 0 || e.eng.Ctr.MergeSkippedWorker.Load()+e.eng.Ctr.MergeSkippedRead.Load() != 1 {
		t.Fatalf("counters: merged=%d worker=%d read=%d", e.eng.Ctr.TaintMerged.Load(), e.eng.Ctr.MergeSkippedWorker.Load(), e.eng.Ctr.MergeSkippedRead.Load())
	}
	// even an EXEC hit by a worker (a worker execing a dropped file) never
	// rewrites the worker's attribution
	e.spawnAs(true, 102, 1, "/usr/sbin/php-fpm8.2")
	e.request(102, "wp.test", "/c")
	rootC, _, _ := e.primary(102)
	e.writeEv(101, 962, "write", "")
	e.hitEv(102, 962, "exec_open", 101, e.start[101], e.now)
	if g, n, amb := e.primary(102); g != rootC || n != 1 || amb || e.eng.Ctr.MergeSkippedWorker.Load() != 1 {
		t.Fatalf("worker exec hit: primary=%d set=%d amb=%v skipped_worker=%d", g, n, amb, e.eng.Ctr.MergeSkippedWorker.Load())
	}
}

// merge_on_read=true merges a read ONLY into a rootless reader.
func TestFileChainMergeOnReadOnlyIntoRootlessReader(t *testing.T) {
	e := newFCEnv(t)
	e.eng = newFCEngineMergeOnRead(e)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 100, 1, "/usr/bin/curl")
	e.tree.AttributeSourceProcess(e.pid(100), rqCG, 5101)
	e.writeEv(100, 970, "write", "")
	e.spawnAs(true, 200, 1, "/bin/sh") // rootless reader
	e.hitEv(200, 970, "read_open", 100, e.start[100], e.now)
	if prim, _ := e.rootOf(200); prim != 5101 {
		t.Fatalf("merge_on_read into a rootless reader: %d", prim)
	}
	e.spawnAs(true, 201, 1, "/bin/sh")
	e.tree.AttributeSourceProcess(e.pid(201), rqCG, 5102)
	e.hitEv(201, 970, "read_open", 100, e.start[100], e.now)
	if prim, set := e.rootOf(201); prim != 5102 || len(set) != 1 {
		t.Fatalf("a rooted reader is never rewritten, even with merge_on_read: %d %v", prim, set)
	}
}

// write -> chmod -> execve in ONE process keeps pid and start time.
func TestFileChainSelfExecIsTaggedAndNotMerged(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 100, 1, "/tmp/loader")
	e.tree.AttributeSourceProcess(e.pid(100), rqCG, 5201)
	e.connect(100)
	e.writeEv(100, 980, "write", "")
	h := e.hitEv(100, 980, "exec_open", 100, e.start[100], e.now)
	if h.Tags["dropped_self_exec"] != "true" || h.Tags["dropped_by_pid"] != "100" || h.Tags["dropped_writer_net"] != "true" {
		t.Fatalf("the hit must be tagged as a self exec: %v", h.Tags)
	}
	ex := e.exec(100, 1)
	if ex.Tags["dropped_self_exec"] != "true" || ex.Tags["dropped_inherited"] != "false" || ex.Tags["dropped_op"] != "exec_open" {
		t.Fatalf("the exec record (what the rules match) must carry the chain: %v", ex.Tags)
	}
	if e.eng.Ctr.SelfExec.Load() != 1 || e.eng.Ctr.TaintMerged.Load() != 0 {
		t.Fatalf("self_exec=%d merged=%d", e.eng.Ctr.SelfExec.Load(), e.eng.Ctr.TaintMerged.Load())
	}
}

// A 6-hop copy chain from a network-active web-request writer keeps the origin
// context (request, network) past max_hops.
func TestFileChainSixHopCopyChainKeepsWebRequestContext(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.request(100, "wp.test", "/shell")
	e.connect(100)
	e.writeEv(100, 990, "write", "")
	prevW, ino := uint32(100), uint64(990)
	for i := uint32(1); i <= 6; i++ {
		cp := 300 + i
		e.spawnAs(false, cp, 1, "/bin/cp")
		e.hitEv(cp, ino, "read_open", prevW, e.start[prevW], e.now)
		ino++
		e.writeEv(cp, ino, "write", "")
		prevW = cp
	}
	e.spawn(false, 400, 1)
	e.hitEv(400, ino, "exec_open", prevW, e.start[prevW], e.now)
	ex := e.exec(400, 1)
	if ex.Tags["dropped_hop"] != "7" || ex.Tags["dropped_hop_capped"] != "true" || ex.Tags["dropped_origin_request_id"] == "" ||
		ex.Tags["dropped_origin_net"] != "true" || ex.Tags["dropped_origin_pid"] != "100" || ex.Tags["dropped_by_pid"] != "306" {
		t.Fatalf("hop 7 chain lost its origin context: %v", ex.Tags)
	}
	if e.eng.Ctr.HopLimit.Load() == 0 || e.eng.Ctr.MergeSkippedCapped.Load() == 0 {
		t.Fatalf("hop_limit=%d merge_skipped_hop_capped=%d", e.eng.Ctr.HopLimit.Load(), e.eng.Ctr.MergeSkippedCapped.Load())
	}
}

// A first benign-writer file must not hide a later malicious one for the same
// executing generation.
func TestFileChainBenignFirstFileDoesNotHideLaterMaliciousOne(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 100, 1, "/usr/bin/gcc") // verified canonical
	e.spawnAs(true, 101, 1, "/tmp/evil")
	e.connect(101)
	e.writeEv(100, 991, "write", "")
	e.writeEv(101, 992, "write", "")
	e.spawn(false, 200, 1)
	h1 := e.hitEv(200, 991, "exec_open", 100, e.start[100], e.now)
	if h1.Tags["dropped_benign_writer"] != "true" {
		t.Fatalf("setup: first file must be benign: %v", h1.Tags)
	}
	h2 := e.hitEv(200, 992, "mmap_exec", 101, e.start[101], e.now)
	if h2.Tags["dropped_benign_writer"] != "" || h2.Tags["dropped_by_pid"] != "101" || e.eng.Ctr.TaintUpgraded.Load() != 1 {
		t.Fatalf("the malicious second file must be the stamped chain: %v", h2.Tags)
	}
	ex := e.exec(200, 1)
	if ex.Tags["dropped_by_pid"] != "101" || ex.Tags["dropped_benign_writer"] != "" {
		t.Fatalf("exec record: %v", ex.Tags)
	}
}

// A chmod-er that is itself a tainted process: its origin rides as
// dropped_chmod_by_* context; an unknown writer is still never merged.
func TestFileChainChmodByTaintedProcessCarriesContext(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1)
	e.request(100, "wp.test", "/up")
	e.connect(100)
	e.writeEv(100, 993, "write", "")
	// pid 300 (tainted by executing the dropped file) chmods a file nothing else wrote
	e.spawnAs(false, 300, 1, "/bin/busybox")
	e.connect(300)
	e.hitEv(300, 993, "exec_open", 100, e.start[100], e.now)
	e.writeEv(300, 994, "chmod", "chmod_x")
	e.spawn(false, 200, 1)
	h := e.newEvent("ebpf.filechain", 200, "file_taint_hit")
	for k, v := range map[string]string{"fc_op": "exec_open", "fc_ino": "994", "fc_dev": "26", "fc_gen": "7", "fc_writer_pid": "0", "fc_writer_start": "0",
		"fc_chmod_pid": "300", "fc_chmod_start": strconv.FormatUint(e.start[300], 10), "fc_flags": "chmod_x,writer_unknown", "fc_class": "255",
		"fc_first_write_ns": strconv.FormatUint(e.now, 10), "fc_last_write_ns": strconv.FormatUint(e.now, 10), "fc_now_ns": strconv.FormatUint(e.now+1, 10), "path": "/run/x"} {
		h.Tags[k] = v
	}
	e.p.Handle(e.ctx, h)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_resolution"] != "chmod_only" || ex.Tags["dropped_chmod_by_tainted"] != "true" || ex.Tags["dropped_chmod_by_origin_request_id"] == "" ||
		ex.Tags["dropped_chmod_by_origin_root_id"] == "" || ex.Tags["dropped_chmod_by_net"] != "true" {
		t.Fatalf("the chmod-er's own chain must be stamped: %v", ex.Tags)
	}
	if prim, set := e.rootOf(200); prim != 0 || len(set) != 0 {
		t.Fatalf("an unknown writer is never merged: %d %v", prim, set)
	}
}

func TestFileChainTagHygiene(t *testing.T) {
	if got := sanitizeComm("ev\x1b[0mil\ncomm-with-a-very-long-name-that-exceeds-the-cap"); strings.ContainsAny(got, "\x1b\n") || len(got) > 32 || !strings.Contains(got, "?") {
		t.Fatalf("sanitizeComm: %q", got)
	}
	tags := map[string]string{"dropped_x": "1", "dropped_by_pid": "1", "filechain_guard": "x", "filechain_write_flood": "true", "keep": "y"}
	scrubDroppedTags(tags)
	if len(tags) != 1 || tags["keep"] != "y" {
		t.Fatalf("scrub: %v", tags)
	}
	// compact vs full stamp: later events carry no path/exe/comm
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 100, 1, "/usr/bin/curl")
	e.writeEv(100, 995, "write", "")
	e.spawn(false, 200, 1)
	e.hitEv(200, 995, "exec_open", 100, e.start[100], e.now)
	ex := e.exec(200, 1)
	if ex.Tags["dropped_path"] == "" || ex.Tags["dropped_by_exe"] == "" || ex.Tags["dropped_by_comm"] == "" {
		t.Fatalf("full stamp on the exec record: %v", ex.Tags)
	}
	n := 0
	for k := range e.connect(200).Tags {
		if strings.HasPrefix(k, "dropped_") {
			n++
		}
	}
	if n > 8 {
		t.Fatalf("later events must carry a bounded subset, got %d dropped_* tags", n)
	}
}

func TestFileChainStatsDegradedAndCoverageNeverOverclaim(t *testing.T) {
	e := newFCEnv(t)
	st := e.p.FileChainStats()
	if st.Active {
		t.Fatal("no kernel view: must not claim active")
	}
	foundScope := false
	for _, d := range st.Definitions {
		if strings.Contains(d, "NOT a coverage figure") {
			foundScope = true
		}
	}
	if !foundScope || len(st.Coverage.Gaps) == 0 {
		t.Fatalf("the guard scope and the coverage gaps must be stated: %+v", st.Coverage)
	}
	_ = lineage.LineageID(0)
}

func newFCEngineMergeOnRead(e *fcEnv) *filechain.Engine {
	eng := filechain.New(filechain.Config{Stat: fcFakeStat, EvalSymlinks: func(p string) (string, error) { return p, nil }, MergeOnRead: true})
	e.p.FileChain = eng
	return eng
}

// P2b-H review: the benign-ANCESTOR exemption is bounded. A real build step
// (make -> curl, same cgroup, moments apart, no web request) stays benign; the
// `make -f evil` launder from a web request, or a stale ancestor, does not.
func TestFileChainBenignAncestorExemptionIsBounded(t *testing.T) {
	// control: legitimate make -> curl
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 60, 1, "/usr/bin/make")
	e.spawnAs(true, 61, 60, "/usr/bin/curl")
	e.tree.AttributeSourceProcess(e.pid(61), rqCG, 781)
	if ex := e.dropAndExec(61, 960, 200); ex.Tags["dropped_benign_writer"] != "true" {
		t.Fatalf("control: a real make -> curl writer must stay benign: %v", ex.Tags)
	}

	// launder: a webshell (request worker) runs `make -f evil`; the recipe's curl
	// writes the dropper. The writer is inside a web request: NOT benign.
	e = newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1) // worker
	e.request(100, "wp.test", "/shell")
	e.spawnAs(true, 70, 100, "/usr/bin/make")
	e.spawnAs(true, 71, 70, "/usr/bin/curl")
	ex := e.dropAndExec(71, 961, 200)
	if ex.Tags["dropped_benign_writer"] == "true" || ex.Tags["dropped_by_request_id"] == "" {
		t.Fatalf("make -f evil from a web request must not launder the writer: %v", ex.Tags)
	}
	if e.eng.Ctr.AncestorExemptionDenied.Load() == 0 {
		t.Fatal("the denied exemption must be counted")
	}

	// a stale ancestor (> 300 s before the write) is not a build step
	e = newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawnAs(true, 80, 1, "/usr/bin/make")
	e.spawnAs(true, 81, 80, "/usr/bin/curl")
	e.tree.AttributeSourceProcess(e.pid(81), rqCG, 782)
	e.now += 400 * 1_000_000_000
	if ex := e.dropAndExec(81, 962, 201); ex.Tags["dropped_benign_writer"] == "true" {
		t.Fatalf("an ancestor started 400s before the write must not exempt the writer: %v", ex.Tags)
	}
}

// A request worker that mmap-execs a file written by another request carries
// the writer's dropped tags on every later event, but is marked
// dropped_worker and never re-keyed: its later requests keep their own chain.
func TestFileChainWorkerTaintDoesNotRekeyLaterRequests(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	e.spawn(true, 100, 1) // writer worker
	e.request(100, "wp.test", "/up")
	e.connect(100)
	e.writeEv(100, 970, "write", "")
	e.end(100, 1)
	e.spawn(true, 101, 1) // second worker generation
	e.request(101, "wp.test", "/a")
	hit := e.hitEv(101, 970, "mmap_exec", 100, e.start[100], e.now)
	if hit.Tags["dropped_worker"] != "true" || hit.Tags["dropped_link_event"] != "true" || hit.Tags["dropped_op"] != "mmap_exec" {
		t.Fatalf("worker hit event: %v", hit.Tags)
	}
	e.end(101, 1)
	e.request(101, "wp.test", "/b")
	later := e.connect(101)
	if later.Tags["dropped_worker"] != "true" || later.Tags["dropped_op"] != "mmap_exec" || later.Tags["dropped_by_chain_id"] == "" {
		t.Fatalf("setup: the later event must still carry the writer's tags (vacuity): %v", later.Tags)
	}
	if later.Tags["dropped_link_event"] != "" {
		t.Fatalf("a later event is not the link event: %v", later.Tags)
	}
	r, ok := chainkey.Rooted(&later)
	if !ok || r.Linked || r.ChainID != later.Tags["chain_id"] || r.Kind != chainkey.KindRequest || r.LinkedFrom != later.Tags["dropped_by_chain_id"] {
		t.Fatalf("the worker's later request must keep its OWN chain (writer chain as side reference only): %+v tags=%v", r, later.Tags)
	}
	if rh, _ := chainkey.Rooted(&hit); rh.Linked {
		t.Fatalf("even the worker's hit event must not re-key it: %+v", rh)
	}
}

// Session campaign facts are stamped from the root's Origin, never trusted from
// an event.
func TestSessionCampaignTagsAreScrubbed(t *testing.T) {
	e := newFCEnv(t)
	e.spawn(true, 1, 0)
	ev := e.newEvent("ebpf.net", 1, "net_connect")
	ev.Tags["session_origin_ip"], ev.Tags["session_audit_id"] = "203.0.113.1", "1.2"
	e.p.Handle(e.ctx, ev)
	if _, bad := ev.Tags["session_origin_ip"]; bad {
		t.Fatalf("a forged session campaign tag survived: %v", ev.Tags)
	}
}
