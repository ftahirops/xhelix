//go:build linux && xhelix_vm

// P2b-H chain-keyed incident scoring (docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md
// §8.1 row H). REAL kernel events through the REAL pipeline (the same request /
// file-chain machinery as the REQUEST and FILECHAIN suites, TCP FastCGI worker),
// scored by the production pkg/chainkey + pkg/lineagescore via pkg/incidentscore.
// There are no rules in the guest, so each real event is mapped to a fixed test
// weight by KIND (a weak/incident rule stand-in); what is asserted is the KEYING.
//
//	worker (one pid, one cgroup) serves requests 20..23:
//	  20  writes a dropper (attacker 1)         21  benign
//	  22  writes a dropper (attacker 2)         23  benign
//	then a SEPARATE process executes each dropper and connects out (busybox nc).
//
// Asserted: ONE verdict per attacker, keyed on the attacker's REQUEST chain and
// listing the dropper steps in order (the executor's exec/connect are on the
// writer's key via the kernel dropped link); the benign requests of the same
// worker/cgroup stay separate and below threshold; the two attackers stay
// separate; an unrooted process falls back to a labelled key that never joins a
// chain. NOT exercised: the ingress-ip campaign level (the TCP FastCGI path has
// no ingress join; campaigns are unit-tested), real curl/php-fpm.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/incidentscore"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/proctree"
)

const incBase = 20

func runIncident(col *collector, p *pipeline.Pipeline, tree *proctree.Graph, failed *bool) {
	chk := func(name string, ok bool, detail string) { check("incident_"+name, ok, detail, failed) }
	_ = os.MkdirAll(fcDir+"/iq0", 0o755)
	_ = os.MkdirAll(fcDir+"/iq1", 0o755)
	ln := rqListenAny()
	defer ln.close()
	wk, ok := fcStart(col, tree, "fcworker", 0)
	if !ok || ln.fd < 0 {
		chk("setup", false, "worker/listener not started")
		return
	}
	time.Sleep(300 * time.Millisecond)
	drop := map[int]string{incBase: fcDir + "/iq0/busybox", incBase + 2: fcDir + "/iq1/busybox"}
	for n := incBase; n < incBase+4; n++ {
		fd, err := rqDial(fcPort)
		if err != nil {
			continue
		}
		mode, path := "none", ""
		if d, w := drop[n]; w {
			mode, path = "write", d
		}
		kv := [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/inc/" + strconv.Itoa(n)}, {"HTTP_HOST", "wp.test"},
			{"SCRIPT_FILENAME", "/var/www/index.php"}, {"X_N", strconv.Itoa(n)}, {"X_MODE", mode}, {"X_PATH", path}}
		_ = rqWriteAll(fd, fcgiRequestBytes(1, 0, kv))
		_ = rqAwaitEnd(fd)
		_ = syscall.Close(fd)
	}
	// ground truth: the chain/request of each request from the worker's marker connect
	markers := map[int]model.Event{}
	for n := incBase; n < incBase+4; n++ {
		n := n
		ev, ok := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == wk.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(fcMarkBase+n)
		})
		if ok {
			markers[n] = ev
		}
	}
	// A peer that accepts and immediately closes, so `nc` sees EOF and exits (a
	// listener that never accepts would leave nc waiting for the peer forever).
	go func() {
		for {
			cfd, _, err := syscall.Accept(ln.fd)
			if err != nil {
				return
			}
			_ = syscall.Close(cfd)
		}
	}()
	// the separate executors: run the dropped file as `nc` to the local listener
	run := func(path string) (fcRes, model.Event, bool) {
		x := incExec(col, tree, path, "nc", "-w", "1", "127.0.0.1", strconv.Itoa(ln.port))
		cev, cok := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == x.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(ln.port)
		})
		return x, cev, cok
	}
	x1, c1, ok1 := run(drop[incBase])
	x2, c2, ok2 := run(drop[incBase+2])
	// an UNROOTED process (a controller child that never touched the worker) that
	// connects: scored under a labelled fallback key
	xf := exec3(col, ln.port)
	time.Sleep(400 * time.Millisecond)
	_ = wk.cmd.Process.Kill()
	_, _ = wk.cmd.Process.Wait()

	chainOf := func(n int) string { return markers[n].Tags["chain_id"] }
	chk("setup", ok1 && ok2 && x1.ok && x2.ok && len(markers) == 4 && chainOf(incBase) != "" && chainOf(incBase) != chainOf(incBase+1) &&
		chainOf(incBase) != chainOf(incBase+2) && chainOf(incBase+1) != chainOf(incBase+3),
		fmt.Sprintf("worker=%d chains=%q/%q/%q/%q exec1{by_chain=%q dropped_res=%q} conn1_dropped{by_chain=%q res=%q}", wk.pid,
			chainOf(incBase), chainOf(incBase+1), chainOf(incBase+2), chainOf(incBase+3),
			x1.ev.Tags["dropped_by_chain_id"], x1.ev.Tags["dropped_resolution"], c1.Tags["dropped_by_chain_id"], c1.Tags["dropped_resolution"]))
	chk("executor_connect_carries_writer_chain", ok1 && c1.Tags["dropped_by_chain_id"] == chainOf(incBase) && c1.Tags["dropped_resolution"] == "full" &&
		ok2 && c2.Tags["dropped_by_chain_id"] == chainOf(incBase+2),
		fmt.Sprintf("executor-1 connect tags: chain_id=%q dropped_by_chain_id=%q resolution=%q request=%q root_type=%q", c1.Tags["chain_id"], c1.Tags["dropped_by_chain_id"],
			c1.Tags["dropped_resolution"], c1.Tags["dropped_by_request_id"], c1.Tags["dropped_by_root_type"]))

	// ---- replay the REAL collected events through the real scorer, in handling order
	eng := lineagescore.New(lineagescore.Opts{Threshold: 80, Window: time.Hour})
	sc := incidentscore.Scorer{Eng: eng, Ancestors: tree.Ancestors}
	execPIDs := map[int]bool{x1.pid: true, x2.pid: true}
	weight := func(ev model.Event) (string, int) {
		pid := int(ev.PID)
		switch {
		case pid == wk.pid && ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "write" && ev.Tags["chain_id"] != "":
			return "vm.write_dropper", 25
		case pid == wk.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && strings.HasPrefix(ev.Tags["dst_port"], "230"):
			return "vm.request_connect", 20
		case execPIDs[pid] && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Tags["dropped_by_pid"] != "":
			return "dropped_file_exec", 30
		case execPIDs[pid] && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(ln.port):
			return "vm.dropped_connect", 30
		case int(ev.PID) == xf && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(ln.port):
			return "vm.unrooted_connect", 30
		}
		return "", 0
	}
	var verdicts []*lineagescore.Verdict
	seen := map[string]model.Event{}
	dupes := 0
	dupeInfo := ""
	for _, ev := range col.snapshot() {
		rid, w := weight(ev)
		if w == 0 {
			continue
		}
		// one scored signal per (pid, sensor, kind, port/inode): the kernel can
		// report one connect more than once (counted, shown in the detail)
		dk := fmt.Sprintf("%d|%s|%s|%s|%s", ev.PID, ev.Sensor, ev.Tags["kind"], ev.Tags["dst_port"], ev.Tags["fc_ino"])
		if first, dup := seen[dk]; dup {
			dupes++
			if dupeInfo == "" {
				dupeInfo = fmt.Sprintf("first{id=%s t=%d} dup{id=%s t=%d} tags_equal_keys=%d", first.ID, first.Time.UnixNano(), ev.ID, ev.Time.UnixNano(), len(ev.Tags))
			}
			continue
		}
		seen[dk] = ev
		v, _ := sc.Observe(model.Alert{Event: ev, RuleID: rid, Reason: "vm"}, w)
		if v != nil {
			verdicts = append(verdicts, v)
		}
	}
	keyOf := func(n int) string { return "c:" + chainOf(n) }
	byKey := map[string]*lineagescore.Verdict{}
	for _, v := range verdicts {
		byKey[v.Key] = v
	}
	order := func(v *lineagescore.Verdict, want ...string) bool {
		if v == nil {
			return false
		}
		i := 0
		for _, s := range v.Steps {
			if i < len(want) && s.RuleID == want[i] {
				i++
			}
		}
		return i == len(want)
	}
	a1, a2 := byKey[keyOf(incBase)], byKey[keyOf(incBase+2)]
	chk("one_incident_per_attacker_on_the_request_chain", len(verdicts) == 2 && a1 != nil && a2 != nil && a1.KeyKind == "request" && a2.KeyKind == "request" &&
		a1.Ctx.ChainID == chainOf(incBase) && a1.Ctx.RootType != "" && a1.Signals == 4 && a2.Signals == 4,
		fmt.Sprintf("verdicts=%d keys=%v attacker1=%s", len(verdicts), func() []string {
			var k []string
			for _, v := range verdicts {
				k = append(k, v.Key+"/"+v.KeyKind)
			}
			return k
		}(), showVerdict(a1)))
	chk("ordered_dropper_steps_include_executor", order(a1, "vm.request_connect", "vm.write_dropper", "dropped_file_exec", "vm.dropped_connect") ||
		order(a1, "vm.write_dropper", "vm.request_connect", "dropped_file_exec", "vm.dropped_connect"),
		"steps="+showVerdict(a1))
	chk("steps_span_writer_and_executor_generations", a1 != nil && a1.PIDGens == 2 && ok1, "pid_generations="+fmt.Sprint(func() int {
		if a1 == nil {
			return -1
		}
		return a1.PIDGens
	}()))
	// benign requests 21/23: same worker pid, same cgroup: separate keys, below threshold, nothing of the attack in them
	n21, ok21 := eng.Narrative(keyOf(incBase + 1))
	n23, ok23 := eng.Narrative(keyOf(incBase + 3))
	chk("benign_requests_in_same_unit_stay_separate", ok21 && ok23 && !n21.Fired && !n23.Fired && n21.Score == 20 && n23.Score == 20 &&
		len(n21.Steps) == 1 && len(n23.Steps) == 1 && keyOf(incBase+1) != keyOf(incBase) && markers[incBase].CGroupID == markers[incBase+1].CGroupID,
		fmt.Sprintf("req21{score=%d fired=%v steps=%d} req23{score=%d fired=%v steps=%d} same_cgroup=%v worker_cgroup=%d", n21.Score, n21.Fired, len(n21.Steps), n23.Score, n23.Fired, len(n23.Steps),
			markers[incBase].CGroupID == markers[incBase+1].CGroupID, markers[incBase].CGroupID))
	chk("two_attackers_stay_separate", a1 != nil && a2 != nil && a1.Key != a2.Key && a1.Score == 105 && a2.Score == 105,
		fmt.Sprintf("a1=%s a2=%s", showVerdictShort(a1), showVerdictShort(a2)))
	// unrooted -> labelled fallback, never in a chain key
	st := eng.Stats()
	nf := st.EventsByKeyKind["fallback_pid"] + st.EventsByKeyKind["fallback_tree"] + st.EventsByKeyKind["fallback_cgroup"] + st.EventsByKeyKind["root_coarse"] + st.EventsByKeyKind["unkeyed"]
	chk("unrooted_falls_back_and_never_merges", nf >= 1 && st.EventsByKeyKind["request"] == 6 && st.EventsByKeyKind["dropped_chain"] == 4 && a1 != nil && a1.Signals == 4 && st.FallbackShare > 0,
		fmt.Sprintf("events_by_key_kind=%v fallback_share=%.3f merges_via_dropped_link=%d (expect request=6: 2 writes + 4 marker connects; dropped_chain=4: 2 executors x (exec + connect))", st.EventsByKeyKind, st.FallbackShare, st.MergesViaDropped))
	// With a P2b-G root merge the executor already carries the writer's own chain_id
	// (a primary root from the merge), so the dropped link names the SAME chain and
	// joins nothing new: merges_via_dropped_link counts only cross-chain joins.
	chk("dropped_link_agrees_with_root_merge", st.MergesViaDropped == 0 && st.EventsByKeyKind["dropped_chain"] == 4,
		fmt.Sprintf("merges=%d (0: the executor was already on the writer's chain) dropped_chain_events=%d duplicates_skipped=%d %s", st.MergesViaDropped, st.EventsByKeyKind["dropped_chain"], dupes, dupeInfo))

	// per-chain combos (option B: in-memory evidence only): the attacker narratives
	// report the dropped-file chain (write -> exec -> executor connect); no
	// shell rule exists in the guest so (c) must NOT appear; benign requests: none.
	comboIDs := func(n lineagescore.Narrative) string {
		var o []string
		for _, c := range n.Combos {
			o = append(o, c.ID)
		}
		return strings.Join(o, ",")
	}
	na1, oka1 := eng.Narrative(keyOf(incBase))
	na2, oka2 := eng.Narrative(keyOf(incBase + 2))
	var bc lineagescore.Combo
	for _, c := range na1.Combos {
		if c.ID == lineagescore.ComboDroppedExecConn {
			bc = c
		}
	}
	chk("chain_combos_attacker_dropped_exec_connect", oka1 && oka2 && comboIDs(na1) == lineagescore.ComboDroppedExecConn && comboIDs(na2) == lineagescore.ComboDroppedExecConn &&
		bc.Confidence == "observed_order" && len(bc.Evidence) >= 3 && bc.Evidence[len(bc.Evidence)-2].RuleID == "dropped_file_exec" && len(bc.PIDGens) >= 2,
		fmt.Sprintf("attacker1 combos=%q attacker2 combos=%q evidence=%+v gaps_ms=%v pid_gens=%v", comboIDs(na1), comboIDs(na2), bc.Evidence, bc.GapsMS, bc.PIDGens))
	chk("chain_combos_benign_and_unrooted_none", ok21 && ok23 && len(n21.Combos) == 0 && len(n23.Combos) == 0 && eng.Stats().ChainCombos[lineagescore.ComboDroppedExecConn] == 2 && len(eng.Stats().ChainCombos) == 1,
		fmt.Sprintf("benign21=%q benign23=%q chain_combos_detected=%v", comboIDs(n21), comboIDs(n23), eng.Stats().ChainCombos))

	incReview(col, p, tree, failed, ln, chainOf(incBase), chainOf(incBase+2), drop, x1, ok1)
}

func showVerdictShort(v *lineagescore.Verdict) string {
	if v == nil {
		return "<nil>"
	}
	return fmt.Sprintf("{key=%s kind=%s score=%d signals=%d gens=%d}", v.Key, v.KeyKind, v.Score, v.Signals, v.PIDGens)
}

func showVerdict(v *lineagescore.Verdict) string {
	if v == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString(showVerdictShort(v))
	for i, s := range v.Steps {
		fmt.Fprintf(&b, " [%d %s/%s %s gen=%s]", i+1, s.Sensor, s.Kind, s.RuleID, s.PIDGen)
	}
	return b.String()
}

// exec3 runs an unrooted busybox nc (a controller child that never touched the
// worker) and returns its pid once its connect was seen.
func exec3(col *collector, port int) int {
	c := exec.Command("/bin/busybox", "nc", "-w", "1", "127.0.0.1", strconv.Itoa(port))
	if err := c.Start(); err != nil {
		return -1
	}
	pid := c.Process.Pid
	t := time.AfterFunc(6*time.Second, func() { _ = c.Process.Kill() })
	defer t.Stop()
	col.wait(5*time.Second, func(ev model.Event) bool {
		return int(ev.PID) == pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(port)
	})
	_ = c.Wait()
	return pid
}

// incExec is fcExec with a kill timer: a fixture that cannot exit must not eat
// the guest's wall-clock budget.
func incExec(col *collector, tree *proctree.Graph, path string, args ...string) fcRes {
	c := exec.Command(path, args...)
	if err := c.Start(); err != nil {
		return fcRes{}
	}
	t := time.AfterFunc(8*time.Second, func() { _ = c.Process.Kill() })
	defer t.Stop()
	r := fcRes{pid: c.Process.Pid}
	r.ev, r.ok = col.wait(8*time.Second, func(ev model.Event) bool {
		return int(ev.PID) == r.pid && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Image == path
	})
	if r.ok {
		src, cs := tree.SourceOfProcess(mustID(r.ev), r.ev.CGroupID)
		r.src, r.set = src, cs.Slice()
	}
	_ = c.Wait()
	return r
}

// incReview: the review-fix checks (worker re-key, rooted executor, duplicate
// connect). A SECOND worker generation serves four requests:
//
//	+10 mmap_exec of the dropper written by request 20 (chain A): a worker taint
//	+11 benign       +13 benign (after the exec request)
//	+12 a CHILD of the request execs the dropper written by request 22 (chain B):
//	    a rooted executor with its OWN request chain C != B
//
// Asserted on the real events: the worker's later requests keep their own chain
// (never A); the executor's exec event is the link (key B, merged), its later
// connect keeps C and shows linked_from=B. A read-OPEN taint cannot be produced
// here (the fixture binary is not a canonical reader image): it is a unit test.
func incReview(col *collector, p *pipeline.Pipeline, tree *proctree.Graph, failed *bool, ln *fcListener, chainA, chainB string, drop map[int]string, x1 fcRes, ok1 bool) {
	chk := func(name string, ok bool, detail string) { check("incident_"+name, ok, detail, failed) }
	wk2, ok := fcStart(col, tree, "fcworker", 0)
	if !ok {
		chk("review_setup", false, "second worker not started")
		return
	}
	time.Sleep(300 * time.Millisecond)
	type rq struct {
		n          int
		mode, path string
	}
	reqs := []rq{{incBase + 10, "mmap", drop[incBase]}, {incBase + 11, "none", ""}, {incBase + 12, "exec", drop[incBase+2]}, {incBase + 13, "none", ""}}
	for _, r := range reqs {
		fd, err := rqDial(fcPort)
		if err != nil {
			continue
		}
		kv := [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/inc/" + strconv.Itoa(r.n)}, {"HTTP_HOST", "wp.test"},
			{"SCRIPT_FILENAME", "/var/www/index.php"}, {"X_N", strconv.Itoa(r.n)}, {"X_MODE", r.mode}, {"X_PATH", r.path}, {"X_PORT", strconv.Itoa(ln.port)}}
		_ = rqWriteAll(fd, fcgiRequestBytes(1, 0, kv))
		_ = rqAwaitEnd(fd)
		_ = syscall.Close(fd)
	}
	mk := map[int]model.Event{}
	for _, r := range reqs {
		n := r.n
		if ev, ok := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == wk2.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(fcMarkBase+n)
		}); ok {
			mk[n] = ev
		}
	}
	// the executor child of request +12
	var childExec, childConn model.Event
	var okExec, okConn bool
	childExec, okExec = col.wait(5*time.Second, func(ev model.Event) bool {
		return int(ev.ParentPID) == wk2.pid && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Image == drop[incBase+2]
	})
	if okExec {
		childConn, okConn = col.wait(5*time.Second, func(ev model.Event) bool {
			return ev.PID == childExec.PID && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(ln.port)
		})
	}
	// a second REAL connect of the first dropper (a distinct process generation)
	x3 := incExec(col, tree, drop[incBase], "nc", "-w", "1", "127.0.0.1", strconv.Itoa(ln.port))
	time.Sleep(400 * time.Millisecond)
	_ = wk2.cmd.Process.Kill()
	_, _ = wk2.cmd.Process.Wait()

	eng := lineagescore.New(lineagescore.Opts{Threshold: 1 << 30, Window: time.Hour})
	sc := incidentscore.Scorer{Eng: eng, Ancestors: tree.Ancestors}
	feed := func(ev model.Event, rid string, w int) lineagescore.Signal {
		sig := sc.SignalFor(model.Alert{Event: ev, RuleID: rid, Reason: "vm"}, w)
		eng.ObserveBoth(sig)
		return sig
	}
	sigs := map[int]lineagescore.Signal{}
	for _, r := range reqs {
		if ev, ok := mk[r.n]; ok {
			sigs[r.n] = feed(ev, "vm.request_connect", 20)
		}
	}
	hit, hitOK := col.wait(time.Second, func(ev model.Event) bool {
		return int(ev.PID) == wk2.pid && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit" && ev.Tags["fc_op"] == "mmap_exec"
	})
	var hitSig lineagescore.Signal
	if hitOK {
		hitSig = feed(hit, "vm.worker_mmap_hit", 30)
	}
	// (a) the worker's LATER requests keep their own chain although every event of
	// the worker carries the writer's dropped tags (vacuity guard below)
	m11, m13 := mk[incBase+11], mk[incBase+13]
	vac := m11.Tags["dropped_worker"] == "true" && m11.Tags["dropped_op"] == "mmap_exec" && m11.Tags["dropped_by_chain_id"] == chainA &&
		m13.Tags["dropped_worker"] == "true" && m13.Tags["dropped_by_chain_id"] == chainA
	s11, s13 := sigs[incBase+11], sigs[incBase+13]
	_, writerHasState := eng.Narrative("c:" + chainA)
	chk("worker_taint_does_not_rekey_later_requests", hitOK && vac && s11.Key == "c:"+m11.Tags["chain_id"] && s13.Key == "c:"+m13.Tags["chain_id"] &&
		s11.KeyKind == "request" && s13.KeyKind == "request" && s11.Key != s13.Key && s11.LinkedFrom == chainA && s13.LinkedFrom == chainA &&
		hitSig.Key != "c:"+chainA && !writerHasState,
		fmt.Sprintf("hit_seen=%v vacuity{worker=%q op=%q by_chain=%q} req11{key=%s kind=%s linked_from=%q} req13{key=%s kind=%s linked_from=%q} hit{key=%s kind=%s} writer_chain_has_state=%v (writer A=%s)",
			hitOK, m11.Tags["dropped_worker"], m11.Tags["dropped_op"], m11.Tags["dropped_by_chain_id"], s11.Key, s11.KeyKind, s11.LinkedFrom, s13.Key, s13.KeyKind, s13.LinkedFrom, hitSig.Key, hitSig.KeyKind, writerHasState, chainA))

	// (b) rooted executor
	var cx, cc lineagescore.Signal
	if okExec {
		cx = feed(childExec, "dropped_file_exec", 30)
	}
	if okConn {
		cc = feed(childConn, "vm.dropped_connect", 30)
	}
	ownC := childConn.Tags["chain_id"]
	nb, _ := eng.Narrative("c:" + chainB)
	nc, _ := eng.Narrative("c:" + ownC)
	chk("rooted_executor_links_at_exec_only_and_keeps_own_chain", okExec && okConn && ownC != "" && ownC != chainB && cx.Key == "c:"+chainB && cx.KeyKind == "dropped_chain" && cx.Merged &&
		cc.Key == "c:"+ownC && cc.KeyKind == "request" && cc.LinkedFrom == chainB && len(nb.Steps) == 1 && nb.Steps[0].RuleID == "dropped_file_exec" &&
		len(nc.Steps) >= 1 && containsStr(nc.LinkedFrom, chainB),
		fmt.Sprintf("exec{ok=%v key=%s kind=%s merged=%v own_chain=%q} connect{ok=%v key=%s kind=%s linked_from=%q} writer_B_steps=%d own_C_steps=%d own_C_linked_from=%v exec_tags_op=%q worker=%q",
			okExec, cx.Key, cx.KeyKind, cx.Merged, childExec.Tags["chain_id"], okConn, cc.Key, cc.KeyKind, cc.LinkedFrom, len(nb.Steps), len(nc.Steps), nc.LinkedFrom, childExec.Tags["dropped_op"], childExec.Tags["dropped_worker"]))

	// (c) duplicate connect: feed EVERY raw connect event of two executor runs
	// (no harness-side dedupe) as one weak rule. One connect = one signal even if
	// both kernel hooks reported it; two real connects = two.
	eng2 := lineagescore.New(lineagescore.Opts{Threshold: 1 << 30, Window: time.Hour})
	sc2 := incidentscore.Scorer{Eng: eng2, Ancestors: tree.Ancestors}
	// Updated for the pipeline connect dedupe: the production pipeline now withholds
	// the second raw record before the scorer, so this scorer-level defence in
	// depth is exercised by replaying BOTH raw records with the primary's chain
	// stamps on the withheld one (what the scorer would see were the stage off).
	raw1, raw3 := 0, 0
	primaryTags := map[uint32]map[string]string{}
	for _, ev := range col.rawSnapshot() {
		if ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_connect" || ev.Tags["dst_port"] != strconv.Itoa(ln.port) {
			continue
		}
		switch int(ev.PID) {
		case x1.pid:
			raw1++
		case x3.pid:
			raw3++
		default:
			continue
		}
		if ev.Tags["connect_duplicate"] != "true" {
			primaryTags[ev.PID] = ev.Tags
		} else if pt := primaryTags[ev.PID]; pt != nil {
			t := nfCloneEvent(ev)
			for k, v := range pt {
				if _, own := t.Tags[k]; !own {
					t.Tags[k] = v
				}
			}
			ev = t
		}
		sc2.Observe(model.Alert{Event: ev, RuleID: "vm.weak_net_rule", Reason: "vm"}, 30)
	}
	st2 := eng2.Stats()
	keyA := "c:" + chainA
	n2, _ := eng2.Narrative(keyA)
	chk("duplicate_connect_counts_once", ok1 && x3.pid != 0 && raw1 >= 1 && raw3 >= 1 && st2.EventsScored == 2 && st2.DuplicateSignalsSuppressed == uint64(raw1+raw3-2) && n2.Score == 60,
		fmt.Sprintf("raw connect events: run1=%d run3=%d scored=%d duplicates_suppressed=%d chain_A_score=%d (two real connects count twice = 60; a doubled hook view counts once)",
			raw1, raw3, st2.EventsScored, st2.DuplicateSignalsSuppressed, n2.Score))
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
