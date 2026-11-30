package pipeline

import (
	"context"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/sensors"
)

// P2b-G file chains (download -> write -> exec). The kernel records the writer
// of every droppable file (xh_written_inodes) and emits a bounded file_write
// event per new/changed (writer, inode) pair plus a file_taint_hit event when a
// process execs, mmaps-exec or (interpreter/copier) reads such a file. This
// file turns those kernel facts into causal context:
//
//	file_write  -> a WRITER SNAPSHOT (root, causal set, chain/request/ingress,
//	               exe, network evidence, benign class) keyed by (dev, ino)
//	file_taint_hit -> a per-generation Taint, merged into the reader/executor's
//	               causal set, stamped as read-only dropped_* tags on the
//	               generation's events and inherited by its descendants
//
// Evidence only: nothing here blocks or kills anything.

// droppedTagPrefix: every dropped_* tag is stamped from engine state; whatever
// an event arrived with under that prefix is discarded first.
const droppedTagPrefix = "dropped_"

func scrubDroppedTags(tags map[string]string) {
	for k := range tags {
		if strings.HasPrefix(k, droppedTagPrefix) || strings.HasPrefix(k, "filechain_") {
			delete(tags, k)
		}
	}
}

// writerCtxKeys are the request/ingress context tags copied into a writer
// snapshot (all stamped by the pipeline from kernel-joined records).
var writerCtxKeys = []string{"request_id", "request_route", "request_route_norm", "request_method",
	"ingress_ip", "ingress_port", "ingress_conn_id", "ingress_join", "ingress_conn_level", "ingress_writer_exe",
	"root_id", "root_type"}

func genOfEvent(ev *model.Event) (filechain.GenKey, bool) {
	id, ok := processIdentity(*ev)
	if !ok {
		return filechain.GenKey{}, false
	}
	return filechain.GenKey{BootID: id.BootID, PID: id.PID, Start: id.StartBootNS}, true
}

func tagU64(tags map[string]string, k string) uint64 {
	v, _ := strconv.ParseUint(tags[k], 10, 64)
	return v
}

// fileChainOnProc runs for every fork/exec record AFTER the root emitters, so a
// bound session/request/unit root is already in place: it gives descendants the
// parent's taint, re-applies the merge for the exec'd generation and runs the
// exec guard.
func (p *Pipeline) fileChainOnProc(ev *model.Event) {
	if p.FileChain == nil {
		return
	}
	gen, ok := genOfEvent(ev)
	if !ok {
		return
	}
	isSpawn := ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn"
	if isSpawn {
		p.FileChain.Ctr.ExecsTotal.Add(1)
	}
	t := p.FileChain.TaintOf(gen)
	if t == nil {
		if id, ok := processIdentity(*ev); ok {
			if pid, _ := claimedParentFromEvent(*ev, id); pid.Valid() {
				parent := filechain.GenKey{BootID: pid.BootID, PID: pid.PID, Start: pid.StartBootNS}
				if t = p.FileChain.Inherit(gen, parent); t != nil && isSpawn {
					p.FileChain.Ctr.ExecsInherited.Add(1)
				}
			}
		}
	}
	if isSpawn && ev.Tags["written_hit"] == "true" {
		p.FileChain.Ctr.ExecsOfWritten.Add(1)
		key := filechain.Key{Dev: uint32(tagU64(ev.Tags, "exe_dev")), Ino: tagU64(ev.Tags, "exe_ino")}
		if t != nil && p.FileChain.Covers(gen, key) {
			p.FileChain.Ctr.ExecsOfWrittenTaint.Add(1)
		} else {
			// The kernel said this exec's image was written by a tracked process,
			// yet no hit/taint was resolved for it: a lost hit event, a decode
			// failure or a bug. Never expected; ratio against execs_of_written.
			p.FileChain.Ctr.ExecsUntainted.Add(1)
			ev.Tags["filechain_guard"] = "exec_of_written_but_untainted"
		}
	}
	if t != nil {
		if isSpawn && !t.Inherited && t.Op == "exec_open" && ev.Tags["written_hit"] != "true" {
			// The executed image is an interpreter; the dropped SCRIPT was seen
			// by its own exec-open hit (the kernel flag cannot name it).
			p.FileChain.Ctr.ScriptExecHits.Add(1)
		}
		p.fileChainMerge(ev, gen, t, false)
	}
}

// fileChainMerge merges the writer's causal set into the executor, under a
// strict policy (a merge must never rewrite an attribution or make a legitimate
// process ambiguous):
//
//   - only on an exec_open / mmap_exec hit (a plain read is tags only unless
//     sensors.filechain.merge_on_read is set);
//   - only into a process that has NO root of its own (a session, request,
//     unit or container root, or any inherited primary, is never touched; a
//     registered request worker is never touched);
//   - never for a self-exec, a hop-capped chain, a benign writer, a chmod-only
//     or unresolved hit, and never for inherited records (the parent already
//     decided; descendants inherit through the process tree).
//
// Skips are counted (merge_skipped_*) when count is true (the hit-time call);
// the writer's chain still rides as dropped_* tags either way.
func (p *Pipeline) fileChainMerge(ev *model.Event, gen filechain.GenKey, t *filechain.Taint, count bool) {
	if t.Merged || t.Benign || t.Inherited || t.Writer == nil || t.Resolution != filechain.ResFull || p.ProcTree == nil {
		return
	}
	c := &p.FileChain.Ctr
	skip := func(ctr interface{ Add(uint64) uint64 }) {
		if count {
			ctr.Add(1)
		}
	}
	switch {
	case t.SelfExec:
		skip(&c.MergeSkippedSelf)
		return
	case t.Capped:
		skip(&c.MergeSkippedCapped)
		return
	case t.Op != "exec_open" && t.Op != "mmap_exec" && !p.FileChain.Config().MergeOnRead:
		skip(&c.MergeSkippedRead)
		return
	}
	if id, ok := processIdentity(*ev); ok && p.Requests != nil && p.Requests.IsWorker(id) {
		skip(&c.MergeSkippedWorker)
		return
	}
	primary, _ := p.sourceOfProcessEvent(*ev)
	if primary != 0 {
		skip(&c.MergeSkippedHasRoot)
		return
	}
	w := t.Writer
	ids := make([]lineage.LineageID, 0, len(w.Set)+2)
	for _, id := range w.Set {
		ids = append(ids, lineage.LineageID(id))
	}
	root := lineage.LineageID(w.RootID)
	if root != 0 {
		ids = append(ids, root)
	}
	if t.Hop >= 2 && t.Origin.RootID != 0 {
		// A copier/relay carries the chain's ORIGIN root even though a read never
		// merged it into the copier itself.
		ids = append(ids, lineage.LineageID(t.Origin.RootID))
		if root == 0 {
			root = lineage.LineageID(t.Origin.RootID)
		}
	}
	set := source.NewCausalSet(ids...)
	if set.IsEmpty() {
		c.MergeEmpty.Add(1)
		return
	}
	if root != 0 {
		p.attributeProcessEvent(*ev, root)
	}
	p.mergeProcessEvent(*ev, set)
	if _, after := p.sourceOfProcessEvent(*ev); root == 0 || after.Contains(root) {
		p.FileChain.MarkMerged(gen)
		c.TaintMerged.Add(1)
	}
}

// fileChainNote runs once per event after the workflow-chain stamp: it feeds
// the engine (connects, file_write, file_taint_hit, exits) and then stamps the
// generation's dropped_* context.
func (p *Pipeline) fileChainNote(ctx context.Context, ev *model.Event) {
	if p.FileChain == nil {
		return
	}
	switch ev.Sensor {
	case "ebpf.filechain":
		switch ev.Tags["kind"] {
		case "file_write":
			p.fileChainWrite(ev)
		case "file_taint_hit":
			p.fileChainHit(ev)
		}
	case "ebpf.net":
		if ev.Tags["kind"] == "net_connect" && ev.PID != 0 {
			if gen, ok := genOfEvent(ev); ok {
				p.FileChain.NoteConnect(gen, ev.Tags["dst_ip"]+":"+ev.Tags["dst_port"])
			}
		}
	}
	p.fileChainStamp(ev)
	if ev.Sensor == "ebpf.exit" && (ev.TID == 0 || ev.TID == ev.PID) {
		if gen, ok := genOfEvent(ev); ok {
			p.FileChain.Forget(gen)
		}
	}
}

func (p *Pipeline) fileChainWrite(ev *model.Event) {
	if ev.Tags["fc_op"] == "write_flood" {
		// The kernel's per-writer insert budget tripped: the writer is creating
		// files faster than any dropper needs (or evicting the table on purpose).
		// Its identity is in the event header; the rule filechain_write_flood
		// raises a weak signal.
		p.FileChain.Ctr.WriteFlood.Add(1)
		ev.Tags["filechain_write_flood"] = "true"
		if id, ok := processIdentity(*ev); ok && p.ProcTree != nil {
			// a verified canonical installer/compiler legitimately writes
			// thousands of files: visible as a tag, not as a signal
			if benign, _, _ := p.fileChainBenignWriter(id, ev, p.ProcTree.ExecImageOfProcess(id)); benign {
				ev.Tags["filechain_write_flood_benign_writer"] = "true"
			}
		}
		return
	}
	id, ok := processIdentity(*ev)
	if !ok || ev.CGroupID == 0 {
		p.FileChain.Ctr.WritesNoIdentity.Add(1)
		return
	}
	gen := filechain.GenKey{BootID: id.BootID, PID: id.PID, Start: id.StartBootNS}
	key := filechain.Key{Dev: uint32(tagU64(ev.Tags, "fc_dev")), Ino: tagU64(ev.Tags, "fc_ino")}
	obs := filechain.WriteObs{Key: key, Gen: uint32(tagU64(ev.Tags, "fc_gen")), Class: int(tagU64(ev.Tags, "fc_class")),
		LastEventNS: tagU64(ev.Tags, "fc_last_write_ns"), Flags: fcFlagBits(ev.Tags["fc_flags"])}
	var info proctree.ExecInfo
	if p.ProcTree != nil {
		info = p.ProcTree.ExecImageOfProcess(id)
	}
	exe := info.Image
	root, cs := p.sourceOfProcessEvent(*ev)
	if ev.Tags["fc_op"] == "chmod" {
		ch := &filechain.Chmod{GenKey: gen, PIDNS: id.PIDNamespaceID, Exe: sanitizeExe(exe), Comm: sanitizeComm(ev.Comm),
			RootID: uint64(root), RequestID: ev.Tags["request_id"]}
		ch.NetActive, _ = p.FileChain.NetOf(gen)
		// A chmod-er that is itself a tracked (tainted) process carries its own
		// chain: the chmod-only hole closes when the chmod-er is the link.
		if t := p.FileChain.TaintOf(gen); t != nil {
			ch.TaintHop = t.Hop
			o := t.Origin
			if o.PID == 0 && t.Writer == nil {
				o = filechain.Origin{PID: t.WriterGen.PID, Start: t.WriterGen.Start}
			}
			ch.Origin = &o
		}
		obs.Chmod = ch
		p.FileChain.RecordWrite(obs)
		return
	}
	w := &filechain.Writer{GenKey: gen, PIDNS: id.PIDNamespaceID, CGroupID: ev.CGroupID, Exe: sanitizeExe(exe), Comm: sanitizeComm(ev.Comm),
		ChainID: ev.Tags["chain_id"], RequestID: ev.Tags["request_id"]}
	w.RootID = uint64(root)
	for _, m := range cs.Slice() {
		w.Set = append(w.Set, uint64(m))
	}
	w.Ctx = map[string]string{}
	for _, k := range writerCtxKeys {
		if v := ev.Tags[k]; v != "" {
			w.Ctx[k] = v
		}
	}
	w.NetActive, w.NetPeer = p.FileChain.NetOf(gen)
	w.Benign, w.BenignClass, w.BenignClaimed = p.fileChainBenignWriter(id, ev, info)
	if t := p.FileChain.TaintOf(gen); t != nil {
		w.TaintHop = t.Hop
		o := t.Origin
		if o.PID == 0 && t.Writer == nil {
			o = filechain.Origin{PID: t.WriterGen.PID, Start: t.WriterGen.Start}
		}
		w.Origin = &o
	}
	obs.Writer = w
	p.FileChain.RecordWrite(obs)
}

// fileChainBenignWriter decides whether a writer is a verified package manager /
// compiler / build tool. POLICY: only a canonical, root-owned exec image (or a
// proven creator ancestor with one) is benign; comm, argv[0], the exe basename
// and environment (npm_lifecycle_event) never grant anything -- when they LOOK
// benign but the path test fails the writer stays fully tracked and is flagged
// claimed-unverified.
func (p *Pipeline) fileChainBenignWriter(id proctree.ProcessIdentity, ev *model.Event, info proctree.ExecInfo) (benign bool, class string, claimed bool) {
	fc := p.FileChain
	exe := info.Image
	if info.Source == "inherited_exec_record" {
		// A fork child that never exec'd (or whose exec record was lost) carries
		// its parent's image: not a statement about THIS process.
		exe = ""
	}
	v := fc.BenignExe(exe, id.PIDNamespaceID)
	if v.Benign {
		return true, v.Class, false
	}
	claimed = v.Claimed || fc.ClaimsBenignName(ev.Comm)
	if p.PkgLifecycle != nil && p.PkgLifecycle.Tag(ev.PID) != nil {
		claimed = true // env-derived: visible, never trusted
	}
	if p.ProcTree != nil {
		var writeNS, evNS uint64
		if ev.KernelIdentity != nil {
			evNS = ev.KernelIdentity.EventBootNS
		}
		writeNS = evNS
		inRequest := ev.Tags["request_id"] != ""
		for _, a := range p.ProcTree.ProvenAncestors(id, ev.CGroupID, 8) {
			ai := p.ProcTree.ExecImageOfProcess(a.Identity)
			if ai.Source != "exec_record" && ai.Source != "bootstrap_proc_exe" {
				continue
			}
			// The exemption is bounded (same cgroup, a short window before the
			// write, not inside a web request, writer exe not in an untrusted
			// location): `make -f evil` / `go run` from a webshell cannot launder
			// the writer. A denied exemption is reported as claimed-unverified.
			av := fc.BenignAncestorBounded(filechain.AncestorCtx{Exe: ai.Image, PIDNS: a.Identity.PIDNamespaceID,
				SameCgroup: a.CGroupID == ev.CGroupID, AncestorStartNS: a.Identity.StartBootNS, WriteNS: writeNS,
				WriterExe: exe, WriterInRequest: inRequest})
			if av.Benign {
				return true, av.Class, false
			}
			if av.Claimed {
				claimed = true
			}
		}
	}
	return false, "", claimed
}

// sanitizeComm makes a comm safe to stamp: control characters -> '?', 32 max.
func sanitizeComm(s string) string {
	const max = 32
	b := make([]rune, 0, len(s))
	for _, r := range s {
		if len(b) >= max {
			break
		}
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			r = '?'
		}
		b = append(b, r)
	}
	return string(b)
}

func fcFlagBits(s string) uint32 {
	var f uint32
	for _, n := range strings.Split(s, ",") {
		switch n {
		case "rewritten":
			f |= 0x01
		case "chmod_x":
			f |= 0x02
		case "writer_unknown":
			f |= 0x04
		case "exec_at_write":
			f |= 0x08
		case "multi_writer":
			f |= 0x10
		}
	}
	return f
}

func (p *Pipeline) fileChainHit(ev *model.Event) {
	id, ok := processIdentity(*ev)
	if !ok || ev.CGroupID == 0 {
		p.FileChain.Ctr.HitNoIdentity.Add(1)
		return
	}
	t := ev.Tags
	reader := filechain.GenKey{BootID: id.BootID, PID: id.PID, Start: id.StartBootNS}
	h := filechain.HitObs{Key: filechain.Key{Dev: uint32(tagU64(t, "fc_dev")), Ino: tagU64(t, "fc_ino")},
		Gen: uint32(tagU64(t, "fc_gen")), Op: t["fc_op"], Reader: reader, Path: t["path"], Flags: fcFlagBits(t["fc_flags"]),
		FirstNS: tagU64(t, "fc_first_write_ns"), LastNS: tagU64(t, "fc_last_write_ns"), NowNS: tagU64(t, "fc_now_ns"),
		WriterGen: filechain.GenKey{BootID: id.BootID, PID: uint32(tagU64(t, "fc_writer_pid")), Start: tagU64(t, "fc_writer_start")},
		ChmodGen:  filechain.GenKey{BootID: id.BootID, PID: uint32(tagU64(t, "fc_chmod_pid")), Start: tagU64(t, "fc_chmod_start")}}
	if h.Op == "read_open" && p.ProcTree != nil {
		// An inherited image (an un-exec'd fork child) is still the code that runs.
		h.ReaderExe = p.ProcTree.ExecImageOfProcess(id).Image
		h.ReaderNS = id.PIDNamespaceID
	}
	res := p.FileChain.ObserveHit(h)
	if res.Taint != nil && res.Created {
		p.fileChainMerge(ev, reader, res.Taint, true)
	}
}

// fileChainFullStamp: the full dropped_* chain is stamped only on the events
// that ARE the chain (the exec/fork record, the hit itself); every later event of
// the generation or its descendants carries a compact, bounded subset.
func fileChainFullStamp(ev *model.Event) bool {
	switch ev.Sensor {
	case "ebpf.proc":
		return ev.Tags["kind"] == "proc_spawn"
	case "ebpf.fork":
		return true
	case "ebpf.filechain":
		return ev.Tags["kind"] == "file_taint_hit"
	}
	return false
}

// fileChainLinkEvent: the events that ARE the exec/hit (the exec record and the
// hit itself), as opposed to later events of the generation.
func fileChainLinkEvent(ev *model.Event) bool {
	switch ev.Sensor {
	case "ebpf.proc":
		return ev.Tags["kind"] == "proc_spawn"
	case "ebpf.filechain":
		return ev.Tags["kind"] == "file_taint_hit"
	}
	return false
}

// fileChainStamp writes the generation's taint as read-only dropped_* tags.
func (p *Pipeline) fileChainStamp(ev *model.Event) {
	if ev.PID == 0 || !p.FileChain.HasTaints() {
		return
	}
	gen, ok := genOfEvent(ev)
	if !ok {
		return
	}
	t := p.FileChain.TaintOf(gen)
	if t == nil {
		return
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	tg := ev.Tags
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	// compact subset (every event of a dropped generation)
	tg["dropped_by_pid"] = u(uint64(t.WriterGen.PID))
	tg["dropped_by_start"] = u(t.WriterGen.Start)
	tg["dropped_hop"] = strconv.Itoa(t.Hop)
	tg["dropped_inherited"] = strconv.FormatBool(t.Inherited)
	// P2b-H review: the op rides on EVERY event so chainkey can refuse to link a
	// read-open taint, and a registered request worker is marked so it is never
	// re-keyed. dropped_link_event marks the exec/hit event that IS the link.
	tg["dropped_op"] = t.Op
	if id, ok := processIdentity(*ev); ok && p.Requests != nil && p.Requests.IsWorker(id) {
		tg["dropped_worker"] = "true"
	}
	if !t.Inherited && fileChainLinkEvent(ev) {
		tg["dropped_link_event"] = "true"
	}
	if t.Writer != nil {
		tg["dropped_origin_root_id"] = u(t.Origin.RootID)
		// P2b-H: the keys chainkey needs on EVERY event of a dropped generation
		// (not only the exec record), so the executor's later connect/write
		// still scores on the writer's chain. Only a FULL (kernel-verified
		// writer) resolution is ever linked by consumers.
		tg["dropped_resolution"] = t.Resolution
		if t.Writer.ChainID != "" {
			tg["dropped_by_chain_id"] = t.Writer.ChainID
		}
		if t.Hop >= 2 && t.Origin.ChainID != "" {
			tg["dropped_origin_chain_id"] = t.Origin.ChainID
		}
		for _, k := range []string{"request_id", "root_type", "ingress_ip"} {
			if v := t.Writer.Ctx[k]; v != "" {
				tg["dropped_by_"+k] = v
			}
		}
		if t.Hop >= 2 && t.Origin.RequestID != "" {
			tg["dropped_origin_request_id"] = t.Origin.RequestID
		}
		if t.Benign {
			tg["dropped_benign_writer"] = "true"
		}
		if t.Writer.BenignClaimed && !t.Benign {
			tg["dropped_benign_claimed_unverified"] = "true"
		}
	}
	if t.Capped {
		tg["dropped_hop_capped"] = "true"
	}
	if !fileChainFullStamp(ev) {
		return
	}
	tg["dropped_op"] = t.Op
	tg["dropped_resolution"] = t.Resolution
	tg["dropped_age_s"] = strconv.FormatInt(t.AgeSeconds, 10)
	if t.Path != "" {
		tg["dropped_path"] = t.Path
	}
	if t.SelfExec {
		tg["dropped_self_exec"] = "true"
	}
	if f := fcFlagNamesBits(t.Flags); f != "" {
		tg["dropped_flags"] = f
	}
	if t.Chmod != nil {
		tg["dropped_chmod_by_pid"] = u(uint64(t.Chmod.PID))
		tg["dropped_chmod_by_start"] = u(t.Chmod.Start)
		tg["dropped_chmod_by_exe"] = t.Chmod.Exe
		// The chmod-er's own context at chmod time (writer-side context of the
		// chmod-er): an exploited worker that chmods a file it did not write.
		if t.Chmod.RootID != 0 {
			tg["dropped_chmod_by_root_id"] = u(t.Chmod.RootID)
		}
		if t.Chmod.RequestID != "" {
			tg["dropped_chmod_by_request_id"] = t.Chmod.RequestID
		}
		if t.Chmod.NetActive {
			tg["dropped_chmod_by_net"] = "true"
		}
		if t.Chmod.Origin != nil && t.Chmod.TaintHop > 0 {
			tg["dropped_chmod_by_tainted"] = "true"
			tg["dropped_chmod_by_origin_root_id"] = u(t.Chmod.Origin.RootID)
			if t.Chmod.Origin.RequestID != "" {
				tg["dropped_chmod_by_origin_request_id"] = t.Chmod.Origin.RequestID
			}
		}
	} else if t.ChmodGen.PID != 0 {
		tg["dropped_chmod_by_pid"] = u(uint64(t.ChmodGen.PID))
		tg["dropped_chmod_by_start"] = u(t.ChmodGen.Start)
	}
	if w := t.Writer; w != nil {
		tg["dropped_by_exe"] = w.Exe
		tg["dropped_by_comm"] = sanitizeComm(w.Comm)
		tg["dropped_by_root_id"] = u(w.RootID)
		if w.ChainID != "" {
			tg["dropped_by_chain_id"] = w.ChainID
		}
		for _, k := range []string{"request_id", "request_route_norm", "ingress_ip", "ingress_port", "ingress_conn_id", "root_type"} {
			if v := w.Ctx[k]; v != "" {
				tg["dropped_by_"+k] = v
			}
		}
		tg["dropped_writer_net"] = strconv.FormatBool(w.NetActive)
		if w.NetPeer != "" {
			tg["dropped_writer_net_peer"] = w.NetPeer
		}
		if w.Benign {
			tg["dropped_writer_class"] = w.BenignClass
		}
		if t.Hop >= 2 {
			tg["dropped_origin_pid"] = u(uint64(t.Origin.PID))
			tg["dropped_origin_start"] = u(t.Origin.Start)
			tg["dropped_origin_exe"] = t.Origin.Exe
			if t.Origin.RequestID != "" {
				tg["dropped_origin_request_id"] = t.Origin.RequestID
			}
			tg["dropped_origin_net"] = strconv.FormatBool(t.Origin.NetActive)
			if t.Origin.NetPeer != "" {
				tg["dropped_origin_net_peer"] = t.Origin.NetPeer
			}
			if t.Origin.Benign {
				tg["dropped_origin_benign"] = "true"
			}
		}
	}
}

func fcFlagNamesBits(f uint32) string {
	var out []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{0x01, "rewritten"}, {0x02, "chmod_x"}, {0x04, "writer_unknown"}, {0x08, "exec_at_write"}, {0x10, "multi_writer"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return strings.Join(out, ",")
}

// FileChainLoss are the loss counters that sit beside the file-chain numbers.
type FileChainLoss struct {
	DropKernel       uint64 `json:"drop_kernel_reserve"`
	DropRingbuf      uint64 `json:"drop_ringbuf"`
	DropConsumerFull uint64 `json:"drop_consumer_full"`
	DropDecode       uint64 `json:"drop_decode"`
}

// FileChainStats is the report served as "filechain.stats".
type FileChainStats struct {
	Enabled bool   `json:"enabled"`
	Active  bool   `json:"active"`
	Reason  string `json:"reason,omitempty"`
	// Degraded: some fentry hook is not attached (DegradedReason names the
	// blind spots); Active stays true only while the OPEN hook is attached.
	Degraded       bool   `json:"degraded"`
	DegradedReason string `json:"degraded_reason,omitempty"`
	MaxAgeSeconds  int64  `json:"max_age_seconds"`
	filechain.Stats
	Kernel *sensors.FileChainHealth `json:"kernel,omitempty"`
	Loss   FileChainLoss            `json:"loss"`
	// ExecOfWrittenUntainted is the guard (must be 0 apart from loss).
	Guard FileChainGuard `json:"guard"`
	// Coverage is what the guard is NOT: the named gaps and the "missed" metric
	// whose denominator is the guard's neighbour.
	Coverage    FileChainCoverage `json:"coverage"`
	Definitions []string          `json:"definitions"`
}

// FileChainCoverage surfaces the coverage gaps explicitly. The guard proves "no
// hit lost for entries still held"; this proves how much of the exec traffic
// under the class directories was never in the map at all.
type FileChainCoverage struct {
	// ExecsOfExecBitFilesNotInMap: execs of a file under a configured class
	// directory (so, an exec-bit file in droppable land) whose inode was in
	// NEITHER kernel map at exec time: written before start, evicted, entry
	// expired, insert dropped by a writer flood. Execs outside the class
	// directories are not counted (every system binary would be).
	ExecsOfExecBitFilesNotInMap uint64  `json:"execs_of_exec_bit_files_not_in_map"`
	MissedRatio                 float64 `json:"missed_ratio"`
	MissedRatioDefined          bool    `json:"missed_ratio_defined"`
	PlainLRUEvictionsEstimate   uint64  `json:"plain_lru_evictions_estimate"`
	ProtectedFull               uint64  `json:"protected_full"`
	ProtectedBudgetRefused      uint64  `json:"protected_writer_budget_refused"`
	InsertsDroppedWriterFlood   uint64  `json:"inserts_dropped_writer_flood"`
	ReadHitsPrefiltered         uint64  `json:"read_hits_prefiltered"`
	ScriptExecHits              uint64  `json:"script_exec_hits"`
	BenignClaimedUnverified     uint64  `json:"benign_claimed_unverified"`
	BenignVerified              uint64  `json:"benign_writer_verified"`
	// Gaps lists the gap classes that are non-zero or structural, with numbers.
	Gaps []string `json:"gaps"`
}

// FileChainGuard is the acceptance number: "0 untainted execs of files written
// by a tracked process within the last N hours".
type FileChainGuard struct {
	ExecsOfWritten       uint64  `json:"execs_of_written_files"`
	Tainted              uint64  `json:"execs_of_written_files_tainted"`
	ExecOfWrittenUntaint uint64  `json:"exec_of_written_but_untainted"`
	UntaintedRatio       float64 `json:"untainted_ratio"`
	RatioDefined         bool    `json:"untainted_ratio_defined"`
	// LossBeside is the sum of the in-kernel and userspace loss counters that
	// could explain a nonzero untainted count.
	LossBeside uint64 `json:"loss_beside"`
}

// FileChainStats builds the report.
func (p *Pipeline) FileChainStats() FileChainStats {
	var out FileChainStats
	if p.FileChain == nil {
		out.Reason = "file chain tracker disabled (sensors.filechain.enabled=false or object lacks the hooks)"
		return out
	}
	out.Enabled = true
	out.Stats = p.FileChain.Stats()
	out.MaxAgeSeconds = int64(p.FileChain.Config().MaxAge.Seconds())
	if p.FileChainKernel != nil {
		out.Kernel, out.Loss = p.FileChainKernel()
	}
	out.Active = out.Kernel != nil && out.Kernel.Armed
	if !out.Active {
		out.Reason = "kernel tracker not armed (fentry/security_file_open not attached: needs kernel BTF; see kernel.hooks)"
	}
	if out.Kernel != nil && out.Kernel.Degraded {
		out.Degraded = true
		out.DegradedReason = out.Kernel.DegradedReason
	}
	g := &out.Guard
	g.ExecsOfWritten = out.Counters["execs_of_written_files"]
	g.Tainted = out.Counters["execs_of_written_files_tainted"]
	g.ExecOfWrittenUntaint = out.Counters["exec_of_written_but_untainted"]
	if g.ExecsOfWritten > 0 {
		g.UntaintedRatio = float64(g.ExecOfWrittenUntaint) / float64(g.ExecsOfWritten)
		g.RatioDefined = true
	}
	g.LossBeside = out.Loss.DropKernel + out.Loss.DropRingbuf + out.Loss.DropConsumerFull + out.Loss.DropDecode
	if k := out.Kernel; k != nil {
		g.LossBeside += k.Counters["write_events_ratelimited"] + k.Counters["hit_event_reserve_failed"] + k.Counters["write_event_reserve_failed"] + k.Counters["map_errors"]
	}
	out.Coverage = fileChainCoverage(out)
	out.Definitions = fileChainDefinitions
	return out
}

func fileChainCoverage(out FileChainStats) FileChainCoverage {
	var c FileChainCoverage
	k := out.Kernel
	if k != nil {
		c.ExecsOfExecBitFilesNotInMap = k.Counters["execs_of_exec_bit_files_not_in_map"]
		c.PlainLRUEvictionsEstimate = k.PlainEvictionsEstimate
		c.ProtectedFull = k.Counters["protected_full"]
		c.ProtectedBudgetRefused = k.Counters["protected_writer_budget_refused"]
		c.InsertsDroppedWriterFlood = k.Counters["inserts_dropped_writer_flood"]
		c.ReadHitsPrefiltered = k.Counters["read_hits_prefiltered"]
	}
	c.ScriptExecHits = out.Counters["script_exec_hits"]
	c.BenignClaimedUnverified = out.Counters["benign_claimed_unverified"]
	c.BenignVerified = out.Counters["benign_writer_verified"]
	if den := c.ExecsOfExecBitFilesNotInMap + out.Guard.ExecsOfWritten; den > 0 {
		c.MissedRatio = float64(c.ExecsOfExecBitFilesNotInMap) / float64(den)
		c.MissedRatioDefined = true
	}
	c.Gaps = append(c.Gaps, "pre-start: files written before xhelix started are not tracked (counted only when executed: execs_of_exec_bit_files_not_in_map)")
	c.Gaps = append(c.Gaps, "out-of-class: a non-executable file written outside the class directories and never chmod+x'ed is not tracked")
	if c.PlainLRUEvictionsEstimate > 0 {
		c.Gaps = append(c.Gaps, "evicted: "+strconv.FormatUint(c.PlainLRUEvictionsEstimate, 10)+" plain (non-exec-bit) entries were evicted from the kernel LRU (estimate)")
	}
	if c.InsertsDroppedWriterFlood > 0 || c.ProtectedFull > 0 || c.ProtectedBudgetRefused > 0 {
		c.Gaps = append(c.Gaps, "flood: "+strconv.FormatUint(c.InsertsDroppedWriterFlood, 10)+" inserts dropped for writers over budget, "+
			strconv.FormatUint(c.ProtectedFull, 10)+" refused by a full protected map")
	}
	c.Gaps = append(c.Gaps, "script-execs: "+strconv.FormatUint(c.ScriptExecHits, 10)+" dropped-script execs seen via their exec-open hit, outside the guard denominator")
	if c.BenignClaimedUnverified > 0 {
		c.Gaps = append(c.Gaps, "benign-claimed-unverified: "+strconv.FormatUint(c.BenignClaimedUnverified, 10)+" writers looked like a package manager/compiler but failed the canonical-path check (fully tracked, NOT counted as benign)")
	}
	return c
}

var fileChainDefinitions = []string{
	"GUARD SCOPE: execs_of_written_files / exec_of_written_but_untainted prove only that no hit event was lost for entries the kernel STILL HELD at exec time. They are NOT a coverage figure: see coverage.* for what was never in the map.",
	"execs_of_written_files: execs whose image inode was in a kernel written map (valid generation, younger than max_age) at exec time.",
	"exec_of_written_but_untainted: such an exec for which no hit/taint was resolved. Expected 0; a nonzero value is a lost hit event (see loss_beside), a decode failure or a bug.",
	"coverage.execs_of_exec_bit_files_not_in_map: execs of files under a class directory that were in NEITHER map (written before start, evicted, expired, insert dropped by the per-writer flood budget). missed_ratio = not_in_map / (not_in_map + execs_of_written_files). Execs outside the class directories are not counted.",
	"NOT SEEN (excluded from the guard): files written before xhelix started; files outside the configured classes with no exec bit and never chmod+x'ed; plain entries evicted from the 65536-entry LRU (exec-bit and chmod+x entries live in a separate 16384-entry protected map that class churn cannot evict); inserts dropped for a writer over its per-minute budget (a write_flood alert names it); files written in a container's own mount namespace unless that path matches a class glob; hits lost to ring-buffer pressure (counted in loss).",
	"script execs: the executed image is the interpreter, so a dropped SCRIPT is covered by its exec-open hit (script_exec_hits), which the kernel written_hit flag cannot see; they are not in the guard denominator.",
	"read hits: emitted by the kernel only for readers whose exe inode is a canonical interpreter/copier (read_hits_prefiltered counts the rest); a custom static reader not in sensors.filechain.reader_exes breaks read-based chains, exec-based chains are unaffected. `cat x | sh` is not followed.",
	"writer_unresolved: a hit whose writer snapshot is missing/stale (file_write event rate-limited or lost): reported generation_only, tags only, nothing merged.",
	"benign writers: only a canonical, root-owned exec image (or a proven creator ancestor with one) in the daemon's PID namespace is benign. benign_claimed_unverified counts lookalikes that failed the check; they are tracked in full. Interpreter-run tools (pip, npm, ansible, `python3 -m pip`) cannot be recognised by image and stay weak_signal false-positive sources, as do git checkout, curl|sh installers and configuration management.",
	"merge policy: a hit merges the writer's causal set only on exec/mmap-exec into a process with no root of its own and not a registered request worker (merge_skipped_has_root / _worker / _read count the rest); the writer chain still rides as dropped_* tags.",
}
