package pipeline

import (
	"context"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/fastcgi"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/requestscope"
	"github.com/xhelix/xhelix/sensors"
)

// Per-request chains (roadmap P2b-E). See pkg/requestscope for the lifetime
// contract. The pipeline side: mint one root per request, attach it to the
// worker by KERNEL identity with REPLACE semantics, keep a spawn-time snapshot
// on children, classify effect events and expose counters.

// defaultFCGIPorts is the port set used when none is configured; it MUST match
// config.DefaultFCGIPorts (the kernel gate is armed from the same set).
var defaultFCGIPorts = []uint16{9000, 9001, 9002, 9003}

// FCGIPortSet returns the effective FastCGI port set (configured or default).
func (p *Pipeline) FCGIPortSet() []uint16 {
	if len(p.FCGIPorts) > 0 {
		return p.FCGIPorts
	}
	return defaultFCGIPorts
}

// isFCGIPort reports whether the decimal port string is in the shared set.
func (p *Pipeline) isFCGIPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return false
	}
	for _, q := range p.FCGIPortSet() {
		if uint64(q) == n {
			return true
		}
	}
	return false
}

// requestWorkerRef returns the kernel-observed worker generation of ev.
func requestWorkerRef(ev model.Event) (requestscope.WorkerRef, bool) {
	id, ok := processIdentity(ev)
	if !ok || ev.CGroupID == 0 {
		return requestscope.WorkerRef{}, false
	}
	return requestscope.WorkerRef{ID: id, CGroupID: ev.CGroupID}, true
}

// isRequestRootID reports whether id is a per-request root (tracker-minted, or a
// "f"-prefixed app-tier web anchor recorded in the origin store).
func (p *Pipeline) isRequestRootID(id lineage.LineageID) bool {
	if id == 0 {
		return false
	}
	if p.Requests != nil && p.Requests.IsRequestRoot(id) {
		return true
	}
	if p.Origins != nil {
		if o, ok := p.Origins.Get(id); ok && o.Type == lineage.RootWeb && strings.HasPrefix(o.HTTPRequestID, "f") {
			return true
		}
	}
	return false
}

// requestRootDroppable says which already-held roots a request root may
// replace: a previous request root, or the inherited launcher scope (systemd
// unit / container / vhost web root). Anything else (ssh/sudo/pam/cron/unknown)
// is a conflict and is left untouched: a wrong root is worse than none.
func (p *Pipeline) requestRootDroppable(id lineage.LineageID) bool {
	if p.isRequestRootID(id) {
		return true
	}
	if p.Origins == nil {
		return false
	}
	o, ok := p.Origins.Get(id)
	if !ok {
		return false
	}
	switch o.Type {
	case lineage.RootSystemd, lineage.RootContainer, lineage.RootWeb:
		return true
	}
	return false
}

// observeRequestScope is the per-request entry point, called where the legacy
// attributeFcgiRoot ran. Without a tracker it falls back to that legacy path.
func (p *Pipeline) observeRequestScope(ctx context.Context, ev *model.Event) {
	if ev.Tags != nil {
		scrubHopTags(ev.Tags) // ingress/client tags are stamped from kernel-joined records only
	}
	p.hopNet(ev)
	if p.Requests == nil {
		p.attributeFcgiRoot(ctx, ev)
		return
	}
	if ev.Tags == nil || ev.PID == 0 {
		return
	}
	switch ev.Tags["kind"] {
	case "fcgi_ctl":
		p.requestCtl(ev)
	case "fcgi_request":
		if p.Hops != nil && ev.Tags["fcgi_transport"] == "unix" {
			ino, _ := strconv.ParseUint(ev.Tags["fcgi_ino"], 10, 64)
			p.Hops.NoteUnixSeen(ino, true)
		}
		p.requestParams(ctx, ev)
	case "fcgi_client":
		p.hopClient(ev)
	case "net_close":
		if ev.Sensor == "ebpf.net" && p.isFCGIPort(ev.Tags["src_port"]) {
			if ref, ok := requestWorkerRef(*ev); ok {
				p.Requests.OnClose(ref)
			}
		}
	case "ssl_read":
		p.uniquifyNginxRequestID(ev)
	default:
		p.classifyRequestEffect(ev)
	}
}

func (p *Pipeline) requestCtl(ev *model.Event) {
	ref, ok := requestWorkerRef(*ev)
	if !ok {
		p.Requests.NoteAttachNoNode()
		return
	}
	reqID, _ := strconv.ParseUint(ev.Tags["fcgi_request_id"], 10, 16)
	switch ev.Tags["fcgi_ctl"] {
	case "begin":
		d := p.Requests.OnBegin(ref, ev.TID, uint16(reqID))
		switch {
		case d.Ambiguous:
			// Non-serial worker or an ambiguity interval: nothing may be
			// attributed. Drop the current root.
			p.ProcTree.DetachRequestRoot(ref.ID, ref.CGroupID, p.isRequestRootID)
			p.Requests.ClearCurrent(ref)
			ev.Tags["request_state"] = "ambiguous_overlap"
		case d.Detach:
			// A new request cycle opened after the previous one ended: its root
			// no longer applies (a lost PARAMS must never label request N+1 as the
			// tail of N). Children keep their spawn snapshot via the history.
			p.ProcTree.DetachRequestRoot(ref.ID, ref.CGroupID, p.isRequestRootID)
			ev.Tags["request_state"] = "begin"
		default:
			ev.Tags["request_state"] = "begin_suspect"
		}
	case "end":
		p.Requests.OnEnd(ref, ev.TID, uint16(reqID))
	}
}

// sanitizeRequestTags re-applies the ingest bounds to the identity tags of a
// PARAMS event (client-controlled): defence in depth for events whose decoder
// did not already sanitise them.
func sanitizeRequestTags(tags map[string]string) {
	set := func(k, v string) {
		if v == "" {
			delete(tags, k)
		} else {
			tags[k] = v
		}
	}
	if v, ok := tags["http_host"]; ok {
		set("http_host", fastcgi.SanitizeLabel(v, fastcgi.MaxHostLen))
	}
	if v, ok := tags["http_host_claimed"]; ok {
		set("http_host_claimed", fastcgi.SanitizeLabel(v, fastcgi.MaxHostLen))
	}
	if v, ok := tags["http_uri"]; ok {
		set("http_uri", fastcgi.SanitizePath(v, fastcgi.MaxPathLen))
	}
	if v, ok := tags["http_method"]; ok {
		set("http_method", fastcgi.SanitizeMethod(v))
	}
	if v, ok := tags["script_filename"]; ok {
		set("script_filename", fastcgi.SanitizeLabel(v, fastcgi.MaxScriptLen))
	}
}

func (p *Pipeline) requestParams(ctx context.Context, ev *model.Event) {
	ref, ok := requestWorkerRef(*ev)
	if !ok {
		// No kernel generation: never attach by bare pid (PID reuse).
		p.Requests.NoteAttachNoNode()
		return
	}
	sanitizeRequestTags(ev.Tags)
	if ev.Tags["params_truncated"] == "true" {
		p.Requests.NoteParamsTruncated()
	}
	hasHost := ev.Tags["http_host"] != ""
	hasIdent := hasHost || ev.Tags["http_uri"] != "" ||
		ev.Tags["http_method"] != "" || ev.Tags["script_filename"] != ""
	var startNS uint64
	if ev.KernelIdentity != nil {
		startNS = ev.KernelIdentity.EventBootNS
	}
	dec := p.Requests.OnParams(ref, ev.TID, hasIdent, hasHost, startNS)
	// Count EVERY php request (with its transport) before any early return, so
	// the hop ratios have an honest denominator: ambiguous overlaps, requests with
	// no host, no node and mint failures are all php requests. A PARAMS
	// continuation of a request already counted is not a new request.
	if p.Hops != nil && dec.Kind != requestscope.ParamsContinuation {
		p.Hops.NoteRequest(ev.Tags["fcgi_transport"] == "unix")
	}
	switch dec.Kind {
	case requestscope.ParamsContinuation:
		ev.Tags["request_state"] = "params_continuation"
		return
	case requestscope.ParamsAmbiguous:
		p.ProcTree.DetachRequestRoot(ref.ID, ref.CGroupID, p.isRequestRootID)
		p.Requests.ClearCurrent(ref)
		ev.Tags["request_state"] = "ambiguous_overlap"
		return
	}
	fail := func(note func(), state string) {
		note()
		// The previous request is over and this one has no root: the worker
		// must not keep serving N-1's root.
		p.ProcTree.DetachRequestRoot(ref.ID, ref.CGroupID, p.isRequestRootID)
		p.Requests.NoRoot(ref)
		ev.Tags["request_state"] = state
	}
	if !hasHost || p.SourceMinter == nil || p.WebRoots == nil {
		fail(p.Requests.NoteAttachNoHost, "no_host")
		return
	}
	rid := dec.RID
	ev.Tags["request_id"] = rid
	// P2b-F: a unix-socket request is joined to the nginx-accepted client
	// connection that caused it (kernel facts on both ends) BEFORE its root is
	// minted, so the root's anchor gets the ingress anchor as parent edge.
	join, ingressAnchor := p.hopJoinRequest(ctx, ev, ref)
	srcIP, srcPort := "", uint16(0)
	if join.Joined {
		srcIP, srcPort = join.Ingress.Addr.String(), join.Ingress.Port
	}
	root, minted := p.WebRoots.MintRequestWithParent(ctx, p.SourceMinter, *ev, rid, ingressAnchor, srcIP, srcPort)
	if !minted || root == 0 {
		fail(p.Requests.NoteAttachMintFailed, "mint_failed")
		return
	}
	res, prev := p.ProcTree.AttachRequestRoot(ref.ID, ref.CGroupID, root, p.requestRootDroppable)
	switch res {
	case proctree.RequestAttachNoNode:
		fail(p.Requests.NoteAttachNoNode, "no_node")
		return
	case proctree.RequestAttachConflict:
		fail(p.Requests.NoteAttachConflict, "conflict")
		return
	case proctree.RequestAttachReplaced:
		p.Requests.NoteAttachReplaced()
	}
	var unit lineage.LineageID
	if prev != 0 {
		if rec, ok := p.Requests.RootRecord(prev); ok {
			unit = rec.UnitRoot
		} else if p.Origins != nil {
			if o, ok := p.Origins.Get(prev); ok && (o.Type == lineage.RootSystemd || o.Type == lineage.RootContainer) {
				unit = prev
			}
		}
	}
	if unit == 0 {
		// A BEGIN detached the previous root, so prev is 0: the worker's unit
		// root is remembered by the tracker.
		unit = p.Requests.WorkerUnitRoot(ref.ID)
	}
	route := fastcgi.SanitizePath(ev.Tags["http_uri"], fastcgi.MaxRouteLen)
	p.Requests.Commit(ref, root, rid, route, ev.Tags["http_method"], startNS, unit)
	if _, set := p.ProcTree.SourceOfProcess(ref.ID, ref.CGroupID); set.Ambiguous() {
		p.Requests.NoteWorkerTainted(ref.ID)
	}
	ev.Tags["request_state"] = "attached"
	ev.Tags["request_root_id"] = strconv.FormatUint(uint64(root), 10)
	if join.Joined {
		in := requestscope.Ingress{Valid: true, IP: join.Ingress.Addr.String(), Port: join.Ingress.Port, ConnID: join.Ingress.ConnID, Anchor: ingressAnchor, WriterExe: join.Ingress.WriterExe}
		if p.Requests.SetIngress(root, in) {
			p.Hops.NoteJoinedAttached()
			stampIngress(ev.Tags, in)
		}
	}
	if unit != 0 {
		ev.Tags["request_unit_root_id"] = strconv.FormatUint(uint64(unit), 10)
	}
	p.stampHotLineage(ev.PID, root)
}

// requestSpawnFixup enforces the spawn-time snapshot for a child of a tracked
// worker: the child carries the request that was current when IT was created
// (by kernel start time), never the one the worker serves when the pipeline
// happens to process the record. Called right after ProcTree.OnSpawn.
func (p *Pipeline) requestSpawnFixup(ev model.Event) {
	if p.Requests == nil || p.ProcTree == nil || !p.Requests.AnyWorkers() {
		return
	}
	child, ok := processIdentity(ev)
	if !ok || ev.CGroupID == 0 {
		return
	}
	parent, _ := claimedParentFromEvent(ev, child)
	if !parent.Valid() || !p.Requests.IsWorker(parent) {
		return
	}
	cur, _ := p.sourceOfProcessEvent(ev)
	if cur == 0 || !p.isRequestRootID(cur) {
		return
	}
	want, found := p.Requests.RootAt(parent, child.StartBootNS)
	switch {
	case found && want == cur:
		return
	case found && want != 0:
		if res, _ := p.ProcTree.AttachRequestRoot(child, ev.CGroupID, want, p.isRequestRootID); res == proctree.RequestAttachSet ||
			res == proctree.RequestAttachReplaced || res == proctree.RequestAttachAlready {
			p.Requests.NoteSpawnFixup()
		}
	default:
		if p.ProcTree.DetachRequestRoot(child, ev.CGroupID, p.isRequestRootID) {
			p.Requests.NoteSpawnRootRemoved()
		}
	}
}

// effectClass maps an event to the effect classes counted by request.stats:
// exec, connect, file, dns. "" = not an effect.
func effectClass(ev *model.Event) string {
	switch ev.Sensor {
	case "ebpf.proc":
		if ev.Tags["kind"] == "proc_spawn" {
			return "exec"
		}
	case "ebpf.net":
		if ev.Tags["kind"] == "net_connect" {
			return "connect"
		}
	case "ebpf.file":
		if ev.Tags["kind"] == "file_open" {
			return "file"
		}
	case "ebpf.dns":
		if ev.Tags["kind"] == "dns_query" {
			return "dns"
		}
	}
	return ""
}

// classifyRequestEffect counts an effect event of a pool worker or one of its
// proven descendants and stamps request_scope/request_phase for it.
func (p *Pipeline) classifyRequestEffect(ev *model.Event) {
	if p.ProcTree == nil || effectClass(ev) == "" || !p.Requests.AnyWorkers() {
		return
	}
	id, ok := processIdentity(*ev)
	if !ok || ev.CGroupID == 0 {
		return
	}
	root, set := p.sourceOfProcessEvent(*ev)
	rec, isReq := requestscope.RootRec{}, false
	if root != 0 {
		rec, isReq = p.Requests.RootRecord(root)
	}
	state, _ := p.Requests.State(id)
	scope := "worker"
	if state == requestscope.WorkerUnknown {
		scope = "descendant"
		switch {
		case isReq:
			state, _ = p.Requests.State(rec.Worker)
		case p.Requests.HasWorkerIn(ev.CGroupID):
			for _, a := range p.ProcTree.ProvenAncestors(id, ev.CGroupID, 8) {
				if s, _ := p.Requests.State(a.Identity); s != requestscope.WorkerUnknown {
					state = s
					break
				}
			}
		}
		if !isReq && state == requestscope.WorkerUnknown {
			return // not in any worker's scope
		}
	}
	ev.Tags["request_scope"] = scope
	switch {
	case isReq && scope == "worker" && state == requestscope.WorkerAmbiguous:
		p.Requests.NoteEvent(requestscope.EventAmbiguous)
	case isReq:
		if rec.Ended && scope == "descendant" && p.Requests.OldTail(rec) {
			// A daemonized leftover of a request that ended long ago: it keeps
			// the root but is not a request effect and never counts as success.
			p.Requests.NoteEvent(requestscope.EventTailDescendantOld)
			ev.Tags["request_phase_hint"] = "tail_old"
		} else if rec.Ended {
			p.Requests.NoteEvent(requestscope.EventTail)
			ev.Tags["request_phase_hint"] = "tail"
		} else {
			p.Requests.NoteEvent(requestscope.EventWithRoot)
		}
		if set.Ambiguous() {
			p.Requests.NoteCausalAmbiguous()
		}
	case state == requestscope.WorkerAmbiguous:
		p.Requests.NoteEvent(requestscope.EventAmbiguous)
	case state == requestscope.WorkerNoRequest:
		p.Requests.NoteEvent(requestscope.EventUnattributed)
	default:
		p.Requests.NoteEvent(requestscope.EventUnrooted)
	}
}

// uniquifyNginxRequestID makes the nginx-tier request id unique: the decoder's
// hash of (pid, host, request line) is identical for two identical requests on
// one worker. A per-worker-generation sequence is appended. The id still names
// only THIS ssl_read event (nginx workers are event-driven, not serial, so no
// process-level binding is made at this tier; see P2b-F).
func (p *Pipeline) uniquifyNginxRequestID(ev *model.Event) {
	rid := ev.Tags["request_id"]
	if !strings.HasPrefix(rid, "n") || strings.Contains(rid, ".") {
		return
	}
	id, _ := processIdentity(*ev)
	if id.PID == 0 {
		id.PID = ev.PID
	}
	ev.Tags["request_id"] = requestscope.UniqueRID(rid+"-", id, p.Requests.NextSeq(id))
	p.Requests.NoteNginxID()
}

// RequestStats is the report served as "request.stats".
type RequestStats struct {
	Enabled bool `json:"enabled"`
	// Active is false (with Reason) when no FastCGI BEGIN/PARAMS marker was ever
	// observed: a zero is never silent. Php-fpm on a unix socket (the Ubuntu
	// default) is not covered until P2b-F.
	Active bool   `json:"active"`
	Reason string `json:"reason,omitempty"`
	// Ports is the FastCGI TCP port set the capture is armed for (config
	// sensors.fcgi.ports; the kernel gate and the pipeline share it).
	Ports []uint16 `json:"fcgi_ports"`
	requestscope.Stats
	// RequestRootRatio = (with_request_root + request_tail) / worker_events_total:
	// of effect events of pool workers and their proven descendants, the share
	// that carry a request root (an old-tail descendant never counts). Includes
	// events before a worker's first request.
	RequestRootRatio    float64 `json:"request_root_ratio"`
	RequestRootRatioDef bool    `json:"request_root_ratio_defined"`
	// RequestRootRatioExclPre excludes events of workers that have served no
	// request yet (they cannot carry one).
	RequestRootRatioExclPre    float64 `json:"request_root_ratio_excl_pre_request"`
	RequestRootRatioExclPreDef bool    `json:"request_root_ratio_excl_pre_request_defined"`
	// RequestRootRatioActive = with_request_root / (worker_events_total -
	// unattributed_worker_events): only effects that happened while the request
	// was ACTIVE (response not yet complete). The honest per-request number; the
	// tail share is reported beside it, not folded into it.
	RequestRootRatioActive    float64 `json:"request_root_ratio_active"`
	RequestRootRatioActiveDef bool    `json:"request_root_ratio_active_defined"`
	// RequestTailShare = request_tail / the same denominator (post-response
	// effects of the worker and of recently-ended requests' descendants).
	RequestTailShare float64 `json:"request_tail_share"`
	// Kernel is the kernel FastCGI framing state (nil without an eBPF sensor):
	// content_skip / begin_lookalike_skipped / desync / end_refused / ...
	Kernel *sensors.FCGIHealth `json:"kernel,omitempty"`
	// Loss is the telemetry loss beside the ratios (a lost marker/effect record
	// is invisible to them).
	Loss proctree.LossCounters `json:"loss"`
}

// RequestStats returns the per-request chain counters.
func (p *Pipeline) RequestStats() RequestStats {
	var out RequestStats
	out.Ports = append([]uint16(nil), p.FCGIPortSet()...)
	if p.RequestKernel != nil {
		out.Kernel = p.RequestKernel()
	}
	if p.Requests != nil {
		out.Enabled = true
		out.Stats = p.Requests.Stats()
		if t := out.WorkerEventsTotal; t > 0 {
			out.RequestRootRatio = float64(out.WithRequestRoot+out.RequestTail) / float64(t)
			out.RequestRootRatioDef = true
			if d := t - out.UnattributedWorkerEvents; d > 0 {
				out.RequestRootRatioExclPre = float64(out.WithRequestRoot+out.RequestTail) / float64(d)
				out.RequestRootRatioExclPreDef = true
				out.RequestRootRatioActive = float64(out.WithRequestRoot) / float64(d)
				out.RequestRootRatioActiveDef = true
				out.RequestTailShare = float64(out.RequestTail) / float64(d)
			}
		}
		out.Active = out.Begins > 0 || out.RequestsSeen > 0 || out.WorkersTracked > 0
		if !out.Active {
			out.Reason = "no FastCGI BEGIN/PARAMS marker observed on the configured TCP ports or unix listeners; " +
				"for a unix-socket pool check `xhelixctl hop stats` (unix_capture bound/seen_traffic), " +
				"so a zero here does not mean there were no requests"
		}
	} else {
		out.Reason = "request tracker disabled"
	}
	if p.ProcTree != nil {
		out.Loss = p.ProcTree.Stats().Loss
	}
	return out
}
