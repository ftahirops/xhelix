package pipeline

import (
	"context"
	"net/netip"
	"strconv"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/hopjoin"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/requestscope"
	"github.com/xhelix/xhelix/pkg/workflowchain"
	"github.com/xhelix/xhelix/sensors"
)

// P2b-F cross-process hops. See pkg/hopjoin for the join rules and
// docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md §8.9 for the abuse
// analysis. This file is the pipeline side: feeding the accept ledger and the
// client captures, joining a worker's PARAMS to its edge connection, stamping
// read-only ingress context, and the DB hop.

// dbServerPorts are the DB listener ports the DB hop recognises on the server
// side (the same set the kernel db_query capture watches on the client side).
var dbServerPorts = map[string]bool{"3306": true, "5432": true, "6379": true}

// ingress tags are READ-ONLY context stamped from the request record only;
// anything an event arrived with under these names is discarded.
var ingressTagKeys = []string{"ingress_ip", "ingress_port", "ingress_conn_id", "ingress_join",
	"ingress_writer_exe", "ingress_conn_level",
	"client_request_id", "client_chain_id", "client_pid", "client_root_id", "client_request_basis",
	"client_request_phase", "client_ingress_ip", "client_ingress_port", "client_ingress_conn_id",
	"hop_join", "hop_join_refusal", "db_hop_refusal"}

var ingressTagSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(ingressTagKeys))
	for _, k := range ingressTagKeys {
		m[k] = struct{}{}
	}
	return m
}()

// scrubHopTags removes every read-only hop tag an event arrived with. It walks
// the event's own (small) tag map against the fixed key set, so an event that
// carries none costs len(tags) lookups and zero deletes.
func scrubHopTags(tags map[string]string) {
	for k := range tags {
		if _, bad := ingressTagSet[k]; bad {
			delete(tags, k)
		}
	}
}

// sanitizeExe makes a kernel-observed exe path safe to stamp as a tag value:
// printable path characters only, bounded.
func sanitizeExe(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '/', c == '.', c == '_', c == '-', c == '+':
		default:
			b[i] = '?'
		}
	}
	return string(b)
}

func eventBootNS(ev *model.Event) uint64 {
	if ev.KernelIdentity != nil {
		return ev.KernelIdentity.EventBootNS
	}
	return 0
}

// hopNet feeds the accept ledger from kernel accept/close records of TCP flows.
func (p *Pipeline) hopNet(ev *model.Event) {
	if p.Hops == nil || ev.Sensor != "ebpf.net" {
		return
	}
	kind := ev.Tags["kind"]
	if kind != "net_accept" && kind != "net_close" {
		return
	}
	proc, ok := processIdentity(*ev)
	if !ok {
		return
	}
	tup := flowTuple(*ev, connstate.ProtoTCP)
	if tup.Proto != connstate.ProtoTCP || !tup.DstAddr.IsValid() || tup.DstPort == 0 || tup.SrcPort == 0 {
		return
	}
	peer := tup.DstAddr.Unmap()
	switch kind {
	case "net_accept":
		p.Hops.OnAccept(hopjoin.Accept{Proc: proc, PeerAddr: peer, PeerPort: tup.DstPort, LocalPort: tup.SrcPort, BootNS: eventBootNS(ev)})
	case "net_close":
		p.Hops.OnClose(proc, peer, tup.DstPort, tup.SrcPort, eventBootNS(ev))
	}
}

func parseHex(s string) uint64 {
	n, _ := strconv.ParseUint(s, 16, 64)
	return n
}

// captureFromEvent builds a hopjoin.Capture from a decoded fcgi_unix event.
func captureFromEvent(ev *model.Event, proc proctree.ProcessIdentity) hopjoin.Capture {
	c := hopjoin.Capture{
		Proc: proc, Sk: parseHex(ev.Tags["fcgi_sk"]), Peer: parseHex(ev.Tags["fcgi_peer"]),
		Hash: ev.Tags["fcgi_params_hash"], BootNS: eventBootNS(ev),
	}
	c.Ino, _ = strconv.ParseUint(ev.Tags["fcgi_ino"], 10, 64)
	if n, err := strconv.ParseUint(ev.Tags["fcgi_dev"], 10, 32); err == nil {
		c.Dev = uint32(n)
	}
	if n, err := strconv.ParseUint(ev.Tags["fcgi_clen"], 10, 32); err == nil {
		c.Clen = uint32(n)
	}
	if a, err := netip.ParseAddr(ev.Tags["fcgi_remote_addr"]); err == nil {
		c.RemoteAddr = a.Unmap()
	}
	if n, err := strconv.ParseUint(ev.Tags["fcgi_remote_port"], 10, 16); err == nil {
		c.RemotePort = uint16(n)
	}
	if n, err := strconv.ParseUint(ev.Tags["fcgi_server_port"], 10, 16); err == nil {
		c.ServerPort = uint16(n)
	}
	return c
}

// hopClient records a client-side (nginx write) capture.
func (p *Pipeline) hopClient(ev *model.Event) {
	if p.Hops == nil {
		return
	}
	ino, _ := strconv.ParseUint(ev.Tags["fcgi_ino"], 10, 64)
	p.Hops.NoteUnixSeen(ino, false)
	proc, ok := processIdentity(*ev)
	if !ok {
		return
	}
	c := captureFromEvent(ev, proc)
	// The writer's kernel-observed canonical exe (exec record; a fork-only web
	// server worker inherits its parent's). Never comm/basename, never anything
	// the event itself claims.
	if p.ProcTree != nil {
		if info := p.ProcTree.ExecImageOfProcess(proc); info.Image != "" {
			c.WriterExe, c.WriterUID = info.Image, info.UID
		}
	}
	p.Hops.OnClient(c)
}

// hopJoinRequest joins a worker's unix PARAMS capture to its edge connection
// and, on success, returns the ingress parent anchor (0 if minting failed or
// the join was refused) and the decision. It also stamps the PARAMS event.
func (p *Pipeline) hopJoinRequest(ctx context.Context, ev *model.Event, ref requestscope.WorkerRef) (hopjoin.Decision, lineage.LineageID) {
	if p.Hops == nil {
		return hopjoin.Decision{}, 0
	}
	// The request itself was already counted (with its transport) at the top of
	// requestParams; only unix requests can be joined.
	if ev.Tags["fcgi_transport"] != "unix" {
		return hopjoin.Decision{}, 0
	}
	dec := p.Hops.JoinServer(captureFromEvent(ev, ref.ID))
	if !dec.Joined {
		ev.Tags["hop_join"] = "refused"
		ev.Tags["hop_join_refusal"] = string(dec.Refusal)
		return dec, 0
	}
	return dec, p.mintIngressAnchor(ctx, ev, dec.Ingress)
}

// mintIngressAnchor mints (once per edge connection) the source anchor of an
// nginx-accepted client connection; the request anchor's parent edge.
func (p *Pipeline) mintIngressAnchor(ctx context.Context, ev *model.Event, in hopjoin.Ingress) lineage.LineageID {
	if id, ok := p.Hops.IngressAnchor(in.ConnID); ok {
		return lineage.LineageID(id)
	}
	if p.SourceMinter == nil || p.WebRoots == nil {
		return 0
	}
	host := ev.Tags["http_host"]
	if host == "" {
		return 0
	}
	iev := model.Event{PID: ev.PID, Tags: map[string]string{"http_host": host}}
	id, minted := p.WebRoots.MintRequestWithParent(ctx, p.SourceMinter, iev, in.ConnID, 0, in.Addr.String(), in.Port)
	if id == 0 {
		return 0
	}
	_ = minted
	p.Hops.PutIngressAnchor(in.ConnID, uint64(id))
	return id
}

// stampIngress stamps the read-only ingress context of a joined request.
//
// ingress_conn_level=true: the anchor identifies the CONNECTION (its first
// request's host seeds the anchor), not the request. Under HTTP/2 or keep-alive
// several requests, possibly for different vhosts, share one edge connection and
// therefore one ingress anchor. ingress_writer_exe names the web-server exe the
// join accepted as the FastCGI client.
func stampIngress(tags map[string]string, in requestscope.Ingress) {
	tags["ingress_ip"] = in.IP
	tags["ingress_port"] = strconv.FormatUint(uint64(in.Port), 10)
	tags["ingress_conn_id"] = in.ConnID
	tags["ingress_join"] = "socket_pair+payload_hash+kernel_accept+web_server_writer"
	tags["ingress_conn_level"] = "true"
	if in.WriterExe != "" {
		tags["ingress_writer_exe"] = sanitizeExe(in.WriterExe)
	}
}

// hopDB is the DB hop. It runs after stampWorkflowChain so a client-side event
// already carries its request id / chain id.
//
// Client side (db_query: the worker's own write to the DB port): the query
// belongs to the request that is current when the QUERY was sent, which is the
// request the worker's process node carries at this event (the same
// ordering guarantee as every other effect), so persistent connections are
// attributed per query, not per connect.
//
// Server side (the DB process's accept and received-bytes records): joined by
// the connection 4-tuple to the CLIENT process generation (the kernel connect
// record's owner), then to that worker's request current at the kernel time of
// THIS server event. Refused when the client cannot be proven.
func (p *Pipeline) hopDB(ev *model.Event) {
	if p.Hops == nil || p.Requests == nil {
		return
	}
	if ev.Tags["kind"] == "db_query" {
		p.hopDBClient(ev)
		return
	}
	if ev.Sensor != "ebpf.net" {
		return
	}
	switch ev.Tags["kind"] {
	case "net_accept":
	case "net_bytes":
		if ev.Tags["dir"] != "in" || ev.Tags[tagFlowOrigin] != "accept" {
			return
		}
	default:
		return
	}
	if !dbServerPorts[ev.Tags["src_port"]] {
		return
	}
	p.hopDBServer(ev)
}

func (p *Pipeline) hopDBClient(ev *model.Event) {
	root, _ := p.sourceOfProcessEvent(*ev)
	if root != 0 {
		if rec, ok := p.Requests.RootRecord(root); ok {
			ev.Tags["client_request_id"] = rec.RID
			if c := ev.Tags["chain_id"]; c != "" {
				ev.Tags["client_chain_id"] = c
			}
			ev.Tags["client_pid"] = strconv.FormatUint(uint64(ev.PID), 10)
			ev.Tags["client_root_id"] = strconv.FormatUint(uint64(root), 10)
			ev.Tags["client_request_basis"] = "query_time"
			p.Hops.NoteDBQuery(true)
			return
		}
	}
	p.Hops.NoteDBQuery(false)
	ev.Tags["db_hop_refusal"] = "client_query_without_request"
}

func (p *Pipeline) hopDBServer(ev *model.Event) {
	refuse := func(r hopjoin.DBRefusal) {
		p.Hops.NoteDBServer(false, r)
		ev.Tags["db_hop_refusal"] = string(r)
	}
	if p.ConnTable == nil {
		refuse(hopjoin.DBNoConnectRow)
		return
	}
	tup := flowTuple(*ev, connstate.ProtoTCP)
	lport, _ := strconv.ParseUint(ev.Tags["src_port"], 10, 16)
	localIP, err := netip.ParseAddr(ev.Tags["local_ip"])
	if err != nil || lport == 0 || !tup.DstAddr.IsValid() {
		refuse(hopjoin.DBNoConnectRow)
		return
	}
	peer := tup.DstAddr.Unmap()
	// The client's own connect row: its tuple is (src = its ephemeral port, dst
	// = this server). Same 4-tuple on both ends, same network namespace.
	row, ok := p.ConnTable.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: tup.DstPort, DstAddr: localIP.Unmap(), DstPort: uint16(lport)})
	if !ok || row.Origin != connstate.OriginConnect || row.Preexisting {
		refuse(hopjoin.DBNoConnectRow)
		return
	}
	if row.PID == 0 || row.StartBootNS == 0 {
		refuse(hopjoin.DBNoProc)
		return
	}
	// The row must be THE live connection this server event belongs to, not a
	// previous/next user of the same ephemeral 4-tuple (a missed connect leaves
	// the old row behind): a closed row is a finished connection, and a row that
	// the kernel first saw after this event belongs to a later one.
	if !row.ClosedAt.IsZero() || row.State == connstate.StateClosed || row.State == connstate.StateReset || row.State == connstate.StateTimeout {
		refuse(hopjoin.DBRowClosed)
		return
	}
	if row.OpenedBootNS == 0 || eventBootNS(ev) == 0 {
		refuse(hopjoin.DBRowTimeUnknown)
		return
	}
	if row.OpenedBootNS > eventBootNS(ev) {
		refuse(hopjoin.DBRowNewer)
		return
	}
	// The connect row's local address (when known) must be the server's peer; a
	// loopback peer is the same-host case. Anything else may be NAT/another netns.
	if row.LocalAddr.IsValid() {
		if row.LocalAddr.Unmap() != peer {
			refuse(hopjoin.DBAddrMismatch)
			return
		}
	} else if !peer.IsLoopback() {
		refuse(hopjoin.DBAddrMismatch)
		return
	}
	worker, ok := p.Requests.FindWorker(row.PID, row.StartBootNS)
	if !ok {
		refuse(hopjoin.DBNotWorker)
		return
	}
	root, found := p.Requests.RootAt(worker, eventBootNS(ev))
	if !found || root == 0 {
		refuse(hopjoin.DBNoRequest)
		return
	}
	rec, ok := p.Requests.RootRecord(root)
	if !ok {
		refuse(hopjoin.DBNoRequest)
		return
	}
	res := workflowchain.Compute(workflowchain.Inputs{RootID: root, RootType: lineage.RootWeb, RequestID: rec.RID, RequestChain: true, RequestTail: rec.Ended})
	ev.Tags["client_request_id"] = rec.RID
	ev.Tags["client_chain_id"] = res.ChainID
	ev.Tags["client_pid"] = strconv.FormatUint(uint64(worker.PID), 10)
	ev.Tags["client_root_id"] = strconv.FormatUint(uint64(root), 10)
	if ev.Tags["kind"] == "net_accept" {
		ev.Tags["client_request_basis"] = "connect_time"
	} else {
		ev.Tags["client_request_basis"] = "query_time"
	}
	if rec.Ended {
		ev.Tags["client_request_phase"] = "request_tail"
	} else {
		ev.Tags["client_request_phase"] = "request"
	}
	if rec.Ingress.Valid {
		ev.Tags["client_ingress_ip"] = rec.Ingress.IP
		ev.Tags["client_ingress_port"] = strconv.FormatUint(uint64(rec.Ingress.Port), 10)
		ev.Tags["client_ingress_conn_id"] = rec.Ingress.ConnID
	}
	p.Hops.NoteDBServer(true, "")
}

// HopStats is the report served as "hop.stats".
type HopStats struct {
	Enabled bool   `json:"enabled"`
	Active  bool   `json:"active"`
	Reason  string `json:"reason,omitempty"`
	hopjoin.Stats
	// UnixCapture reports, per configured listener, whether the kernel capture
	// is bound and whether it has seen traffic (a zero is never silent).
	UnixCapture []UnixCaptureRow `json:"unix_capture"`
	// Kernel is the kernel FastCGI framing/unix counters.
	Kernel *sensors.FCGIHealth   `json:"kernel,omitempty"`
	Loss   proctree.LossCounters `json:"loss"`
}

// UnixCaptureRow is one configured unix listener.
type UnixCaptureRow struct {
	Pattern     string `json:"pattern"`
	Path        string `json:"path,omitempty"`
	Ino         uint64 `json:"ino,omitempty"`
	Bound       bool   `json:"bound"`
	ServerSeen  uint64 `json:"server_params_events"`
	ClientSeen  uint64 `json:"client_captures"`
	SeenTraffic bool   `json:"seen_traffic"`
}

// HopStats returns the cross-process hop counters.
func (p *Pipeline) HopStats() HopStats {
	var out HopStats
	if p.RequestKernel != nil {
		out.Kernel = p.RequestKernel()
	}
	if p.Hops == nil {
		out.Reason = "hop join disabled"
		return out
	}
	out.Enabled = true
	out.Stats = p.Hops.Stats()
	seen := map[uint64]hopjoin.SeenUnix{}
	for _, s := range p.Hops.UnixSeen() {
		seen[s.Ino] = s
	}
	if out.Kernel != nil {
		for _, u := range out.Kernel.UnixPaths {
			row := UnixCaptureRow{Pattern: u.Pattern, Path: u.Path, Ino: u.Ino, Bound: u.Armed}
			if s, ok := seen[u.Ino]; ok && u.Ino != 0 {
				row.ServerSeen, row.ClientSeen = s.Server, s.Client
				row.SeenTraffic = s.Server+s.Client > 0
			}
			out.UnixCapture = append(out.UnixCapture, row)
		}
	}
	out.Active = out.PHPRequestsUnix > 0 || out.ClientCaptures > 0
	if !out.Active {
		out.Reason = "no FastCGI-over-unix PARAMS captured: check unix_capture (bound/seen_traffic); " +
			"TCP FastCGI requests are counted in php_requests_tcp but are not joined"
	}
	if p.ProcTree != nil {
		out.Loss = p.ProcTree.Stats().Loss
	}
	return out
}
