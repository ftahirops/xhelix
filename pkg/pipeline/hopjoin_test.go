package pipeline

import (
	"context"
	"net/netip"
	"strconv"
	"testing"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/hopjoin"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
)

const (
	hpNginx    = uint32(50)
	hpWorker   = uint32(60)
	hpAttacker = uint32(70)
	hpMysqld   = uint32(90)
)

func newHopEnv(t *testing.T) *rqEnv {
	e := newRQEnv(t, false)
	e.p.Hops = hopjoin.New(hopjoin.Config{ClientExes: config.FCGIConfig{}.FCGIClientExeList()})
	e.p.ConnTable = connstate.New(0)
	e.spawn(false, hpNginx, 1)
	e.setImage(hpNginx, 1, "/usr/sbin/nginx")
	e.spawn(false, hpWorker, 1)
	// a second process of an allowlisted web-server exe (another nginx worker):
	// it can still be somebody ELSE than the connection's acceptor
	e.spawn(false, hpAttacker, 1)
	e.setImage(hpAttacker, 1, "/usr/sbin/nginx")
	e.spawn(false, hpMysqld, 1)
	return e
}

// setImage delivers the kernel exec record (canonical exe path) of an existing
// process generation.
func (e *rqEnv) setImage(pid, parent uint32, image string) {
	ev := e.newEvent("ebpf.proc", pid, "proc_spawn")
	ev.ParentPID = parent
	ev.Image = image
	ev.KernelIdentity.ParentStartBootNS, ev.KernelIdentity.ParentPIDNamespaceID = e.start[parent], rqNS
	e.p.Handle(e.ctx, ev)
}

func (e *rqEnv) accept(pid uint32, peer string, peerPort int, localPort int) model.Event {
	ev := e.newEvent("ebpf.net", pid, "net_accept")
	ev.Comm = "nginx"
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = peer, strconv.Itoa(peerPort)
	ev.Tags["peer_ip"], ev.Tags["peer_port"] = peer, strconv.Itoa(peerPort)
	ev.Tags["src_port"], ev.Tags["local_ip"], ev.Tags["protocol"] = strconv.Itoa(localPort), "192.0.2.1", "tcp"
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) acceptClose(pid uint32, peer string, peerPort int, localPort int) {
	ev := e.newEvent("ebpf.net", pid, "net_close")
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = peer, strconv.Itoa(peerPort)
	ev.Tags["src_port"], ev.Tags["protocol"] = strconv.Itoa(localPort), "tcp"
	e.p.Handle(e.ctx, ev)
}

// hpPair is one unix connection: client sk/peer and the swapped server view.
type hpPair struct{ csk, ssk string }

func (e *rqEnv) clientCapture(pid uint32, pr hpPair, hash, raddr, rport, sport string) model.Event {
	ev := e.newEvent("ebpf", pid, "fcgi_client")
	ev.Tags["fcgi_transport"], ev.Tags["fcgi_side"] = "unix", "client"
	ev.Tags["fcgi_sk"], ev.Tags["fcgi_peer"], ev.Tags["fcgi_ino"] = pr.csk, pr.ssk, "7"
	ev.Tags["fcgi_params_hash"], ev.Tags["fcgi_clen"] = hash, "100"
	if raddr != "" {
		ev.Tags["fcgi_remote_addr"], ev.Tags["fcgi_remote_port"] = raddr, rport
	}
	if sport != "" {
		ev.Tags["fcgi_server_port"] = sport
	}
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) unixParams(pid uint32, pr hpPair, hash, host, uri string) model.Event {
	e.begin(pid, 1)
	ev := e.newEvent("ebpf", pid, "fcgi_request")
	ev.Tags["fcgi_transport"], ev.Tags["fcgi_side"] = "unix", "server"
	ev.Tags["fcgi_sk"], ev.Tags["fcgi_peer"], ev.Tags["fcgi_ino"] = pr.ssk, pr.csk, "7"
	ev.Tags["fcgi_params_hash"], ev.Tags["fcgi_clen"] = hash, "100"
	ev.Tags["http_host"], ev.Tags["http_uri"], ev.Tags["http_method"] = host, uri, "GET"
	e.p.Handle(e.ctx, ev)
	return ev
}

func TestHopJoinEndToEnd(t *testing.T) {
	e := newHopEnv(t)
	e.accept(hpNginx, "203.0.113.7", 51234, 80)
	pr := hpPair{"c1", "a1"}
	e.clientCapture(hpNginx, pr, "hh1", "203.0.113.7", "51234", "80")
	pev := e.unixParams(hpWorker, pr, "hh1", "wp.test", "/x")
	if pev.Tags["request_state"] != "attached" || pev.Tags["ingress_ip"] != "203.0.113.7" || pev.Tags["ingress_port"] != "51234" ||
		pev.Tags["ingress_conn_id"] == "" || pev.Tags["hop_join"] != "" {
		t.Fatalf("params tags=%v", pev.Tags)
	}
	// the ingress identifies the CONNECTION (HTTP/2, keep-alive), and names the
	// web-server exe the join accepted as the writer
	if pev.Tags["ingress_conn_level"] != "true" || pev.Tags["ingress_writer_exe"] != "/usr/sbin/nginx" {
		t.Fatalf("ingress annotations: %v", pev.Tags)
	}
	connID := pev.Tags["ingress_conn_id"]
	// effects of the worker and of a child carry the SAME request root + ingress
	c1 := e.connect(hpWorker)
	e.spawn(true, 301, hpWorker)
	ex := e.connect(301)
	for _, ev := range []model.Event{c1, ex} {
		if ev.Tags["ingress_ip"] != "203.0.113.7" || ev.Tags["ingress_port"] != "51234" || ev.Tags["ingress_conn_id"] != connID ||
			ev.Tags["request_id"] != pev.Tags["request_id"] {
			t.Fatalf("effect tags=%v", ev.Tags)
		}
	}
	// source.db: request anchor's parent edge = the ingress (connection) anchor, with the client ip:port
	root, _ := strconv.ParseUint(pev.Tags["request_root_id"], 10, 64)
	a, err := e.store.Get(context.Background(), lineage.LineageID(root))
	if err != nil || a.ParentAnchorID == 0 || a.SourceIP != "203.0.113.7" || a.SourcePort != 51234 {
		t.Fatalf("request anchor=%+v err=%v", a, err)
	}
	pa, err := e.store.Get(context.Background(), a.ParentAnchorID)
	if err != nil || pa.SourceIP != "203.0.113.7" || pa.SourcePort != 51234 || pa.HTTPRequestID != connID {
		t.Fatalf("ingress anchor=%+v err=%v", pa, err)
	}
	if st := e.p.HopStats(); st.JoinedToEdge != 1 || st.Joinable != 1 || st.PHPRequestsUnix != 1 {
		t.Fatalf("stats=%+v", st.Stats)
	}
	// keepalive: the next request on the same upstream pair from the SAME client
	// connection shares the ingress anchor but not the request root.
	e.clientCapture(hpNginx, pr, "hh2", "203.0.113.7", "51234", "80")
	p2 := e.unixParams(hpWorker, pr, "hh2", "wp.test", "/y")
	if p2.Tags["ingress_conn_id"] != connID || p2.Tags["request_id"] == pev.Tags["request_id"] {
		t.Fatalf("second request tags=%v", p2.Tags)
	}
	a2, _ := e.store.Get(context.Background(), lineage.LineageID(mustU(p2.Tags["request_root_id"])))
	if a2.ParentAnchorID != a.ParentAnchorID {
		t.Fatalf("ingress anchor not shared: %d vs %d", a2.ParentAnchorID, a.ParentAnchorID)
	}
}

func mustU(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

// A local attacker connects to the same unix socket and sends forged PARAMS
// claiming nginx's live client connection: no join, the request is still rooted.
func TestHopForgedRemoteNotJoined(t *testing.T) {
	e := newHopEnv(t)
	e.accept(hpNginx, "203.0.113.7", 51234, 80)
	pr := hpPair{"c9", "a9"}
	e.clientCapture(hpAttacker, pr, "hhx", "203.0.113.7", "51234", "80")
	pev := e.unixParams(hpWorker, pr, "hhx", "wp.test", "/evil")
	if pev.Tags["request_state"] != "attached" || pev.Tags["ingress_ip"] != "" || pev.Tags["hop_join_refusal"] != "forged_remote" {
		t.Fatalf("tags=%v", pev.Tags)
	}
	if c := e.connect(hpWorker); c.Tags["ingress_ip"] != "" || c.Tags["ingress_conn_id"] != "" {
		t.Fatalf("effect carries ingress: %v", c.Tags)
	}
	st := e.p.HopStats()
	if st.Refused.ForgedRemote != 1 || st.JoinedToEdge != 0 {
		t.Fatalf("stats=%+v", st.Stats)
	}
	// attacker writes that do not frame as BEGIN+PARAMS never reach userspace
	// (kernel-refused); a PARAMS read with NO client capture is no_client_capture
	pr2 := hpPair{"c10", "a10"}
	p2 := e.unixParams(hpWorker, pr2, "hhy", "wp.test", "/evil2")
	if p2.Tags["hop_join_refusal"] != "no_client_capture" || p2.Tags["ingress_ip"] != "" {
		t.Fatalf("tags=%v", p2.Tags)
	}
}

// Events cannot inject ingress/client context: it is stamped only from joined
// records.
func TestHopTagsCannotBeInjected(t *testing.T) {
	e := newHopEnv(t)
	ev := e.newEvent("ebpf.net", hpWorker, "net_connect")
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "127.0.0.1", "8080"
	ev.Tags["ingress_ip"], ev.Tags["ingress_port"], ev.Tags["client_request_id"] = "198.51.100.1", "1", "f1.x.y"
	e.p.Handle(e.ctx, ev)
	ev.Tags["ingress_writer_exe"], ev.Tags["ingress_conn_level"] = "/usr/sbin/nginx", "true"
	e.p.Handle(e.ctx, ev)
	for _, k := range []string{"ingress_ip", "ingress_port", "client_request_id", "ingress_writer_exe", "ingress_conn_level"} {
		if ev.Tags[k] != "" {
			t.Fatalf("%s survived: %v", k, ev.Tags)
		}
	}
}

// TCP FastCGI is counted but never joined (no client capture on TCP).
func TestHopTCPRequestCountedNotJoined(t *testing.T) {
	e := newHopEnv(t)
	e.begin(hpWorker, 1)
	ev := e.newEvent("ebpf", hpWorker, "fcgi_request")
	ev.Tags["http_host"], ev.Tags["http_uri"] = "wp.test", "/t"
	e.p.Handle(e.ctx, ev)
	st := e.p.HopStats()
	if st.PHPRequestsTCP != 1 || st.PHPRequestsUnix != 0 || ev.Tags["ingress_ip"] != "" || ev.Tags["hop_join"] != "" {
		t.Fatalf("stats=%+v tags=%v", st.Stats, ev.Tags)
	}
}

// ---- DB hop

func (e *rqEnv) dbConnect(pid uint32, sport int) model.Event {
	ev := e.newEvent("ebpf.net", pid, "net_connect")
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "127.0.0.1", "3306"
	ev.Tags["src_port"], ev.Tags["local_ip"], ev.Tags["protocol"] = strconv.Itoa(sport), "127.0.0.1", "tcp"
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) dbAccept(pid uint32, peerPort int) model.Event {
	ev := e.newEvent("ebpf.net", pid, "net_accept")
	ev.Comm = "mysqld"
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "127.0.0.1", strconv.Itoa(peerPort)
	ev.Tags["peer_ip"], ev.Tags["peer_port"] = "127.0.0.1", strconv.Itoa(peerPort)
	ev.Tags["src_port"], ev.Tags["local_ip"], ev.Tags["protocol"] = "3306", "127.0.0.1", "tcp"
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *rqEnv) dbBytesIn(pid uint32, peerPort int) model.Event {
	ev := e.newEvent("ebpf.net", pid, "net_bytes")
	ev.Comm = "mysqld"
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "127.0.0.1", strconv.Itoa(peerPort)
	ev.Tags["src_port"], ev.Tags["local_ip"], ev.Tags["protocol"] = "3306", "127.0.0.1", "tcp"
	ev.Tags["dir"], ev.Tags["bytes"] = "in", "120"
	e.p.Handle(e.ctx, ev)
	return ev
}

// Persistent connection: opened during request A, queries sent during A and B.
// The mysqld-side query record carries the request current when the QUERY
// arrived, not the one that opened the connection.
func TestHopDBPersistentConnectionPerQuery(t *testing.T) {
	e := newHopEnv(t)
	e.accept(hpNginx, "203.0.113.7", 51234, 80)
	e.accept(hpNginx, "198.51.100.9", 40000, 80)
	pr := hpPair{"c1", "a1"}
	e.clientCapture(hpNginx, pr, "hA", "203.0.113.7", "51234", "80")
	pa := e.unixParams(hpWorker, pr, "hA", "wp.test", "/a")
	e.dbConnect(hpWorker, 45000)
	acc := e.dbAccept(hpMysqld, 45000)
	if acc.Tags["client_request_id"] != pa.Tags["request_id"] || acc.Tags["client_request_basis"] != "connect_time" ||
		acc.Tags["client_ingress_port"] != "51234" || acc.Tags["client_pid"] != strconv.Itoa(int(hpWorker)) || acc.Tags["client_chain_id"] == "" {
		t.Fatalf("accept tags=%v", acc.Tags)
	}
	q1 := e.dbBytesIn(hpMysqld, 45000)
	if q1.Tags["client_request_id"] != pa.Tags["request_id"] || q1.Tags["client_request_basis"] != "query_time" {
		t.Fatalf("q1 tags=%v", q1.Tags)
	}
	e.end(hpWorker, 1)
	// request B on the same worker, same DB connection
	e.clientCapture(hpNginx, pr, "hB", "198.51.100.9", "40000", "80")
	pb := e.unixParams(hpWorker, pr, "hB", "wp.test", "/b")
	q2 := e.dbBytesIn(hpMysqld, 45000)
	if q2.Tags["client_request_id"] != pb.Tags["request_id"] || q2.Tags["client_request_id"] == pa.Tags["request_id"] ||
		q2.Tags["client_ingress_port"] != "40000" {
		t.Fatalf("q2 tags=%v want request %s", q2.Tags, pb.Tags["request_id"])
	}
	// the client-side db_query of the worker carries the same request
	dq := e.newEvent("ebpf", hpWorker, "db_query")
	dq.Tags["db_engine"], dq.Tags["db_verb"] = "mysql", "SELECT"
	e.p.Handle(e.ctx, dq)
	if dq.Tags["client_request_id"] != pb.Tags["request_id"] || dq.Tags["client_request_basis"] != "query_time" {
		t.Fatalf("db_query tags=%v", dq.Tags)
	}
	st := e.p.HopStats()
	if st.DB.ServerJoined != 3 || st.DB.JoinedToClientReq != 1 {
		t.Fatalf("db stats=%+v", st.DB)
	}
}

func TestHopDBRefusals(t *testing.T) {
	e := newHopEnv(t)
	// a client that is not a tracked FastCGI worker
	e.dbConnect(hpAttacker, 46000)
	if ev := e.dbAccept(hpMysqld, 46000); ev.Tags["client_request_id"] != "" || ev.Tags["db_hop_refusal"] != "client_not_worker" {
		t.Fatalf("non-worker tags=%v", ev.Tags)
	}
	// no kernel connect row for the peer (client unknown / other netns)
	if ev := e.dbAccept(hpMysqld, 47000); ev.Tags["client_request_id"] != "" || ev.Tags["db_hop_refusal"] != "no_connect_row" {
		t.Fatalf("no-row tags=%v", ev.Tags)
	}
	// a worker with no request in flight when it connected
	e.begin(hpWorker, 1)
	e.dbConnect(hpWorker, 48000)
	if ev := e.dbAccept(hpMysqld, 48000); ev.Tags["client_request_id"] != "" || ev.Tags["db_hop_refusal"] != "no_request" {
		t.Fatalf("no-request tags=%v", ev.Tags)
	}
	// a client-side db_query without a request root is counted, not stamped
	dq := e.newEvent("ebpf", hpAttacker, "db_query")
	e.p.Handle(e.ctx, dq)
	if dq.Tags["client_request_id"] != "" || dq.Tags["db_hop_refusal"] != "client_query_without_request" {
		t.Fatalf("tags=%v", dq.Tags)
	}
	st := e.p.HopStats().DB
	if st.Refused.ClientNotWorker != 1 || st.Refused.NoConnectRow != 1 || st.Refused.NoRequest != 1 || st.Refused.ClientNoRequest != 1 {
		t.Fatalf("refused=%+v", st.Refused)
	}
}

// The trust gap end to end: a compromised www-data process (exe not in the web
// server allowlist) accepts its OWN connection and forges PARAMS naming it. The
// accept, the generation and the payload all line up; only the writer's exe
// stops the join. The request is still rooted, with no ingress.
func TestHopSelfAcceptForgeryByNonWebServerNotJoined(t *testing.T) {
	e := newHopEnv(t)
	e.setImage(hpAttacker, 1, "/var/www/html/wp-content/uploads/x") // the attacker is not nginx
	e.accept(hpAttacker, "127.0.0.1", 4444, 8080)                   // it accepted its own connection
	pr := hpPair{"c5", "a5"}
	e.clientCapture(hpAttacker, pr, "hs", "127.0.0.1", "4444", "8080")
	pev := e.unixParams(hpWorker, pr, "hs", "wp.test", "/forged")
	if pev.Tags["request_state"] != "attached" || pev.Tags["ingress_ip"] != "" || pev.Tags["hop_join_refusal"] != "writer_not_web_server" {
		t.Fatalf("tags=%v", pev.Tags)
	}
	// a binary copied to /tmp and called nginx is still not /usr/sbin/nginx
	e.setImage(hpAttacker, 1, "/tmp/nginx")
	e.accept(hpAttacker, "127.0.0.1", 4445, 8080)
	pr2 := hpPair{"c6", "a6"}
	e.clientCapture(hpAttacker, pr2, "ht", "127.0.0.1", "4445", "8080")
	p2 := e.unixParams(hpWorker, pr2, "ht", "wp.test", "/forged2")
	if p2.Tags["ingress_ip"] != "" || p2.Tags["hop_join_refusal"] != "writer_not_web_server" {
		t.Fatalf("copied nginx: tags=%v", p2.Tags)
	}
	if st := e.p.HopStats(); st.Refused.WriterNotWebServer != 2 || st.JoinedToEdge != 0 {
		t.Fatalf("stats=%+v", st.Stats)
	}
}

// Every php request is counted, with its transport, BEFORE any early return:
// no host, ambiguous overlap, mint failure all stay in the denominator.
func TestHopEveryPHPRequestIsCounted(t *testing.T) {
	e := newHopEnv(t)
	pr := hpPair{"c7", "a7"}
	// a unix request whose PARAMS carry no host: refused before any root is minted
	e.unixParams(hpWorker, pr, "hn", "", "/nohost")
	// a TCP request
	e.begin(hpWorker, 1)
	ev := e.newEvent("ebpf", hpWorker, "fcgi_request")
	ev.Tags["http_host"], ev.Tags["http_uri"] = "wp.test", "/t"
	e.p.Handle(e.ctx, ev)
	st := e.p.HopStats()
	if st.PHPRequestsTotal != 2 || st.PHPRequestsUnix != 1 || st.PHPRequestsTCP != 1 {
		t.Fatalf("total=%d unix=%d tcp=%d, want 2/1/1 (the no-host request must be counted)", st.PHPRequestsTotal, st.PHPRequestsUnix, st.PHPRequestsTCP)
	}
	if !st.JoinedRatioOfAllDef || st.JoinedRatioOfAll != 0 || !st.TCPShareDef || st.TCPShare != 0.5 {
		t.Fatalf("ratios: all=%v tcp_share=%v", st.JoinedRatioOfAll, st.TCPShare)
	}
}

// ---- DB hop: stale / closed connect rows

func (e *rqEnv) dbClose(pid uint32, sport int) {
	ev := e.newEvent("ebpf.net", pid, "net_close")
	ev.Tags["dst_ip"], ev.Tags["dst_port"] = "127.0.0.1", "3306"
	ev.Tags["src_port"], ev.Tags["local_ip"], ev.Tags["protocol"] = strconv.Itoa(sport), "127.0.0.1", "tcp"
	e.p.Handle(e.ctx, ev)
}

// Ephemeral-port reuse with a MISSED connect: connection A (worker, request RA)
// used port 45000 and closed; connection B reused 45000 but xhelix never saw its
// connect, so the table still holds A's row. B's server events must NOT be
// attributed to the request the worker serves now.
func TestHopDBClosedConnectRowRefused(t *testing.T) {
	e := newHopEnv(t)
	e.accept(hpNginx, "203.0.113.7", 51234, 80)
	pr := hpPair{"c1", "a1"}
	e.clientCapture(hpNginx, pr, "hA", "203.0.113.7", "51234", "80")
	e.unixParams(hpWorker, pr, "hA", "wp.test", "/a")
	e.dbConnect(hpWorker, 45000)
	e.dbClose(hpWorker, 45000)
	// B's connect was missed; its accept arrives while the worker serves request A
	acc := e.dbAccept(hpMysqld, 45000)
	if acc.Tags["client_request_id"] != "" || acc.Tags["db_hop_refusal"] != "row_closed" {
		t.Fatalf("closed row was used: tags=%v", acc.Tags)
	}
	if st := e.p.HopStats(); st.DB.Refused.RowClosed != 1 || st.DB.ServerJoined != 0 {
		t.Fatalf("db=%+v", st.DB)
	}
}

// A connect row first seen AFTER the server event belongs to a LATER connection
// on the same 4-tuple (events can be processed out of order across CPUs).
func TestHopDBRowNewerThanEventRefused(t *testing.T) {
	e := newHopEnv(t)
	e.accept(hpNginx, "203.0.113.7", 51234, 80)
	pr := hpPair{"c1", "a1"}
	e.clientCapture(hpNginx, pr, "hA", "203.0.113.7", "51234", "80")
	e.unixParams(hpWorker, pr, "hA", "wp.test", "/a")
	early := e.newEvent("ebpf.net", hpMysqld, "net_accept") // server event, kernel time T
	early.Comm = "mysqld"
	early.Tags["dst_ip"], early.Tags["dst_port"] = "127.0.0.1", "46000"
	early.Tags["peer_ip"], early.Tags["peer_port"] = "127.0.0.1", "46000"
	early.Tags["src_port"], early.Tags["local_ip"], early.Tags["protocol"] = "3306", "127.0.0.1", "tcp"
	e.dbConnect(hpWorker, 46000) // the row is created at a LATER kernel time than `early`
	e.p.Handle(e.ctx, early)     // ...but the server event is processed after it
	if early.Tags["client_request_id"] != "" || early.Tags["db_hop_refusal"] != "row_newer_than_event" {
		t.Fatalf("newer row was used: tags=%v", early.Tags)
	}
	// a row with no kernel open time cannot be ordered: refused, never assumed
	e.p.ConnTable.OnConnect(connstate.ConnectEvent{PID: hpWorker, StartBootNS: e.start[hpWorker], Tuple: connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 47000,
		DstAddr: netip.MustParseAddr("127.0.0.1"), DstPort: 3306}, LocalAddr: netip.MustParseAddr("127.0.0.1")})
	if ev := e.dbAccept(hpMysqld, 47000); ev.Tags["client_request_id"] != "" || ev.Tags["db_hop_refusal"] != "row_time_unknown" {
		t.Fatalf("unknown-time row was used: tags=%v", ev.Tags)
	}
}
