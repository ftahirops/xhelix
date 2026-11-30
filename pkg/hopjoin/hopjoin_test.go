package hopjoin

import (
	"net/netip"
	"testing"

	"github.com/xhelix/xhelix/pkg/proctree"
)

func pid(n uint32, start uint64) proctree.ProcessIdentity {
	return proctree.ProcessIdentity{BootID: "b", PID: n, StartBootNS: start, PIDNamespaceID: 1}
}

var (
	nginx    = pid(100, 1000)
	attacker = pid(666, 5000)
	client   = netip.MustParseAddr("203.0.113.7")
)

const sec = uint64(1_000_000_000)

const nginxExe = "/usr/sbin/nginx"

var testExes = []string{nginxExe, "/usr/sbin/apache2"}

// scenario: nginx accepted client:51234 on :80 at t=1s, wrote PARAMS at t=2s over
// the pair (sk=0xC, peer=0xS); the worker read them at t=2.01s.
type fx struct {
	tr *Tracker
}

func newFx() *fx {
	tr := New(Config{ClientExes: testExes})
	tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 51234, LocalPort: 80, BootNS: 1 * sec})
	return &fx{tr}
}

func clientCap(proc proctree.ProcessIdentity, hash string, port uint16, at uint64) Capture {
	return Capture{Proc: proc, Sk: 0xC, Peer: 0xA, Ino: 7, Hash: hash, Clen: 100, RemoteAddr: client, RemotePort: port, ServerPort: 80, BootNS: at, WriterExe: nginxExe}
}

func serverCap(hash string, at uint64) Capture {
	return Capture{Proc: pid(200, 2000), Sk: 0xA, Peer: 0xC, Ino: 7, Hash: hash, Clen: 100, BootNS: at}
}

func TestJoinHappyPath(t *testing.T) {
	f := newFx()
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
	d := f.tr.JoinServer(serverCap("h1", 2*sec+10_000_000))
	if !d.Joined || !d.Joinable || d.Ingress.Port != 51234 || d.Ingress.Addr != client || d.Ingress.Proc != nginx || d.Ingress.ConnID == "" {
		t.Fatalf("decision=%+v", d)
	}
	// consumed: a second server read of the same bytes has no client capture
	if d2 := f.tr.JoinServer(serverCap("h1", 2*sec+20_000_000)); d2.Joined || d2.Refusal != RefusedNoClientCapture {
		t.Fatalf("second join=%+v", d2)
	}
	if s := f.tr.Stats(); s.JoinProofsHeld != 1 || s.Joinable != 1 || s.Refused.NoClientCapture != 1 {
		t.Fatalf("stats=%+v", s)
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		name     string
		setup    func(f *fx) Capture
		want     Refusal
		joinable bool
	}{
		{"no client capture", func(f *fx) Capture { return serverCap("h1", 2*sec) }, RefusedNoClientCapture, false},
		{"pair mismatch: same client sk, other peer", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.Peer = 0xBAD
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedPairMismatch, false},
		{"pair mismatch: listener inode differs", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.Ino = 99
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedPairMismatch, false},
		{"hash mismatch", func(f *fx) Capture {
			f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
			return serverCap("other", 2*sec)
		}, RefusedHashMismatch, true},
		{"length mismatch", func(f *fx) Capture {
			f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
			s := serverCap("h1", 2*sec)
			s.Clen = 101
			return s
		}, RefusedHashMismatch, true},
		{"expired (older than the pending TTL)", func(f *fx) Capture {
			f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
			return serverCap("h1", 2*sec+DefaultPendingTTL+1)
		}, RefusedExpired, true},
		{"client capture after the server read is no match", func(f *fx) Capture {
			f.tr.OnClient(clientCap(nginx, "h1", 51234, 3*sec))
			return serverCap("h1", 2*sec)
		}, RefusedHashMismatch, true},
		{"pair mismatch: same inode, different device", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.Dev = 9
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedPairMismatch, false},
		{"writer is not a web server (copied binary named nginx in /tmp)", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.WriterExe = "/tmp/nginx"
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedWriterNotWebServer, true},
		{"writer exe is a basename, not a canonical path", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.WriterExe = "nginx"
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedWriterNotWebServer, true},
		{"writer exe unknown", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.WriterExe = ""
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedWriterUnknown, true},
		{"SERVER_PORT disagrees with the accepted socket's local port", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.ServerPort = 8443
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedServerPort, true},
		{"REMOTE_ADDR present but REMOTE_PORT missing: never guessed", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.RemotePort = 0
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedNoRemoteTuple, true},
		{"SERVER_PORT present but REMOTE_ADDR missing: never guessed", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.RemoteAddr = netip.Addr{}
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedNoRemoteTuple, true},
		{"no remote tuple (nginx on a unix listener)", func(f *fx) Capture {
			c := clientCap(nginx, "h1", 0, 2*sec)
			c.RemoteAddr = netip.Addr{}
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedNoRemoteTuple, true},
		{"no accept observed for that tuple", func(f *fx) Capture {
			f.tr.OnClient(clientCap(nginx, "h1", 40000, 2*sec))
			return serverCap("h1", 2*sec)
		}, RefusedNoAccept, true},
		{"forged: attacker claims nginx's live connection", func(f *fx) Capture {
			f.tr.OnClient(clientCap(attacker, "h1", 51234, 2*sec))
			return serverCap("h1", 2*sec)
		}, RefusedForgedRemote, true},
		{"forged: nginx generation reused (same pid, new start time)", func(f *fx) Capture {
			f.tr.OnClient(clientCap(pid(100, 9999), "h1", 51234, 2*sec))
			return serverCap("h1", 2*sec)
		}, RefusedForgedRemote, true},
		{"accept AFTER the request was written", func(f *fx) Capture {
			f.tr.OnClient(clientCap(nginx, "h1", 51234, 500_000_000)) // before the accept at 1s
			return serverCap("h1", 500_000_000)
		}, RefusedNoAccept, true},
		{"accepted connection already closed", func(f *fx) Capture {
			f.tr.OnClose(nginx, client, 51234, 80, 1500_000_000)
			f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
			return serverCap("h1", 2*sec)
		}, RefusedNoAccept, true},
		{"two accepts of the tuple, no server port to tell them apart", func(f *fx) Capture {
			f.tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 51234, LocalPort: 443, BootNS: 1 * sec})
			c := clientCap(nginx, "h1", 51234, 2*sec)
			c.ServerPort = 0
			f.tr.OnClient(c)
			return serverCap("h1", 2*sec)
		}, RefusedAmbiguous, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx()
			s := c.setup(f)
			d := f.tr.JoinServer(s)
			if d.Joined || d.Refusal != c.want || d.Joinable != c.joinable {
				t.Fatalf("decision=%+v want refusal %q joinable=%v", d, c.want, c.joinable)
			}
		})
	}
}

func TestServerPortDisambiguates(t *testing.T) {
	f := newFx()
	f.tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 51234, LocalPort: 443, BootNS: 1 * sec})
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec)) // ServerPort 80
	d := f.tr.JoinServer(serverCap("h1", 2*sec))
	if !d.Joined || d.Ingress.LocalPort != 80 {
		t.Fatalf("decision=%+v", d)
	}
}

func TestPortReuseJoinsTheLiveConnection(t *testing.T) {
	f := newFx()
	// the first connection closed; the client reused the ephemeral port later
	f.tr.OnClose(nginx, client, 51234, 80, 3*sec)
	f.tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 51234, LocalPort: 80, BootNS: 4 * sec})
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 5*sec))
	d := f.tr.JoinServer(serverCap("h1", 5*sec))
	if !d.Joined || d.Ingress.AcceptNS != 4*sec {
		t.Fatalf("decision=%+v (must be the second accept)", d)
	}
}

// A keep-alive connection carries identical PARAMS twice: both join the same
// connection, in order, each consuming its own capture.
func TestKeepaliveIdenticalRequests(t *testing.T) {
	f := newFx()
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec+1))
	for i := 0; i < 2; i++ {
		d := f.tr.JoinServer(serverCap("h1", 2*sec+uint64(10+i)))
		if !d.Joined {
			t.Fatalf("request %d: %+v", i, d)
		}
	}
}

// Two unix connections, two requests interleaved: each worker read joins its OWN
// pair, never the other connection's client.
func TestInterleavedPairsNeverCross(t *testing.T) {
	f := newFx()
	other := netip.MustParseAddr("198.51.100.9")
	f.tr.OnAccept(Accept{Proc: nginx, PeerAddr: other, PeerPort: 60000, LocalPort: 80, BootNS: 1 * sec})
	a := clientCap(nginx, "hA", 51234, 2*sec) // pair 1: sk 0xC <-> 0xA
	b := clientCap(nginx, "hB", 60000, 2*sec+1)
	b.RemoteAddr = other
	b.Sk, b.Peer = 0xD, 0xB // pair 2: sk 0xD <-> 0xB
	f.tr.OnClient(a)
	f.tr.OnClient(b)
	sb := Capture{Proc: pid(201, 2100), Sk: 0xB, Peer: 0xD, Ino: 7, Hash: "hB", Clen: 100, BootNS: 2*sec + 5}
	sa := serverCap("hA", 2*sec+6)
	if d := f.tr.JoinServer(sb); !d.Joined || d.Ingress.Port != 60000 || d.Ingress.Addr != other {
		t.Fatalf("B: %+v", d)
	}
	if d := f.tr.JoinServer(sa); !d.Joined || d.Ingress.Port != 51234 {
		t.Fatalf("A: %+v", d)
	}
	// a server read on pair 1 with pair 2's bytes is a hash mismatch, not a join
	f.tr.OnClient(a)
	f.tr.OnClient(b)
	bad := serverCap("hB", 2*sec+9)
	if d := f.tr.JoinServer(bad); d.Joined || d.Refusal != RefusedHashMismatch {
		t.Fatalf("cross: %+v", d)
	}
}

func TestBounds(t *testing.T) {
	tr := New(Config{MaxAccepts: 4, MaxPending: 3, MaxPerPair: 2, ClientExes: testExes})
	for i := 0; i < 10; i++ {
		tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: uint16(1000 + i), LocalPort: 80, BootNS: sec + uint64(i)})
	}
	s := tr.Stats()
	if s.Tables.AcceptsLive != 4 || s.Tables.AcceptsEvicted != 6 || s.Tables.AcceptsEvictedOpen != 6 {
		t.Fatalf("accept bounds: %+v", s.Tables)
	}
	// per-pair cap
	for i := 0; i < 5; i++ {
		tr.OnClient(Capture{Proc: nginx, Sk: 1, Peer: 2, Hash: "h", BootNS: 2 * sec, WriterExe: nginxExe})
	}
	if s := tr.Stats(); s.Tables.PendingNow != 2 || s.Tables.PendingPairEvicted != 3 {
		t.Fatalf("per-pair: %+v", s.Tables)
	}
	// global cap
	for i := 0; i < 6; i++ {
		tr.OnClient(Capture{Proc: nginx, Sk: uint64(10 + i), Peer: 2, Hash: "h", BootNS: 2 * sec, WriterExe: nginxExe})
	}
	if s := tr.Stats(); s.Tables.PendingNow != 3 || s.Tables.PendingEvicted == 0 {
		t.Fatalf("global: %+v", s.Tables)
	}
	// expiry (the pending TTL) is counted, and so is the noise
	tr.OnClient(Capture{Proc: nginx, Sk: 99, Peer: 2, Hash: "h", BootNS: 2*sec + 2*DefaultPendingTTL, WriterExe: nginxExe})
	if s := tr.Stats(); s.Tables.PendingExpired == 0 || s.Tables.ClientCaptureNoise < s.Tables.PendingExpired {
		t.Fatalf("expiry not counted: %+v", s.Tables)
	}
}

func TestClosedAcceptsAreSwept(t *testing.T) {
	tr := New(Config{})
	tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 1, LocalPort: 80, BootNS: sec})
	tr.OnClose(nginx, client, 1, 80, 2*sec)
	tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 2, LocalPort: 80, BootNS: 2*sec + DefaultClosedRetain + 1})
	if s := tr.Stats(); s.Tables.AcceptsLive != 1 || s.Tables.AcceptsClosed != 1 {
		t.Fatalf("%+v", s.Tables)
	}
}

func TestRatios(t *testing.T) {
	f := newFx()
	f.tr.NoteRequest(true)
	f.tr.NoteRequest(true)
	f.tr.NoteRequest(false)
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
	if d := f.tr.JoinServer(serverCap("h1", 2*sec)); !d.Joined {
		t.Fatal(d)
	}
	f.tr.NoteJoinedAttached()
	s := f.tr.Stats()
	if s.PHPRequestsTotal != 3 || s.PHPRequestsUnix != 2 || s.PHPRequestsTCP != 1 ||
		!s.JoinedRatioOfJoinableDef || s.JoinedRatioOfJoinable != 1 || s.JoinedRatioOfUnix != 0.5 {
		t.Fatalf("%+v", s)
	}
	// the honest headline counts EVERY php request (tcp too) in the denominator
	if !s.JoinedRatioOfAllDef || s.JoinedRatioOfAll < 0.333 || s.JoinedRatioOfAll > 0.334 ||
		!s.TCPShareDef || s.TCPShare < 0.333 || s.TCPShare > 0.334 {
		t.Fatalf("headline ratios: all=%v tcp_share=%v", s.JoinedRatioOfAll, s.TCPShare)
	}
	// one unix request had no client capture on its pair
	f.tr.JoinServer(Capture{Sk: 0x77, Peer: 0x88, Hash: "zz", BootNS: 3 * sec})
	if s := f.tr.Stats(); !s.UnixNoClientCaptureRateDef || s.UnixNoClientCaptureRate != 0.5 {
		t.Fatalf("no-client-capture rate=%v", s.UnixNoClientCaptureRate)
	}
}

func TestInvalidInputsIgnored(t *testing.T) {
	tr := New(Config{})
	tr.OnAccept(Accept{Proc: proctree.ProcessIdentity{}, PeerAddr: client, PeerPort: 1})
	tr.OnAccept(Accept{Proc: nginx, PeerPort: 1})
	tr.OnClient(Capture{Sk: 0, Peer: 1, Hash: "h"})
	if s := tr.Stats(); s.Tables.AcceptsLive != 0 || s.Tables.PendingNow != 0 {
		t.Fatalf("%+v", s.Tables)
	}
	if d := tr.JoinServer(Capture{Sk: 0, Peer: 0}); d.Joined || d.Refusal != RefusedNoClientCapture {
		t.Fatalf("%+v", d)
	}
}

// The trust gap: a compromised www-data process listens, accepts its OWN
// connection (self-connect from 127.0.0.1 with a chosen source port) and writes
// BEGIN+PARAMS to the unix socket naming it. Every OTHER proof holds (same
// generation accepted and wrote, hash matches); only the writer allowlist stops
// it.
func TestSelfAcceptForgeryByNonWebServerIsRefused(t *testing.T) {
	f := newFx()
	lo := netip.MustParseAddr("127.0.0.1")
	f.tr.OnAccept(Accept{Proc: attacker, PeerAddr: lo, PeerPort: 4444, LocalPort: 8080, BootNS: 1 * sec})
	forged := Capture{Proc: attacker, Sk: 0xC, Peer: 0xA, Ino: 7, Hash: "hf", Clen: 100, RemoteAddr: lo, RemotePort: 4444, ServerPort: 8080,
		BootNS: 2 * sec, WriterExe: "/var/www/html/uploads/x"}
	f.tr.OnClient(forged)
	d := f.tr.JoinServer(serverCap("hf", 2*sec+1))
	if d.Joined || d.Refusal != RefusedWriterNotWebServer {
		t.Fatalf("self-accept forgery by a non-web-server: %+v", d)
	}
	// the same forgery from a copied binary named nginx outside the allowlist
	f.tr.OnAccept(Accept{Proc: attacker, PeerAddr: lo, PeerPort: 4445, LocalPort: 8080, BootNS: 1 * sec})
	forged.Hash, forged.RemotePort, forged.WriterExe = "hg", 4445, "/tmp/nginx"
	f.tr.OnClient(forged)
	if d := f.tr.JoinServer(serverCap("hg", 2*sec+2)); d.Joined || d.Refusal != RefusedWriterNotWebServer {
		t.Fatalf("copied /tmp/nginx: %+v", d)
	}
	// the real, allowlisted writer still joins the very same shape
	f.tr.OnAccept(Accept{Proc: nginx, PeerAddr: lo, PeerPort: 4446, LocalPort: 8080, BootNS: 1 * sec})
	ok := Capture{Proc: nginx, Sk: 0xC, Peer: 0xA, Ino: 7, Hash: "hh", Clen: 100, RemoteAddr: lo, RemotePort: 4446, ServerPort: 8080, BootNS: 2 * sec, WriterExe: nginxExe}
	f.tr.OnClient(ok)
	d = f.tr.JoinServer(serverCap("hh", 2*sec+3))
	if !d.Joined || d.Ingress.WriterExe != nginxExe || d.Ingress.Port != 4446 {
		t.Fatalf("allowlisted writer: %+v", d)
	}
	if s := f.tr.Stats(); s.Refused.WriterNotWebServer != 2 {
		t.Fatalf("writer_not_web_server=%d want 2", s.Refused.WriterNotWebServer)
	}
}

// Queue time behind a saturated php-fpm pool is not an attack signal: a server
// read 30 s after the client write joins; 90 s is refused `expired`.
func TestDelayedServerReadStillJoins(t *testing.T) {
	f := newFx()
	f.tr.OnClient(clientCap(nginx, "h1", 51234, 2*sec))
	if d := f.tr.JoinServer(serverCap("h1", 32*sec)); !d.Joined {
		t.Fatalf("30s queue wait: %+v", d)
	}
	f.tr.OnClient(clientCap(nginx, "h2", 51234, 2*sec))
	if d := f.tr.JoinServer(serverCap("h2", 92*sec)); d.Joined || d.Refusal != RefusedExpired {
		t.Fatalf("90s: %+v", d)
	}
	// the accept-precedes-request check is evaluated at the CLIENT write time:
	// the connection closed AFTER the write but BEFORE the (late) read still joins
	f.tr.OnClose(nginx, client, 51234, 80, 5*sec)
	f.tr.OnClient(clientCap(nginx, "h3", 51234, 2*sec))
	if d := f.tr.JoinServer(serverCap("h3", 40*sec)); !d.Joined {
		t.Fatalf("closed after the client write: %+v", d)
	}
}

// A flood of never-joinable BEGIN+PARAMS-looking writes (body writes, or a
// non-web-server writer) must not evict genuine pending captures.
func TestNoiseIsEvictedBeforeGenuineCaptures(t *testing.T) {
	tr := New(Config{MaxPending: 8, MaxPerPair: 4, ClientExes: testExes})
	tr.OnAccept(Accept{Proc: nginx, PeerAddr: client, PeerPort: 51234, LocalPort: 80, BootNS: 1 * sec})
	// the table is nearly full of GENUINE captures; the oldest is the one we join
	for i := 0; i < 7; i++ {
		tr.OnClient(Capture{Proc: nginx, Sk: uint64(0xC + i), Peer: uint64(0xA + i), Ino: 7, Hash: "h" + string(rune('0'+i)), Clen: 100,
			RemoteAddr: client, RemotePort: 51234, ServerPort: 80, BootNS: 2*sec + uint64(i), WriterExe: nginxExe})
	}
	for i := 0; i < 100; i++ {
		tr.OnClient(Capture{Proc: attacker, Sk: uint64(1000 + i), Peer: 5, Ino: 7, Hash: "n", BootNS: 3 * sec, WriterExe: "/tmp/x"})
	}
	s := tr.Stats()
	if s.Tables.PendingNoiseNow > 2 || s.Tables.ClientCaptureNoise < 98 || s.Tables.PendingNow > 8 {
		t.Fatalf("noise not bounded/counted: %+v", s.Tables)
	}
	// the OLDEST genuine capture survived the flood
	if d := tr.JoinServer(Capture{Proc: pid(200, 2000), Sk: 0xA, Peer: 0xC, Ino: 7, Hash: "h0", Clen: 100, BootNS: 3*sec + 1}); !d.Joined {
		t.Fatalf("genuine capture was evicted by noise: %+v", d)
	}
}

func TestEqualInodeDifferentDeviceNeverPairs(t *testing.T) {
	f := newFx()
	c := clientCap(nginx, "h1", 51234, 2*sec)
	c.Dev = 21
	f.tr.OnClient(c)
	s := serverCap("h1", 2*sec+1)
	s.Dev = 22
	if d := f.tr.JoinServer(s); d.Joined || d.Refusal != RefusedPairMismatch {
		t.Fatalf("%+v", d)
	}
	f.tr.OnClient(c)
	s.Dev = 21
	if d := f.tr.JoinServer(s); !d.Joined {
		t.Fatalf("same dev: %+v", d)
	}
}
