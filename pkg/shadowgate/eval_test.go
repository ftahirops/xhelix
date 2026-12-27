package shadowgate

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/tier"
)

func TestEvalTable(t *testing.T) {
	ev, err := NewEvaluator(testPolicy(time.Now(), nil))
	if err != nil {
		t.Fatal(err)
	}
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	cases := []struct {
		name string
		o    Observation
		res  Result
		key  string
		mark string
	}{
		// egress
		{"egress exact tcp", Observation{Kind: KindEgress, Addr: a("10.0.0.5"), Port: 5432, Proto: protoTCP}, Allowed, "", ""},
		{"egress udp entry", Observation{Kind: KindEgress, Addr: a("198.51.100.7"), Port: 53, Proto: protoUDP}, Allowed, "", ""},
		{"egress wrong proto", Observation{Kind: KindEgress, Addr: a("10.0.0.5"), Port: 5432, Proto: protoUDP}, WouldBlock, "egress:10.0.0.5|5432", ""},
		{"egress wrong port", Observation{Kind: KindEgress, Addr: a("10.0.0.5"), Port: 5433, Proto: protoTCP}, WouldBlock, "egress:10.0.0.5|5433", ""},
		{"egress near-miss ip (neighbour in /24)", Observation{Kind: KindEgress, Addr: a("10.0.0.6"), Port: 5432, Proto: protoTCP}, WouldBlock, "egress:10.0.0.6|5432", ""},
		{"egress mapped ipv6 equals v4", Observation{Kind: KindEgress, Addr: a("::ffff:10.0.0.5"), Port: 5432, Proto: protoTCP}, Allowed, "", ""},
		{"egress mapped ipv6 of other ip", Observation{Kind: KindEgress, Addr: a("::ffff:10.0.0.9"), Port: 5432, Proto: protoTCP}, WouldBlock, "egress:10.0.0.9|5432", ""},
		{"egress ipv6 exact", Observation{Kind: KindEgress, Addr: a("2001:db8::1"), Port: 443, Proto: protoTCP}, Allowed, "", ""},
		{"egress ipv6 neighbour", Observation{Kind: KindEgress, Addr: a("2001:db8::2"), Port: 443, Proto: protoTCP}, WouldBlock, "egress:2001:db8::2|443", ""},
		{"egress zone stripped", Observation{Kind: KindEgress, Addr: a("fe80::1%eth0"), Port: 443, Proto: protoTCP}, WouldBlock, "egress:fe80::1|443", ""},
		{"egress unknown proto allowed by tcp entry", Observation{Kind: KindEgress, Addr: a("10.0.0.5"), Port: 5432}, AllowedAmbiguousProto, "", ""},
		{"egress unknown proto not listed", Observation{Kind: KindEgress, Addr: a("10.9.9.9"), Port: 5432}, WouldBlock, "egress:10.9.9.9|5432", ""},
		{"egress rejected item is expected", Observation{Kind: KindEgress, Addr: a("203.0.113.9"), Port: 25, Proto: protoTCP}, ExpectedBlock, "egress:203.0.113.9|25", cagepolicy.MarkerExplicitDeny},
		{"egress rejected item mapped spelling", Observation{Kind: KindEgress, Addr: a("::ffff:203.0.113.9"), Port: 25, Proto: protoUDP}, ExpectedBlock, "egress:203.0.113.9|25", cagepolicy.MarkerExplicitDeny},
		{"egress deferred item is NOT expected", Observation{Kind: KindEgress, Addr: a("203.0.113.77"), Port: 443, Proto: protoTCP}, WouldBlock, "egress:203.0.113.77|443", cagepolicy.MarkerLearnBlock},
		{"egress invalid addr", Observation{Kind: KindEgress, Port: 443, Proto: protoTCP}, Unattributed, "", ""},
		{"egress port zero", Observation{Kind: KindEgress, Addr: a("10.0.0.5"), Proto: protoTCP}, Unattributed, "", ""},
		// exec
		{"exec exact", Observation{Kind: KindExec, SHA: tSHA, Path: "/usr/bin/worker"}, Allowed, "", ""},
		{"exec same sha different path", Observation{Kind: KindExec, SHA: tSHA, Path: "/tmp/worker"}, WouldBlock, "exec:" + tSHA + "|/tmp/worker", ""},
		{"exec other sha same path", Observation{Kind: KindExec, SHA: tOtherSHA, Path: "/usr/bin/worker"}, WouldBlock, "exec:" + tOtherSHA + "|/usr/bin/worker", ""},
		{"exec rejected item", Observation{Kind: KindExec, SHA: tOtherSHA, Path: "/bin/sh"}, ExpectedBlock, "exec:" + tOtherSHA + "|/bin/sh", cagepolicy.MarkerExplicitDeny},
		{"exec rejected item uncleaned path", Observation{Kind: KindExec, SHA: tOtherSHA, Path: "/bin/../bin/sh"}, ExpectedBlock, "exec:" + tOtherSHA + "|/bin/../bin/sh", cagepolicy.MarkerExplicitDeny},
		{"exec no sha", Observation{Kind: KindExec, Path: "/usr/bin/worker"}, Unattributed, "", ""},
		{"exec no path", Observation{Kind: KindExec, SHA: tSHA}, Unattributed, "", ""},
		// listen
		{"listen exact", Observation{Kind: KindListen, Port: 8080, Proto: protoTCP}, Allowed, "", ""},
		{"listen accept exact", Observation{Kind: KindListen, Port: 8080, Proto: protoTCP, Accept: true, PeerIP: "198.51.100.1"}, Allowed, "", ""},
		{"listen wrong proto", Observation{Kind: KindListen, Port: 8080, Proto: protoUDP}, WouldBlock, "listen:udp:8080", ""},
		{"listen wrong port", Observation{Kind: KindListen, Port: 8081, Proto: protoTCP}, WouldBlock, "listen:tcp:8081", ""},
		{"listen bind of peer-scoped rejected port is not explained", Observation{Kind: KindListen, Port: 22, Proto: protoTCP}, WouldBlock, "listen:tcp:22", ""},
		{"listen accept from rejected peer class is expected", Observation{Kind: KindListen, Port: 22, Proto: protoTCP, Accept: true, PeerIP: "198.51.100.1"}, ExpectedBlock, "listen:tcp:22", cagepolicy.MarkerExplicitDeny},
		{"listen accept from other peer class is not explained", Observation{Kind: KindListen, Port: 22, Proto: protoTCP, Accept: true, PeerIP: "10.1.2.3"}, WouldBlock, "listen:tcp:22", ""},
		{"listen port zero", Observation{Kind: KindListen, Proto: protoTCP}, Unattributed, "", ""},
		// file write
		{"file write by class", Observation{Kind: KindFileWrite, Class: "app_data", FilePath: "/srv/x"}, Allowed, "", ""},
		{"file write exact path (op any)", Observation{Kind: KindFileWrite, Class: "unclassified", FilePath: "/var/log/worker.log"}, Allowed, "", ""},
		{"file read-only entry does not allow a write", Observation{Kind: KindFileWrite, Class: "unclassified", FilePath: "/etc/worker.conf"}, WouldBlock, "file:/etc/worker.conf", ""},
		{"file write other class", Observation{Kind: KindFileWrite, Class: "ssh_keys", FilePath: "/root/.ssh/authorized_keys"}, WouldBlock, "file_class:write:ssh_keys", ""},
		{"file no path", Observation{Kind: KindFileWrite, Class: "app_data"}, Unattributed, "", ""},
		{"unknown kind", Observation{Kind: "bogus"}, Unattributed, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := ev.Eval(c.o)
			if v.Result != c.res || v.Key != c.key || v.Marker != c.mark {
				t.Fatalf("got %+v want result=%d key=%q marker=%q", v, c.res, c.key, c.mark)
			}
		})
	}
}

func TestEvalDenyWinsOverAllow(t *testing.T) {
	// a (hand-built, hash-sealed) policy that lists the same behaviour as
	// allowed AND rejected: the evaluator must never allow it
	p := testPolicy(time.Now(), func(p *cagepolicy.Policy) {
		p.NotAllowed = append(p.NotAllowed,
			cagepolicy.Denied{ItemID: "x1", Kind: tier.KindEgress, Key: "egress:10.0.0.5|5432", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny},
			cagepolicy.Denied{ItemID: "x2", Kind: tier.KindExec, Key: "exec:" + tSHA + "|/usr/bin/worker", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny},
			cagepolicy.Denied{ItemID: "x3", Kind: tier.KindFile, Key: "file_class:write:app_data", Tier: tier.Warn, Marker: cagepolicy.MarkerExplicitDeny})
	})
	ev, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []Observation{
		{Kind: KindEgress, Addr: netip.MustParseAddr("10.0.0.5"), Port: 5432, Proto: protoTCP},
		{Kind: KindExec, SHA: tSHA, Path: "/usr/bin/worker"},
		{Kind: KindFileWrite, Class: "app_data", FilePath: "/srv/x"},
	} {
		if v := ev.Eval(o); v.Result != ExpectedBlock {
			t.Fatalf("deny must win: %+v -> %+v", o, v)
		}
	}
}

func TestEvaluatorCannotShadowAndCritical(t *testing.T) {
	ev, err := NewEvaluator(testPolicy(time.Now(), nil))
	if err != nil || len(ev.CannotShadow) != 0 || ev.Critical != 0 {
		t.Fatalf("clean policy: %v %+v", err, ev)
	}
	p := testPolicy(time.Now(), func(p *cagepolicy.Policy) {
		p.EgressNamed = []cagepolicy.NamedAllow{{Name: "api.example.com", Port: 443, Proto: "tcp", Basis: basis(tier.Neutral)}}
		p.Records = []cagepolicy.RecordAllow{{Kind: tier.KindDB, Key: "db:pg|select|users", Basis: basis(tier.Neutral)}}
		p.Listen = append(p.Listen, cagepolicy.ListenAllow{Proto: "tcp", Port: 9000, PeerClass: "loopback", Basis: basis(tier.Safe)})
		p.Egress[0].Basis = basis(tier.Critical)
	})
	ev, err = NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}
	// the named entry (no resolved-address source wired) and the record-only
	// item stay visible gaps; the peer-scoped listener is judged since the
	// peer-aware shadow (see named_peer_test.go)
	if len(ev.CannotShadow) != 2 || ev.Critical != 1 {
		t.Fatalf("cannot_shadow=%v critical=%d", ev.CannotShadow, ev.Critical)
	}
	// the peer-scoped listen is NOT loaded as a peer-less port allow (that
	// would widen it): a peer of another class is blocked
	if v := ev.Eval(Observation{Kind: KindListen, Port: 9000, Proto: protoTCP, Accept: true, PeerIP: "8.8.8.8"}); v.Result != WouldBlock {
		t.Fatalf("peer-scoped listen widened: %+v", v)
	}
}

func TestEvaluatorRefusesTamperedPolicy(t *testing.T) {
	p := testPolicy(time.Now(), nil)
	p.Egress[0].Port = 9999 // hash no longer matches
	if _, err := NewEvaluator(p); err == nil {
		t.Fatal("a policy whose hash does not verify must never be shadowed")
	}
}

func TestCannotShadowTextIsSanitised(t *testing.T) {
	p := testPolicy(time.Now(), func(p *cagepolicy.Policy) {
		p.EgressNamed = []cagepolicy.NamedAllow{{Name: "evil\x1b[31m.example\u202e.com", Port: 443, Proto: "tcp", Basis: basis(tier.Neutral)}}
	})
	ev, err := NewEvaluator(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(ev.CannotShadow[0], 0x1b) {
		t.Fatalf("ESC survived: %q", ev.CannotShadow[0])
	}
}
