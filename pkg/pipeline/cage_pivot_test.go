package pipeline

import (
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/model"
)

type stubRelay struct {
	calls int
	l     *cagepivot.Listener
}

func (s *stubRelay) CagedConnect(string, int, netip.Addr, uint16, time.Time) *cagepivot.Listener {
	s.calls++
	return s.l
}

func pivotPipeline(t *testing.T, relay RelayLookup, alerts *[]model.Alert) *Pipeline {
	t.Helper()
	old := procCgroupPath
	t.Cleanup(func() { procCgroupPath = old })
	procCgroupPath = func(pid uint64) (string, bool) {
		if pid == 100 {
			return "/xhelix.slice/xhelix-app1.slice/app1.service", true
		}
		return "/system.slice/other.service", true
	}
	cp := NewCagePivot()
	cp.Relay = relay
	return &Pipeline{
		CagePivot: cp,
		CageWorkloads: &CageWorkloadResolver{ByCgroupPath: func(p string) (string, bool) {
			if p == "/xhelix.slice/xhelix-app1.slice/app1.service" {
				return "app1", true
			}
			return "", false
		}},
		Emit: func(a model.Alert) { *alerts = append(*alerts, a) },
	}
}

func connectEv(pid uint32, dst, port string) model.Event {
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID = pid
	ev.Tags["kind"] = "net_connect"
	ev.Tags["dst_ip"] = dst
	ev.Tags["dst_port"] = port
	return ev
}

func TestEnrichCagePivotTagsUncagedLoopbackListener(t *testing.T) {
	var alerts []model.Alert
	relay := &stubRelay{l: &cagepivot.Listener{PID: 200, Comm: "socat", UID: 0, Port: 5432}}
	p := pivotPipeline(t, relay, &alerts)

	ev := connectEv(100, "127.0.0.1", "5432")
	ev.Tags["pivot_listener"] = "forged" // a sensor cannot set verdict tags
	p.enrichCagePivot(&ev)
	if ev.Tags["pivot_listener"] != "uncaged" || ev.Tags["pivot_listener_pid"] != "200" || ev.Tags["pivot_listener_comm"] != "socat" || ev.Tags["cage_workload"] != "app1" {
		t.Fatalf("missing tags: %v", ev.Tags)
	}

	// not a caged process: nothing asked, nothing tagged
	relay.calls = 0
	ev = connectEv(999, "127.0.0.1", "5432")
	ev.Tags["pivot_listener"] = "forged"
	p.enrichCagePivot(&ev)
	if relay.calls != 0 || ev.Tags["pivot_listener"] != "" {
		t.Fatalf("an uncaged process must not be looked up or tagged (calls=%d tags=%v)", relay.calls, ev.Tags)
	}
	// not a loopback destination: not asked
	ev = connectEv(100, "203.0.113.9", "443")
	p.enrichCagePivot(&ev)
	if relay.calls != 0 || ev.Tags["pivot_listener"] != "" {
		t.Fatalf("a public destination must not be looked up (calls=%d)", relay.calls)
	}
	// listener is caged (relay returns nil): no tag
	relay.l = nil
	ev = connectEv(100, "127.0.0.1", "5432")
	p.enrichCagePivot(&ev)
	if ev.Tags["pivot_listener"] != "" {
		t.Fatalf("no listener, no tag: %v", ev.Tags)
	}
}

func dnsQueryEv(t *testing.T, pid uint32, name string, qt dnsmessage.Type, at time.Time) model.Event {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: qt, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ev := model.NewEvent("ebpf.dns", model.SeverityInfo)
	ev.PID = pid
	ev.Time = at
	ev.Raw = &dnscapture.Record{Dir: dnscapture.DirQuery, Proto: dnscapture.ProtoUDP, Data: b, Proc: dnscapture.Process{PID: pid, StartBootNS: 5}, At: at}
	return ev
}

func TestObserveCageDNSTunnelAndBenign(t *testing.T) {
	var alerts []model.Alert
	p := pivotPipeline(t, &stubRelay{}, &alerts)
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	r := rand.New(rand.NewSource(9))
	label := func(n int) string {
		const a = "abcdefghijklmnopqrstuvwxyz234567"
		b := make([]byte, n)
		for i := range b {
			b[i] = a[r.Intn(len(a))]
		}
		return string(b)
	}
	// benign: a caged workload resolving the same few names
	for i := 0; i < 600; i++ {
		p.observeCageDNS(dnsQueryEv(t, 100, []string{"api.example.com", "db.example.com", "pypi.org"}[i%3], dnsmessage.TypeA, t0.Add(time.Duration(i)*100*time.Millisecond)))
	}
	if len(alerts) != 0 {
		t.Fatalf("benign DNS fired: %+v", alerts[0].Reason)
	}
	// an UNCAGED process doing the tunnel pattern is not this detector's business
	for i := 0; i < 300; i++ {
		p.observeCageDNS(dnsQueryEv(t, 999, label(40)+".t.evil.net", dnsmessage.TypeTXT, t0.Add(time.Duration(i)*100*time.Millisecond)))
	}
	if len(alerts) != 0 {
		t.Fatalf("an uncaged process fired the per-workload detector")
	}
	// the tunnel, from the caged workload
	for i := 0; i < 300; i++ {
		p.observeCageDNS(dnsQueryEv(t, 100, label(40)+"."+label(20)+".t.evil.net", dnsmessage.TypeTXT, t0.Add(time.Minute+time.Duration(i)*200*time.Millisecond)))
	}
	if len(alerts) != 1 || alerts[0].RuleID != "cage.dns_tunnel" {
		t.Fatalf("want exactly one cage.dns_tunnel alert, got %d", len(alerts))
	}
	// The raw capture record must not ride along: the alert bus cannot size or
	// snapshot it and silently drops the alert (found on a VM).
	if alerts[0].Event.Raw != nil {
		t.Fatalf("alert carries the raw DNS capture (%T): the bus would drop it", alerts[0].Event.Raw)
	}
	if alerts[0].Event.Tags["cage_workload"] != "app1" || alerts[0].Event.Tags["dnstunnel_reg_domain"] != "evil.net" {
		t.Fatalf("alert lacks identity: %v", alerts[0].Event.Tags)
	}
}
