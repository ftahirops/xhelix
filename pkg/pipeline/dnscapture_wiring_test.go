package pipeline

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/model"
)

func dnsMsg(t *testing.T, id uint16, response bool, name string, ip string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: response})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	if response {
		_ = b.StartAnswers()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 30},
			dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func dnsEvent(kind string, pid uint32, start uint64, dir dnscapture.Dir, data []byte, at time.Time) model.Event {
	ev := kev("ebpf.dns", kind, pid, start, nil)
	ev.Time = at
	ev.Raw = &dnscapture.Record{Dir: dir, Proto: dnscapture.ProtoUDP, SockID: 0xabc, LocalPort: 41000,
		Peer: netip.MustParseAddr("127.0.0.53"), PeerPort: 53, PeerKnown: true, Total: uint32(len(data)), Data: data,
		Proc: dnscapture.Process{PID: pid, StartBootNS: start, CGroupID: 50}, At: at}
	return ev
}

// Phase L2.5 end to end in the pipeline: an attributed answer names the
// next connect of the SAME process generation, sets dns_attribution only for
// that generation, and the capture events themselves are consumed.
func TestDNSCaptureNamesConnectAndSetsAttribution(t *testing.T) {
	p, _ := unitPipelineFixture(t)
	tr := dnscapture.New(dnscapture.Config{})
	p.DNSCapture = tr
	p.UnitDNSAttribution = func(ev model.Event) bool {
		var start uint64
		if ev.KernelIdentity != nil {
			start = ev.KernelIdentity.StartBootNS
		}
		return tr.Observed(dnscapture.Process{PID: ev.PID, StartBootNS: start}, ev.Time)
	}
	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()

	// Unsolicited (spoofed) response first: must not name anything.
	p.Handle(ctx, dnsEvent("dns_answer", 101, 200, dnscapture.DirAnswer, dnsMsg(t, 9, true, "evil.example.", "203.0.113.66"), at))
	if tr.Observed(dnscapture.Process{PID: 101, StartBootNS: 200}, at) {
		t.Fatal("unsolicited response made the process observed")
	}
	p.Handle(ctx, dnsEvent("dns_query", 101, 200, dnscapture.DirQuery, dnsMsg(t, 7, false, "api.example.com.", ""), at))
	p.Handle(ctx, dnsEvent("dns_answer", 101, 200, dnscapture.DirAnswer, dnsMsg(t, 7, true, "api.example.com.", "203.0.113.10"), at))
	if st := tr.Stats(); st.Accepted != 1 || st.Unsolicited != 1 {
		t.Fatalf("tracker stats %+v", st)
	}
	if p.ConnTable.Stats().Live != 0 {
		t.Fatal("dns capture events must not create flows")
	}

	connect := func(pid uint32, start uint64, ip string) model.Event {
		ev := kev("ebpf.net", "net_connect", pid, start, map[string]string{"dst_ip": ip, "dst_port": "443", "src_port": "50000"})
		ev.Time = at.Add(time.Second)
		return ev
	}
	ev := connect(101, 200, "203.0.113.10")
	p.Handle(ctx, ev)
	c, ok := p.ConnTable.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: 50000, DstAddr: netip.MustParseAddr("203.0.113.10"), DstPort: 443})
	if !ok || c.DNSName != "api.example.com" {
		t.Fatalf("connect not named: ok=%v name=%q", ok, c.DNSName)
	}
	if obs := p.unitObservation(ev); obs.SignalSources&baseline.UnitSigDNSAttribution == 0 || obs.DNSName != "api.example.com" {
		t.Fatalf("resolving process: bit=%v name=%q", obs.SignalSources&baseline.UnitSigDNSAttribution != 0, obs.DNSName)
	}
	// Direct-to-IP connect by the same observed process: bit set, no name.
	direct := connect(101, 200, "198.51.100.99")
	if obs := p.unitObservation(direct); obs.SignalSources&baseline.UnitSigDNSAttribution == 0 || obs.DNSName != "" {
		t.Fatalf("direct connect: %+v", obs)
	}
	// Another process (never resolved via the captured path): unavailable.
	if obs := p.unitObservation(connect(300, 900, "203.0.113.10")); obs.SignalSources&baseline.UnitSigDNSAttribution != 0 {
		t.Fatal("unobserved process got dns_attribution")
	}
	// Non-applicable events (private destination, exec) never narrow the bit.
	if obs := p.unitObservation(connect(300, 900, "10.0.0.5")); obs.SignalSources&baseline.UnitSigDNSAttribution == 0 {
		t.Fatal("private destination narrowed the window bit")
	}
	if obs := p.unitObservation(kev("ebpf.proc", "proc_spawn", 300, 900, nil)); obs.SignalSources&baseline.UnitSigDNSAttribution == 0 {
		t.Fatal("non-network event narrowed the window bit")
	}
	// Capture loss blanks attribution.
	tr.NoteLoss(at.Add(2 * time.Second))
	late := connect(101, 200, "198.51.100.99")
	late.Time = at.Add(3 * time.Second)
	if obs := p.unitObservation(late); obs.SignalSources&baseline.UnitSigDNSAttribution != 0 {
		t.Fatal("attribution survived a capture loss")
	}
}

// Review fix 4: a process generation over its name-hint quota loses only its
// own attribution; another process stays observed and no global loss is noted.
func TestDNSHintQuotaInvalidatesOnlyFlooder(t *testing.T) {
	p, _ := unitPipelineFixture(t)
	tr := dnscapture.New(dnscapture.Config{})
	p.DNSCapture = tr
	p.ConnTable.SetDNSHintQuota(2)
	at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	resolve := func(pid uint32, start uint64, id uint16, name, ip string) {
		p.Handle(ctx, dnsEvent("dns_query", pid, start, dnscapture.DirQuery, dnsMsg(t, id, false, name, ""), at))
		p.Handle(ctx, dnsEvent("dns_answer", pid, start, dnscapture.DirAnswer, dnsMsg(t, id, true, name, ip), at))
	}
	resolve(102, 300, 1, "ok.example.com.", "203.0.113.50")
	for i := 0; i < 5; i++ {
		resolve(101, 200, uint16(10+i), "f"+string(rune('a'+i))+".example.com.", netip.AddrFrom4([4]byte{203, 0, 113, byte(100 + i)}).String())
	}
	flooder, victim := dnscapture.Process{PID: 101, StartBootNS: 200}, dnscapture.Process{PID: 102, StartBootNS: 300}
	if tr.Observed(flooder, at.Add(time.Second)) {
		t.Fatal("flooder over its hint quota is still observed")
	}
	if !tr.Observed(victim, at.Add(time.Second)) {
		t.Fatal("flooder blanked another process's attribution")
	}
	if st := tr.Stats(); st.LossEvents != 0 {
		t.Fatalf("per-process overflow raised global loss: %+v", st)
	}
	if st := p.ConnTable.Stats(); st.DNSHintOverQuota == 0 || st.DNSHintEvicted != 0 {
		t.Fatalf("conn stats %+v", st)
	}
}
