package baseline

import (
	"strings"
	"testing"
	"time"
)

// Review finding 3 (P0): TCP and UDP to the same ip:port are two destinations.

func feedBytes(a *Aggregator, at time.Time, proto, bytes string) {
	o := svcObs("nginx.service")
	o.FlowKnown = true
	tags := map[string]string{"dst_ip": "192.0.2.10", "dst_port": "443", "src_port": "40000", "bytes": bytes, "dir": "out"}
	if proto != "" {
		tags["protocol"] = proto
	}
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bytes", tags), o)
}

func assertTwoTransports(t *testing.T, w *Window) {
	t.Helper()
	tcp, udp := w.NetOut["192.0.2.10|443|tcp"], w.NetOut["192.0.2.10|443|udp"]
	if len(w.NetOut) != 2 || tcp == nil || udp == nil {
		t.Fatalf("want exactly one tcp and one udp record, got %d: %v", len(w.NetOut), w.NetOut)
	}
	if tcp.BytesOut != 120 || tcp.Transport != "tcp" || tcp.Proto != "tcp" {
		t.Fatalf("tcp record %+v", tcp)
	}
	if udp.BytesOut != 120 || udp.Transport != "udp" || udp.Proto != "udp" {
		t.Fatalf("udp record %+v", udp)
	}
}

func TestTCPAndUDPToSameIPPortStayDistinctUDPFirst(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 12, 25, 10, 5, 0, 0, time.UTC)
	feedBytes(a, at, "udp", "120")
	feedBytes(a, at.Add(time.Second), "tcp", "120")
	assertTwoTransports(t, onlyWindow(t, a.FlushAll()))
}

func TestTCPAndUDPToSameIPPortStayDistinctTCPFirst(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 12, 25, 10, 5, 0, 0, time.UTC)
	feedBytes(a, at, "tcp", "120")
	feedBytes(a, at.Add(time.Second), "udp", "120")
	assertTwoTransports(t, onlyWindow(t, a.FlushAll()))
}

// A byte record that names no protocol is never assigned one: it is its own
// "unknown" record, not folded into whichever record exists.
func TestBytesWithoutProtocolAreNotFoldedIntoTCPOrUDP(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 12, 25, 10, 5, 0, 0, time.UTC)
	feedBytes(a, at, "udp", "120")
	feedBytes(a, at.Add(time.Second), "", "7")
	w := onlyWindow(t, a.FlushAll())
	if len(w.NetOut) != 2 || w.NetOut["192.0.2.10|443|udp"].BytesOut != 120 || w.NetOut["192.0.2.10|443|unknown"] == nil || w.NetOut["192.0.2.10|443|unknown"].BytesOut != 7 {
		t.Fatalf("%v", w.NetOut)
	}
}

// Across a window boundary and merged in the dossier: two independent
// DestSummary records and two review items, in either order, and the dossier
// never prefers TCP.
func TestTCPAndUDPAcrossWindowsStayDistinctInDossier(t *testing.T) {
	for _, order := range [][2]string{{"udp", "tcp"}, {"tcp", "udp"}} {
		dir := t.TempDir()
		st, err := NewStore(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		hour := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		a := newUnitAgg()
		for i, proto := range order {
			h := hour.AddDate(0, 0, i)
			feedBytes(a, h.Add(5*time.Minute), proto, "120")
			st.WriteSync(a.FlushReady(h.Add(3 * time.Hour)))
		}
		st.Stop()
		env := newTierFixtureEnv(&tierFixture{bad: map[string]bool{}})
		d, err := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: hour.AddDate(0, 0, 4), Incidents: noIncidents, Tier: env})
		if err != nil {
			t.Fatal(err)
		}
		p := d.Profiles[0]
		if len(p.Outbound) != 2 {
			t.Fatalf("%v: want two outbound records, got %+v", order, p.Outbound)
		}
		by := map[string]*DestSummary{}
		for _, o := range p.Outbound {
			by[o.Transport] = o
		}
		if by["tcp"] == nil || by["udp"] == nil || by["tcp"].BytesOut != 120 || by["udp"].BytesOut != 120 || by["tcp"].Proto != "tcp" || by["udp"].Proto != "udp" {
			t.Fatalf("%v: %+v", order, p.Outbound)
		}
		keys := map[string]bool{}
		for _, it := range p.Items {
			keys[it.Key] = true
		}
		if !keys["egress:192.0.2.10|443|tcp"] || !keys["egress:192.0.2.10|443|udp"] {
			t.Fatalf("%v: review items %v", order, keys)
		}
	}
}

// An unknown-transport record (bare connect() syscall) next to a record whose
// transport an event named adds no review item of its own, but stays visible
// in the dossier. Alone, it IS an item (never silently dropped).
func TestUnknownTransportRecordItems(t *testing.T) {
	dir := t.TempDir()
	st, _ := NewStore(dir, nil)
	hour := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	a := newUnitAgg()
	o := svcObs("nginx.service")
	a.ObserveUnit(unitEv(hour.Add(time.Minute), "ebpf.net", "net_connect", map[string]string{"dst_ip": "192.0.2.10", "dst_port": "443"}), o)
	a.ObserveUnit(unitEv(hour.Add(time.Minute), "ebpf.net", "net_connect", map[string]string{"dst_ip": "192.0.2.11", "dst_port": "443"}), o)
	feedBytes(a, hour.Add(2*time.Minute), "udp", "5")
	st.WriteSync(a.FlushReady(hour.Add(3 * time.Hour)))
	st.Stop()
	env := newTierFixtureEnv(&tierFixture{bad: map[string]bool{}})
	d, err := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: hour.AddDate(0, 0, 1), Incidents: noIncidents, Tier: env})
	if err != nil {
		t.Fatal(err)
	}
	p := d.Profiles[0]
	if len(p.Outbound) != 3 {
		t.Fatalf("dossier must keep all three records: %+v", p.Outbound)
	}
	keys := map[string]bool{}
	for _, it := range p.Items {
		if strings.HasPrefix(it.Key, "egress:") {
			keys[it.Key] = true
		}
	}
	if keys["egress:192.0.2.10|443|unknown"] || !keys["egress:192.0.2.10|443|udp"] || !keys["egress:192.0.2.11|443|unknown"] || len(keys) != 2 {
		t.Fatalf("items %v", keys)
	}
}

// Records written before transport was part of the key stay legacy evidence:
// they keep the legacy item key, are labelled, and the dossier never picks
// TCP over UDP when old windows disagree.
func TestLegacyRecordsAreLabelledAndNeverGuessed(t *testing.T) {
	dir := t.TempDir()
	st, _ := NewStore(dir, nil)
	hour := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for i, proto := range []string{"udp", "tcp"} {
		w := unitWindow("nginx.service", testSHA, hour.AddDate(0, 0, i), fullSources)
		d := dest("192.0.2.10", 443, w.Hour, nil)
		d.Proto = proto // legacy: no Transport, key without it
		w.NetOut["192.0.2.10|443"] = d
		st.WriteSync([]*Window{w})
	}
	st.Stop()
	env := newTierFixtureEnv(&tierFixture{bad: map[string]bool{}})
	d, err := BuildUnitDossier(DossierOptions{Dir: dir, Unit: "nginx.service", Now: hour.AddDate(0, 0, 4), Incidents: noIncidents, Tier: env})
	if err != nil {
		t.Fatal(err)
	}
	p := d.Profiles[0]
	if len(p.Outbound) != 1 || p.Outbound[0].Transport != TransportLegacy || p.Outbound[0].Proto != "" {
		t.Fatalf("legacy windows that disagree must surface with no protocol: %+v", p.Outbound)
	}
	if len(p.Items) != 1 || p.Items[0].Key != "egress:192.0.2.10|443" || p.Items[0].Evidence["transport"] != TransportLegacy {
		t.Fatalf("legacy item key/label: %+v", p.Items)
	}
}

// Protocol-specific denial judgement: a UDP denial is dropped from learning
// without dropping the TCP record of the same ip:port, and vice versa.
func TestPruneDeniedIsPerTransport(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 5, 0, 0, time.UTC)
	const path = "/xhelix.slice/xhelix-project1.slice/app.service"
	judge := fakeJudge{proto: map[string]bool{"project1|192.0.2.10|443|udp": true}}
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, WorkloadResolver: testResolver, DenyJudge: func() DenyJudge { return judge }})
	o := denyObs(path)
	o.FlowKnown = true
	for _, proto := range []string{"tcp", "udp"} {
		a.ObserveUnit(unitEv(at, "ebpf.net", "net_bytes", map[string]string{"dst_ip": "192.0.2.10", "dst_port": "443", "src_port": "40000", "bytes": "9", "dir": "out", "protocol": proto}), o)
	}
	w := onlyWindow(t, a.FlushAll())
	if w.NetOut["192.0.2.10|443|tcp"] == nil || w.NetOut["192.0.2.10|443|udp"] != nil {
		t.Fatalf("only the denied UDP tuple may be dropped: %v", w.NetOut)
	}
	if w.DeniedNotLearned["192.0.2.10|443|udp"] == 0 {
		t.Fatalf("the dropped UDP attempt must stay visible: %v", w.DeniedNotLearned)
	}
}
