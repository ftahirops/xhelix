package baseline

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

const allSources = UnitSigTLSNoSNI | UnitSigCDNFronting | UnitSigBeacon | UnitSigIMDSUnexpected | UnitSigIntelBadIP |
	UnitSigRevshell | UnitSigWebshell | UnitSigYara | UnitSigLolbinMedium | UnitSigLolbinHigh | UnitSigShmExec

// L1 extension: detector verdicts are recorded per destination / exec, with
// the active detector sources per window; inbound flags are not destinations.
func TestUnitSignalFlagsRecorded(t *testing.T) {
	a := newUnitAgg()
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	o := svcObs("php-fpm.service")
	o.SignalSources = allSources
	beacon := o
	beacon.Signals = UnitSigBeacon
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "203.0.113.66", "dst_port": "443", "src_port": "40000"}), beacon)
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "203.0.113.66", "dst_port": "443", "src_port": "40001"}), beacon)
	noSNI := o
	noSNI.Signals, noSNI.FlowKnown = UnitSigTLSNoSNI, true
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_close", map[string]string{"dst_ip": "198.51.100.7", "dst_port": "443", "src_port": "40002"}), noSNI)
	inbound := o
	inbound.Signals, inbound.FlowKnown, inbound.FlowInbound = UnitSigBeacon, true, true
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_bytes", map[string]string{"dst_ip": "192.0.2.9", "dst_port": "51000", "src_port": "443", "bytes": "100", "dir": "out"}), inbound)
	rs := o
	rs.ExeSHA256, rs.Signals = testSHA2, UnitSigRevshell|UnitSigLolbinHigh
	e := unitEv(at, "ebpf.proc", "proc_spawn", map[string]string{"argv": "/bin/sh -c bash -i"})
	e.Image = "/bin/sh"
	a.ObserveUnit(e, rs)

	ws := a.FlushAll()
	var parent, child *Window
	for _, w := range ws {
		if w.Subject.Version == testSHA2 {
			child = w
		} else {
			parent = w
		}
	}
	if parent == nil || child == nil {
		t.Fatalf("windows %d", len(ws))
	}
	if d := parent.NetOut["203.0.113.66|443|tcp"]; d == nil || d.Signals[tier.FlagBeacon] != 2 {
		t.Fatalf("beacon flag %+v", d)
	}
	if d := parent.NetOut["198.51.100.7|443|unknown"]; d == nil || d.Signals[tier.FlagTLSNoSNI] != 1 {
		t.Fatalf("no-sni flag %+v", parent.NetOut)
	}
	if _, ok := parent.NetOut["192.0.2.9|51000"]; ok || parent.DroppedFeatures["signal_inbound_ignored"] != 1 || hasReason(parent, "overflow:signal_inbound_ignored") {
		t.Fatalf("inbound flag became a destination: %+v %v", parent.NetOut, parent.DroppedFeatures)
	}
	if x := child.Execs[testSHA2+"|/bin/sh"]; x == nil || x.Signals[tier.FlagRevshell] != 1 || x.Signals[tier.FlagLolbinHigh] != 1 {
		t.Fatalf("exec flags %+v", child.Execs)
	}
	src := strings.Join(parent.SignalSources, ",")
	if !strings.Contains(src, tier.SourceFlagsRecorded) || !strings.Contains(src, tier.FlagBeacon) || !strings.Contains(src, tier.FlagYara) {
		t.Fatalf("sources %v", parent.SignalSources)
	}
	// Round trip through JSON (persisted form) keeps flags and sources.
	raw, _ := json.Marshal(parent)
	var back Window
	if err := json.Unmarshal(raw, &back); err != nil || back.NetOut["203.0.113.66|443|tcp"].Signals[tier.FlagBeacon] != 2 || len(back.SignalSources) == 0 {
		t.Fatalf("round trip %v %+v", err, back.SignalSources)
	}
	// A source that is off for some events is off for the window.
	a2 := newUnitAgg()
	partial := o
	partial.SignalSources = allSources &^ UnitSigBeacon
	a2.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432"}), o)
	a2.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "10.0.0.5", "dst_port": "5432"}), partial)
	if w := onlyWindow(t, a2.FlushAll()); strings.Contains(strings.Join(w.SignalSources, ","), tier.FlagBeacon) {
		t.Fatalf("intersection lost: %v", w.SignalSources)
	}
}

// Flagged items get reserved slots beyond the per-window cap.
func TestUnitFlaggedItemSurvivesCap(t *testing.T) {
	a := NewAggregator(Config{UnitLearning: true, KeepHours: 1, MaxBytes: 256 << 20})
	at := time.Date(2026, 11, 29, 10, 5, 0, 0, time.UTC)
	o := svcObs("nginx.service")
	o.SignalSources = allSources
	for i := 0; i < unitMaxNetOut+5; i++ {
		ip := net.IPv4(10, 1, byte(i/250), byte(i%250+1)).String()
		a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": ip, "dst_port": "80"}), o)
	}
	b := o
	b.Signals = UnitSigBeacon
	a.ObserveUnit(unitEv(at, "ebpf.net", "net_connect", map[string]string{"dst_ip": "203.0.113.66", "dst_port": "443"}), b)
	w := onlyWindow(t, a.FlushAll())
	if d := w.NetOut["203.0.113.66|443|unknown"]; d == nil || d.Signals[tier.FlagBeacon] != 1 {
		t.Fatal("flagged destination evicted by benign flood")
	}
	if !w.Incomplete {
		t.Fatal("overflow must still mark the window incomplete")
	}
}

type tierFixture struct {
	dir     string
	store   *Store
	bad     map[string]bool // IPs on a threat list
	env     *TierEnv
	alerts  []model.Alert
	scorer  *Scorer
	runner  *TierRunner
	logDir  string
	privIPs map[string]bool
}

func newTierFixture(t *testing.T) *tierFixture {
	t.Helper()
	f := &tierFixture{dir: t.TempDir(), bad: map[string]bool{}}
	st, err := NewStore(f.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.store = st
	f.env = newTierFixtureEnv(f)
	f.scorer = NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	f.logDir = filepath.Join(f.dir, "tier")
	l, err := tier.OpenItemLog(f.logDir, tier.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f.runner = &TierRunner{Dir: f.dir, Days: 14, Env: f.env, Log: l, Incidents: f.scorer, Emit: func(a model.Alert) { f.alerts = append(f.alerts, a) }}
	return f
}

func newTierFixtureEnv(f *tierFixture) *TierEnv {
	return &TierEnv{
		Reputation: func(ip string, names []string) *tier.Reputation {
			if f.bad[ip] {
				return &tier.Reputation{Lists: []string{"firehol_level1"}, Categories: []string{"threat"}, Strength: "strong"}
			}
			return &tier.Reputation{Strength: "none"}
		},
		DestClass: func(ip net.IP, host string, port uint16) (string, string) {
			if ip != nil && ip.IsPrivate() {
				return "private", "rfc1918"
			}
			return "unknown", ""
		},
		KnownGood:    func(string) (string, string, bool) { return "", "", false },
		HostClass:    func(string, string, uint16) string { return "" },
		CDNProvider:  func(string) string { return "" },
		Brand:        func(string) (bool, string) { return false, "" },
		IsMetadata:   func(string) bool { return false },
		PackageOwned: func(string, string) (tier.Tri, string) { return tier.Yes, "dpkg:nginx-core" },
	}
}

func unitWindow(unit, sha string, hour time.Time, sources []string) *Window {
	return &Window{Binary: unit, Subject: UnitSubject(unit, sha), Hour: hour, Events: 10, SignalSources: sources,
		ExePaths: map[string]uint64{"/usr/sbin/nginx": 10}, NetOut: map[string]*NetOutStat{}}
}

func dest(ip string, port uint16, at time.Time, flags map[string]uint64) *NetOutStat {
	return &NetOutStat{IP: ip, Port: port, Proto: "tcp", Connects: 3, BytesOut: 500, FirstSeen: at, LastSeen: at, Signals: flags}
}

var fullSources = UnitSignalNames(allSources | UnitSigRecorded)

// dnsFullSources adds the PID-attributed DNS source: a nameless public
// destination is then an OBSERVED bare IP.
var dnsFullSources = UnitSignalNames(allSources | UnitSigRecorded | UnitSigDNSAttribution)

func (f *tierFixture) write(t *testing.T, ws ...*Window) {
	t.Helper()
	f.store.WriteSync(ws)
}

func findItem(d []*ProfileDossier, key string) *TieredItem {
	for _, p := range d {
		for _, it := range p.Items {
			if it.Key == key {
				return it
			}
		}
	}
	return nil
}

// Tier run over a synthetic multi-day history: first-sight/change-only log,
// CRITICAL opens exactly one unit incident and alerts once, reputation
// changes re-tier, CRITICAL is sticky, the chain verifies.
func TestTierRunMultiDayHistory(t *testing.T) {
	f := newTierFixture(t)
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		w := unitWindow("nginx.service", testSHA, day.AddDate(0, 0, i), fullSources)
		w.NetOut["10.0.0.5|5432"] = dest("10.0.0.5", 5432, w.Hour, nil)
		w.NetOut["198.51.100.10|443"] = dest("198.51.100.10", 443, w.Hour, nil)
		w.ListenPorts = map[string]uint64{"tcp:443": 1}
		f.write(t, w)
	}
	now := day.AddDate(0, 0, 3)
	st := f.runner.Run(now)
	if len(st.Errors) != 0 || st.Units != 1 || st.Profiles != 1 || st.Items != 3 || st.Records != 3 || st.NewCritical != 0 {
		t.Fatalf("run1 %+v", st)
	}
	if st.Counts["SAFE"] != 1 || st.Counts["NEUTRAL"] != 2 {
		t.Fatalf("counts %+v", st.Counts)
	}
	// Same evidence => no new records (first sight / change only).
	if st := f.runner.Run(now.Add(time.Hour)); st.Records != 0 || len(f.alerts) != 0 {
		t.Fatalf("run2 appended %d records", st.Records)
	}

	// Day 4: a beacon to an unknown bare IP => CRITICAL.
	w := unitWindow("nginx.service", testSHA, day.AddDate(0, 0, 3), fullSources)
	w.NetOut["203.0.113.66|443|unknown"] = dest("203.0.113.66", 443, w.Hour, map[string]uint64{tier.FlagBeacon: 9})
	w.SignalSources = dnsFullSources
	f.write(t, w)
	now = day.AddDate(0, 0, 4)
	st = f.runner.Run(now)
	if st.NewCritical != 1 || st.Alerts != 1 || st.Records != 1 || st.IncidentErrors != 0 {
		t.Fatalf("run3 %+v", st)
	}
	ids, err := f.scorer.OpenLearningIncidentIDs(UnitSubject("nginx.service", testSHA2))
	if err != nil || len(ids) != 1 {
		t.Fatalf("unit incident (any sha of the unit) %v %v", ids, err)
	}
	if err := f.scorer.UnitLearningAllowed(UnitSubject("nginx.service", testSHA), now); err == nil {
		t.Fatal("CRITICAL did not freeze unit learning")
	}
	a := f.alerts[0]
	if a.RuleID != "learning.critical_item" || a.Event.Severity != model.SeverityCritical || a.Event.Tags["unit"] != "nginx.service" ||
		a.Event.Tags["item_key"] != "egress:203.0.113.66|443" || a.Event.Tags["learning_incident_id"] != ids[0] || !strings.Contains(a.Event.Tags["reasons"], "beacon_unknown_or_bare_ip") {
		t.Fatalf("alert %+v", a)
	}
	// Repeated evidence: no new alert, record or incident.
	f.write(t, func() *Window {
		w := unitWindow("nginx.service", testSHA, day.AddDate(0, 0, 4), fullSources)
		w.NetOut["203.0.113.66|443|unknown"] = dest("203.0.113.66", 443, w.Hour, map[string]uint64{tier.FlagBeacon: 9})
	w.SignalSources = dnsFullSources
		return w
	}())
	if st := f.runner.Run(now.Add(24 * time.Hour)); st.Alerts != 0 || st.Records != 0 || st.NewCritical != 0 {
		t.Fatalf("repeat %+v", st)
	}
	// A fresh runner (daemon restart) over the same log does not re-alert.
	l2, err := tier.OpenItemLog(f.logDir, tier.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r2 := &TierRunner{Dir: f.dir, Days: 14, Env: f.env, Log: l2, Incidents: f.scorer, Emit: func(a model.Alert) { f.alerts = append(f.alerts, a) }}
	if st := r2.Run(now.Add(25 * time.Hour)); st.Alerts != 0 || st.Records != 0 {
		t.Fatalf("restart re-alerted %+v", st)
	}

	// Reputation change: the unknown dest lands on a threat list => change
	// record + second item in the SAME incident (evidence appended).
	f.bad["198.51.100.10"] = true
	st = r2.Run(now.Add(26 * time.Hour))
	if st.NewCritical != 1 || st.Alerts != 1 || st.Records != 1 {
		t.Fatalf("reputation change %+v", st)
	}
	inc, _ := f.scorer.IncidentState()
	if len(inc.Records) != 1 || len(inc.Records[0].EvidenceIDs) != 2 || inc.Records[0].DetectedRule != CriticalItemRule {
		t.Fatalf("incident %+v", inc.Records)
	}
	// Sticky: reputation reverts, the item stays CRITICAL, no change record.
	f.bad["198.51.100.10"] = false
	st = r2.Run(now.Add(27 * time.Hour))
	if st.Records != 0 || st.Counts["CRITICAL"] != 2 {
		t.Fatalf("sticky %+v", st)
	}
	d, err := BuildUnitDossier(DossierOptions{Dir: f.dir, Unit: "nginx.service", Now: now.Add(27 * time.Hour), Incidents: f.scorer.OpenLearningIncidentIDs, Tier: &TierEnv{
		Reputation: f.env.Reputation, DestClass: f.env.DestClass, KnownGood: f.env.KnownGood, HostClass: f.env.HostClass, CDNProvider: f.env.CDNProvider,
		Brand: f.env.Brand, IsMetadata: f.env.IsMetadata, PackageOwned: f.env.PackageOwned, Sticky: r2.Sticky,
	}})
	if err != nil {
		t.Fatal(err)
	}
	it := findItem(d.Profiles, "egress:198.51.100.10|443")
	if it == nil || it.Tier != tier.Critical || !it.NeverAllowed {
		t.Fatalf("sticky dossier item %+v", it)
	}
	sticky := false
	for _, r := range it.Reasons {
		sticky = sticky || r.Signal == "sticky_critical"
	}
	if !sticky {
		t.Fatalf("no sticky reason %+v", it.Reasons)
	}
	p := d.Profiles[0]
	if p.Readiness.Ready || p.Readiness.TierCounts["CRITICAL"] != 2 || p.Outbound[0].Tier == tier.Untiered {
		t.Fatalf("readiness/inline %+v", p.Readiness)
	}
	// Chain verifies: 3 first-seen + 1 + 1 change records.
	v, err := tier.Verify(f.logDir)
	if err != nil || !v.OK || v.Records != 5 {
		t.Fatalf("verify %+v %v", v, err)
	}
}

// An incident that cannot be opened is retried next run (no log record),
// while the alert is not repeated within the process.
func TestTierRunIncidentFailureRetries(t *testing.T) {
	f := newTierFixture(t)
	f.runner.Incidents = nil
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, day, fullSources)
	w.NetOut["203.0.113.66|443|unknown"] = dest("203.0.113.66", 443, day, map[string]uint64{tier.FlagBeacon: 9})
	w.SignalSources = dnsFullSources
	f.write(t, w)
	st := f.runner.Run(day.AddDate(0, 0, 1))
	if st.IncidentErrors != 1 || st.Alerts != 1 || st.Records != 0 {
		t.Fatalf("%+v", st)
	}
	if f.alerts[0].Event.Tags["learning_incident_error"] == "" {
		t.Fatal("alert must say the incident is missing")
	}
	f.runner.Incidents = f.scorer
	st = f.runner.Run(day.AddDate(0, 0, 1).Add(time.Hour))
	if st.IncidentErrors != 0 || st.Alerts != 0 || st.Records != 1 {
		t.Fatalf("retry %+v", st)
	}
	if ids, _ := f.scorer.OpenLearningIncidentIDs(UnitSubject("nginx.service", testSHA)); len(ids) != 1 {
		t.Fatal("incident not opened on retry")
	}
}

// Fail closed: without an item log nothing is appended, CRITICAL is still
// handled (incident deduped by evidence ID, alert deduped in memory).
func TestTierRunWithoutLog(t *testing.T) {
	f := newTierFixture(t)
	f.runner.Log, f.runner.LogErr = nil, os.ErrInvalid
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, day, fullSources)
	w.NetOut["203.0.113.66|443|unknown"] = dest("203.0.113.66", 443, day, map[string]uint64{tier.FlagBeacon: 9})
	w.SignalSources = dnsFullSources
	f.write(t, w)
	for i := 0; i < 3; i++ {
		st := f.runner.Run(day.AddDate(0, 0, 1).Add(time.Duration(i) * time.Hour))
		if st.Records != 0 || len(st.Errors) == 0 {
			t.Fatalf("%+v", st)
		}
	}
	inc, _ := f.scorer.IncidentState()
	if len(f.alerts) != 1 || len(inc.Records) != 1 || len(inc.Records[0].EvidenceIDs) != 1 {
		t.Fatalf("alerts %d incidents %+v", len(f.alerts), inc.Records)
	}
}

// Backward compatibility: L1 windows written before L3 (no signal_sources)
// make every flag "signal unavailable" — never SAFE.
func TestTierLegacyWindowsNeverSafe(t *testing.T) {
	f := newTierFixture(t)
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, day, nil) // pre-L3
	w.NetOut["10.0.0.5|5432"] = dest("10.0.0.5", 5432, day, nil)
	f.write(t, w)
	var items []*TieredItem
	_, _, err := TierUnits(TierUnitsOptions{Dir: f.dir, Now: day.AddDate(0, 0, 1), Env: f.env}, func(_ string, ps []*ProfileDossier) {
		for _, p := range ps {
			items = append(items, p.Items...)
		}
	})
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %d", err, len(items))
	}
	if items[0].Tier == tier.Safe {
		t.Fatal("legacy window produced SAFE")
	}
	found := false
	for _, r := range items[0].Reasons {
		found = found || (r.Signal == "flags" && r.Effect == tier.EffectUnavailable && strings.Contains(r.Value, "signal unavailable"))
	}
	if !found {
		t.Fatalf("no 'signal unavailable' reason: %+v", items[0].Reasons)
	}
	// One legacy window among L3 windows still blocks SAFE for that item.
	w2 := unitWindow("nginx.service", testSHA, day.Add(time.Hour), fullSources)
	w2.NetOut["10.0.0.5|5432"] = dest("10.0.0.5", 5432, w2.Hour, nil)
	f.write(t, w2)
	items = nil
	TierUnits(TierUnitsOptions{Dir: f.dir, Now: day.AddDate(0, 0, 1), Env: f.env}, func(_ string, ps []*ProfileDossier) { items = append(items, ps[0].Items...) })
	if items[0].Tier == tier.Safe {
		t.Fatal("mixed legacy history produced SAFE")
	}
	// The legacy fixture of L0 (pre-L1 window) still decodes and is ignored.
	TestUnitBackwardCompatOldWindowFixture(t)
}

// Same-window combo: sensitive read + unknown destination => both CRITICAL;
// the same read and destination in different windows are not a combo.
func TestTierSameWindowCombo(t *testing.T) {
	f := newTierFixture(t)
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("php-fpm.service", testSHA, day, dnsFullSources) // observed bare IP
	w.NetOut["198.51.100.20|8080"] = dest("198.51.100.20", 8080, day, nil)
	w.SensitiveFiles = map[string]*FileStat{"/etc/shadow": {Class: "secret_file", Reads: 1}}
	w.FileAccess = map[string]uint64{"read:secret_file": 1}
	f.write(t, w)
	// Other unit: read and dest in different hours.
	a := unitWindow("cron.service", testSHA, day, fullSources)
	a.SensitiveFiles = map[string]*FileStat{"/etc/shadow": {Class: "secret_file", Reads: 1}}
	b := unitWindow("cron.service", testSHA, day.Add(time.Hour), fullSources)
	b.NetOut["198.51.100.20|8080"] = dest("198.51.100.20", 8080, b.Hour, nil)
	f.write(t, a, b)
	got := map[string]map[string]tier.Tier{}
	TierUnits(TierUnitsOptions{Dir: f.dir, Now: day.AddDate(0, 0, 1), Env: f.env}, func(u string, ps []*ProfileDossier) {
		got[u] = map[string]tier.Tier{}
		for _, it := range ps[0].Items {
			got[u][it.Key] = it.Tier
		}
	})
	if got["php-fpm.service"]["egress:198.51.100.20|8080"] != tier.Critical || got["php-fpm.service"]["file:/etc/shadow"] != tier.Critical || got["php-fpm.service"]["file_class:read:secret_file"] != tier.Critical {
		t.Fatalf("combo %+v", got["php-fpm.service"])
	}
	if got["cron.service"]["egress:198.51.100.20|8080"] == tier.Critical || got["cron.service"]["file:/etc/shadow"] == tier.Critical {
		t.Fatalf("cross-window combo %+v", got["cron.service"])
	}
}

// Exec items: revshell in a child profile is CRITICAL and visible through
// the parent's child execs.
func TestTierExecFlagsAndChildExecs(t *testing.T) {
	f := newTierFixture(t)
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	parent := unitWindow("php-fpm.service", testSHA, day, fullSources)
	child := unitWindow("php-fpm.service", testSHA2, day, fullSources)
	child.ExePaths = map[string]uint64{"/bin/sh": 1}
	child.Execs = map[string]*ExecStat{testSHA2 + "|/bin/sh": {SHA256: testSHA2, Path: "/bin/sh", Count: 1, ParentSHAs: []string{testSHA}, Signals: map[string]uint64{tier.FlagRevshell: 1}}}
	f.write(t, parent, child)
	d, err := BuildUnitDossier(DossierOptions{Dir: f.dir, Unit: "php-fpm.service", Now: day.AddDate(0, 0, 1), Incidents: noIncidents, Tier: f.env})
	if err != nil {
		t.Fatal(err)
	}
	var par *ProfileDossier
	for _, p := range d.Profiles {
		if p.Readiness.SHA256 == testSHA {
			par = p
		}
	}
	if par == nil || len(par.ChildExecs) != 1 || par.ChildExecs[0].Tier != tier.Critical {
		t.Fatalf("child exec tier %+v", par)
	}
}

func TestCriticalItemIncidentValidation(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	ev := CriticalItemEvidenceID("nginx.service", "beacon_unknown_or_bare_ip")
	if _, err := s.RestrictCriticalItem("nginx", ev, time.Now()); err == nil {
		t.Fatal("non-service unit accepted")
	}
	if _, err := s.RestrictCriticalItem("nginx.service", "critical-item:zz", time.Now()); err == nil {
		t.Fatal("bad evidence accepted")
	}
	r1, err := s.RestrictCriticalItem("nginx.service", ev, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.RestrictCriticalItem("nginx.service", ev, time.Now())
	if err != nil || r2.ID != r1.ID || len(r2.EvidenceIDs) != 1 {
		t.Fatalf("dedupe %+v %v", r2, err)
	}
	// Persisted state reloads and validates (new detector rule accepted).
	s2 := NewScorer(ScorerConfig{BaselineDir: s.cfg.BaselineDir})
	if ids, err := s2.OpenLearningIncidentIDs(UnitSubject("nginx.service", testSHA)); err != nil || len(ids) != 1 {
		t.Fatalf("reload %v %v", ids, err)
	}
	if ids, _ := s2.OpenLearningIncidentIDs(UnitSubject("sshd.service", testSHA)); len(ids) != 0 {
		t.Fatal("incident leaked to another unit")
	}
}

func comboTiers(t *testing.T, f *tierFixture, day time.Time) map[string]tier.Tier {
	t.Helper()
	got := map[string]tier.Tier{}
	TierUnits(TierUnitsOptions{Dir: f.dir, Now: day.AddDate(0, 0, 1), Env: f.env}, func(u string, ps []*ProfileDossier) {
		for _, it := range ps[0].Items {
			got[it.Key] = it.Tier
		}
	})
	return got
}

func comboWindow(sources []string, day time.Time, names []string) *Window {
	w := unitWindow("php-fpm.service", testSHA, day, sources)
	d := dest("198.51.100.20", 443, day, nil)
	d.Names = names
	w.NetOut["198.51.100.20|443"] = d
	w.SensitiveFiles = map[string]*FileStat{"/etc/shadow": {Class: "secret_file", Reads: 1}}
	return w
}

// Review fix 1b: a sensitive read + unknown-but-NAMED destination (no weak
// name evidence) is WARN; with an observed weak name (NRD) or an observed
// bare IP it is CRITICAL; without a known-good oracle it is never CRITICAL.
func TestTierSameWindowComboNeedsObservedEvidence(t *testing.T) {
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	// named, plain reputation -> WARN
	f := newTierFixture(t)
	f.write(t, comboWindow(dnsFullSources, day, []string{"api.wordpress.org"}))
	got := comboTiers(t, f, day)
	if got["egress:198.51.100.20|443"] == tier.Critical || got["file:/etc/shadow"] != tier.Warn {
		t.Fatalf("named unknown dest: %+v", got)
	}
	// named, NRD -> CRITICAL
	f = newTierFixture(t)
	f.env.Reputation = func(ip string, names []string) *tier.Reputation {
		return &tier.Reputation{NRD: true, Lists: []string{"nrd"}, Strength: "weak"}
	}
	f.write(t, comboWindow(dnsFullSources, day, []string{"x7f3.example.top"}))
	if got := comboTiers(t, f, day); got["file:/etc/shadow"] != tier.Critical {
		t.Fatalf("NRD unknown dest: %+v", got)
	}
	// bare IP but no DNS attribution in the window -> not established -> WARN
	f = newTierFixture(t)
	f.write(t, comboWindow(fullSources, day, nil))
	if got := comboTiers(t, f, day); got["file:/etc/shadow"] == tier.Critical {
		t.Fatalf("unestablished bare IP: %+v", got)
	}
	// no known-good oracle: never CRITICAL
	f = newTierFixture(t)
	f.env.KnownGood = nil
	f.env.Reputation = func(ip string, names []string) *tier.Reputation { return &tier.Reputation{NRD: true, Strength: "weak"} }
	f.write(t, comboWindow(dnsFullSources, day, nil))
	if got := comboTiers(t, f, day); got["file:/etc/shadow"] == tier.Critical {
		t.Fatalf("no known-good oracle: %+v", got)
	}
}
