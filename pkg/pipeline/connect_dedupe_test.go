package pipeline

import (
	"context"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/beacon"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/egressledger"
	"github.com/xhelix/xhelix/pkg/flowstats"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/rules"
)

// One TCP connect() produces TWO raw net_connect records: the sys_enter_connect
// tracepoint (no src_port, no local_ip) and the kprobe/tcp_connect record (src_port
// and local_ip). These tests replay real-shaped pairs through Handle.

var dedupeT0 = time.Now().UTC().Truncate(time.Second)

type connSpec struct {
	pid, tid  uint32
	start, ns uint64
	comm      string
	dst       string
	port      string
	extra     map[string]string
	container string
}

func (c connSpec) base(at time.Time) model.Event {
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Time = at
	e.PID, e.TID = c.pid, c.tid
	if e.TID == 0 {
		e.TID = c.pid
	}
	e.Comm = c.comm
	e.Container = c.container
	e.Image = "/usr/bin/" + c.comm
	start := c.start
	if start == 0 {
		start = 1000 + uint64(c.pid)
	}
	e.KernelIdentity = &model.KernelIdentity{Observed: true, EventBootNS: uint64(at.UnixNano()), StartBootNS: start, PIDNamespaceID: c.ns}
	e.Tags["kind"] = "net_connect"
	e.Tags["outbound"] = "true"
	e.Tags["dst_ip"] = c.dst
	e.Tags["dst_port"] = c.port
	if c.dst != "" && c.dst[0] != '1' && c.dst[0] != '2' && c.dst[0] != '8' && c.dst[0] != '9' && c.dst[0] != '4' && c.dst[0] != '5' {
		e.Tags["family"] = "inet6"
	} else {
		e.Tags["family"] = "inet"
	}
	for k, v := range c.extra {
		e.Tags[k] = v
	}
	return e
}

// tp is the sys_enter_connect tracepoint record (no src_port / local_ip).
func (c connSpec) tp(at time.Time) model.Event { return c.base(at) }

// kp is the kprobe/tcp_connect record (src_port + local_ip).
func (c connSpec) kp(at time.Time, sport string) model.Event {
	e := c.base(at)
	e.Tags["src_port"] = sport
	e.Tags["local_ip"] = "10.0.0.5"
	return e
}

type alertCounter struct {
	mu   sync.Mutex
	by   map[string]int
	logs []model.Alert
}

func (a *alertCounter) emit(al model.Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.by == nil {
		a.by = map[string]int{}
	}
	a.by[al.RuleID]++
	a.logs = append(a.logs, al)
}

func (a *alertCounter) n(rule string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.by[rule]
}

func loadShippedNetRules(t testing.TB) []model.Rule {
	t.Helper()
	var all []model.Rule
	for _, d := range []string{"core", filepath.Join("dlcf", "canary")} {
		rs, err := rules.LoadDir(filepath.Join("..", "..", "ruleset", d))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, rs...)
	}
	return all
}

func dedupePipeline(t testing.TB, rs []model.Rule, off bool) (*Pipeline, *alertCounter) {
	t.Helper()
	ac := &alertCounter{}
	eng, err := rules.NewEngine(ac.emit)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(rs); err != nil {
		t.Fatal(err)
	}
	return &Pipeline{Rules: eng, Emit: ac.emit, DedupeConnectOff: off}, ac
}

// prepareRuleCase wires the extra state a few rules read (flow stats window).
func prepareRuleCase(p *Pipeline, id string, c connSpec) {
	if id == "high_volume_outbound_burst" {
		p.FlowStats = flowstats.New(time.Hour, time.Minute)
		p.FlowStats.Add("/usr/bin/"+c.comm, flowstats.DirOut, 99999999, dedupeT0)
	}
}

// shippedRuleCases: one matching pair per shipped ebpf.net rule that the P2b-H
// review found without a rate_limit.
func shippedRuleCases() map[string]connSpec {
	pub := map[string]string{"dst_is_private": "false"}
	return map[string]connSpec{
		"cloud_metadata_from_container":      {pid: 10, comm: "curl", dst: "169.254.169.254", port: "80", container: "abc123"},
		"docker_socket_access":               {pid: 11, comm: "evil", dst: "10.1.1.1", port: "0", extra: map[string]string{"unix_socket": "/var/run/docker.sock"}},
		"suspicious_interpreter_network":     {pid: 12, comm: "python3", dst: "203.0.113.7", port: "443", extra: pub},
		"outbound_to_known_bad":              {pid: 13, comm: "curl", dst: "203.0.113.8", port: "443", extra: map[string]string{"bad_ip_match": "true"}},
		"metadata_svc_unexpected":            {pid: 14, comm: "curl", dst: "169.254.169.254", port: "80"},
		"outbound_to_tor":                    {pid: 15, comm: "curl", dst: "203.0.113.9", port: "9001", extra: map[string]string{"tor_node": "true"}},
		"unexpected_listener":                {pid: 16, comm: "nc", dst: "10.1.1.2", port: "4444", extra: map[string]string{"listen": "true"}},
		"outbound_from_db_to_internet":       {pid: 17, comm: "mysqld", dst: "203.0.113.10", port: "443", extra: pub},
		"messaging_platform_egress":          {pid: 18, comm: "bot", dst: "203.0.113.11", port: "443", extra: map[string]string{"asset_class": "messaging_platform"}},
		"cdn_cloaking_bare_ip_tls":           {pid: 19, comm: "bot", dst: "203.0.113.12", port: "443", extra: map[string]string{"cdn_cloaking_reason": "bare_ip_tls_to_cdn"}},
		"cdn_cloaking_sni_dns_mismatch":      {pid: 20, comm: "bot", dst: "203.0.113.13", port: "443", extra: map[string]string{"cdn_cloaking_reason": "sni_dns_mismatch"}},
		"high_volume_outbound_burst":         {pid: 21, comm: "bot", dst: "203.0.113.14", port: "443", extra: map[string]string{"flow_out_bytes_window": "99999999"}},
		"npm_install_script_messaging_exfil": {pid: 22, comm: "node", dst: "203.0.113.15", port: "443", extra: map[string]string{"install_script": "true", "asset_class": "messaging_platform"}},
		"dlcf_canary_outbound_after_touch":   {pid: 23, comm: "bot", dst: "203.0.113.16", port: "443", extra: map[string]string{"lineage_tainted_with": "canary-1"}},
	}
}

// TestConnectPairRuleFireCounts replays one real pair per rule through Handle
// and records how many alerts each rule emits (logged so the before/after of
// the dedupe is visible; asserted in the dedupe-on test below).
func TestConnectPairRuleFireCounts(t *testing.T) {
	rs := loadShippedNetRules(t)
	ids := make([]string, 0)
	cases := shippedRuleCases()
	for id := range cases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, off := range []bool{true, false} {
		for _, id := range ids {
			c := cases[id]
			p, ac := dedupePipeline(t, rs, off)
			prepareRuleCase(p, id, c)
			p.Handle(context.Background(), c.tp(dedupeT0))
			p.Handle(context.Background(), c.kp(dedupeT0.Add(80*time.Microsecond), "41000"))
			got := ac.n(id)
			t.Logf("dedupe_off=%v rule=%-36s alerts_for_one_connect=%d", off, id, got)
			if !off && got > 1 {
				t.Errorf("%s fired %d times for ONE connect with dedupe on", id, got)
			}
		}
	}
}

// For every matching rule, a single connect fires exactly once with dedupe on,
// and a genuinely distinct second connect fires again.
func TestConnectPairFiresOncePerRealConnect(t *testing.T) {
	rs := loadShippedNetRules(t)
	for id, c := range shippedRuleCases() {
		if id == "unexpected_listener" || id == "high_volume_outbound_burst" {
			// unexpected_listener matches listen records, not connects. The
			// high_volume_outbound_burst match expression (int() of a string tag)
			// never fires in this engine, before or after the dedupe (0 alerts),
			// so it cannot be asserted here.
			continue
		}
		p, ac := dedupePipeline(t, rs, false)
		prepareRuleCase(p, id, c)
		p.Handle(context.Background(), c.tp(dedupeT0))
		p.Handle(context.Background(), c.kp(dedupeT0.Add(80*time.Microsecond), "41000"))
		if got := ac.n(id); got != 1 {
			t.Errorf("%s: one connect -> %d alerts (want 1)", id, got)
		}
		// second real connect() from the same thread, same destination
		p.Handle(context.Background(), c.tp(dedupeT0.Add(300*time.Millisecond)))
		p.Handle(context.Background(), c.kp(dedupeT0.Add(300*time.Millisecond+80*time.Microsecond), "41001"))
		if got := ac.n(id); got != 2 {
			t.Errorf("%s: two real connects -> %d alerts (want 2)", id, got)
		}
		st := p.ConnectDedupeStats()
		if st.EventsTotal != 4 || st.DuplicatesSuppressed != 2 || st.Evaluated != 2 {
			t.Errorf("%s: stats %+v", id, st)
		}
	}
}

func simpleRule(id string) []model.Rule {
	return []model.Rule{{ID: id, Match: `event.sensor == "ebpf.net" && event.tags["kind"] == "net_connect"`}}
}

func newSimple(t *testing.T, off bool) (*Pipeline, *alertCounter) {
	return dedupePipeline(t, simpleRule("test.any_connect"), off)
}

func handle(p *Pipeline, evs ...model.Event) {
	for _, e := range evs {
		p.Handle(context.Background(), e)
	}
}

var spec = connSpec{pid: 100, comm: "curl", dst: "203.0.113.50", port: "443"}

func TestDedupeKprobeFirstStillOne(t *testing.T) {
	p, ac := newSimple(t, false)
	handle(p, spec.kp(dedupeT0, "40000"), spec.tp(dedupeT0.Add(20*time.Millisecond)))
	if got := ac.n("test.any_connect"); got != 1 {
		t.Fatalf("kprobe-first pair -> %d alerts", got)
	}
	st := p.ConnectDedupeStats()
	if st.ReverseMerged != 1 || st.DuplicatesSuppressed != 1 || st.DuplicateUnmatched != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestDedupeLostFirstIsPromoted(t *testing.T) {
	p, ac := newSimple(t, false)
	handle(p, spec.kp(dedupeT0, "40000")) // tracepoint lost
	if got := ac.n("test.any_connect"); got != 1 {
		t.Fatalf("kprobe-only connect lost: %d alerts", got)
	}
	st := p.ConnectDedupeStats()
	if st.DuplicateUnmatched != 1 || st.DuplicatesSuppressed != 0 || st.Evaluated != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestDedupeTracepointOnlyEvaluated(t *testing.T) {
	// failed connect / UDP connect: only the syscall tracepoint fires.
	p, ac := newSimple(t, false)
	handle(p, spec.tp(dedupeT0))
	if got := ac.n("test.any_connect"); got != 1 {
		t.Fatalf("tracepoint-only connect not evaluated: %d", got)
	}
	// ...and a later kprobe for the SAME dst from the same thread after the
	// tracepoint window is a separate (promoted) connect, not merged into it.
	handle(p, spec.kp(dedupeT0.Add(5*time.Second), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("late kprobe merged into an expired tracepoint: %d", got)
	}
}

func TestDedupeTwoTracepointsAreTwoConnects(t *testing.T) {
	p, ac := newSimple(t, false)
	handle(p, spec.tp(dedupeT0), spec.tp(dedupeT0.Add(10*time.Millisecond)))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("two distinct connect() calls -> %d alerts", got)
	}
	// one kprobe pairs with exactly ONE of them
	handle(p, spec.kp(dedupeT0.Add(11*time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("kprobe created a third evaluation: %d", got)
	}
}

func TestDedupeFailedThenSuccessfulRetry(t *testing.T) {
	// connect #1 fails before tcp_connect (tp only); connect #2 succeeds (tp+kp).
	p, ac := newSimple(t, false)
	handle(p, spec.tp(dedupeT0), spec.tp(dedupeT0.Add(100*time.Millisecond)), spec.kp(dedupeT0.Add(100*time.Millisecond+50*time.Microsecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("2 real connects -> %d evaluated", got)
	}
}

func TestDedupeIPv6(t *testing.T) {
	p, ac := newSimple(t, false)
	c := spec
	c.dst = "2001:db8::1"
	handle(p, c.tp(dedupeT0), c.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 1 {
		t.Fatalf("ipv6 pair -> %d", got)
	}
}

func TestDedupeV4MappedAndPlainAgree(t *testing.T) {
	p, ac := newSimple(t, false)
	a := spec
	b := spec
	b.dst = "::ffff:203.0.113.50"
	handle(p, a.tp(dedupeT0), b.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 1 {
		t.Fatalf("v4-mapped pair -> %d", got)
	}
}

func TestDedupeDifferentProcessNotMerged(t *testing.T) {
	p, ac := newSimple(t, false)
	a, b := spec, spec
	b.pid = 101
	handle(p, a.tp(dedupeT0), b.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("different pid merged: %d", got)
	}
}

func TestDedupeDifferentThreadNotMerged(t *testing.T) {
	p, ac := newSimple(t, false)
	a, b := spec, spec
	a.tid, b.tid = 100, 107
	handle(p, a.tp(dedupeT0), b.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("different tid merged: %d", got)
	}
}

func TestDedupePidReuseNotMerged(t *testing.T) {
	p, ac := newSimple(t, false)
	a, b := spec, spec
	a.start, b.start = 5000, 9000 // same pid, new process generation
	handle(p, a.tp(dedupeT0), b.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("pid reuse merged: %d", got)
	}
	// different pid namespace, same pid number
	a.start, b.start, b.ns = 5000, 5000, 4026532000
	p2, ac2 := newSimple(t, false)
	handle(p2, a.tp(dedupeT0), b.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac2.n("test.any_connect"); got != 2 {
		t.Fatalf("pidns reuse merged: %d", got)
	}
}

func TestDedupeDifferentDestinationNotMerged(t *testing.T) {
	p, ac := newSimple(t, false)
	a, b := spec, spec
	b.port = "444"
	handle(p, a.tp(dedupeT0), b.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("different port merged: %d", got)
	}
}

func TestDedupeAfterWindowNotMerged(t *testing.T) {
	p, ac := newSimple(t, false)
	handle(p, spec.tp(dedupeT0), spec.kp(dedupeT0.Add(3*time.Second), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("pair beyond window merged: %d", got)
	}
}

func TestDedupeKillSwitchRestoresOldBehaviour(t *testing.T) {
	p, ac := newSimple(t, true)
	handle(p, spec.tp(dedupeT0), spec.kp(dedupeT0.Add(time.Millisecond), "40000"))
	if got := ac.n("test.any_connect"); got != 2 {
		t.Fatalf("kill switch: %d alerts, want the legacy 2", got)
	}
	if st := p.ConnectDedupeStats(); st.EventsTotal != 0 || st.DuplicatesSuppressed != 0 {
		t.Fatalf("disabled dedupe counted: %+v", st)
	}
}

func TestDedupeBoundedState(t *testing.T) {
	p, _ := newSimple(t, false)
	p.dedupeCap = 8
	for i := 0; i < 50; i++ {
		c := spec
		c.pid = uint32(1000 + i)
		handle(p, c.tp(dedupeT0))
	}
	st := p.ConnectDedupeStats()
	if st.StateSize > 8 || st.StateEvictions < 40 {
		t.Fatalf("state not bounded: %+v", st)
	}
}

// The connstate row keeps the kprobe-only fields (src_port, local_ip) even
// though the kprobe record itself is not evaluated.
func TestDedupeEnrichesConnstateRow(t *testing.T) {
	p, _ := newSimple(t, false)
	p.ConnTable = connstate.New(1024)
	handle(p, spec.tp(dedupeT0), spec.kp(dedupeT0.Add(time.Millisecond), "40123"))
	rows := p.ConnTable.SnapshotByPID(spec.pid)
	if len(rows) != 1 {
		t.Fatalf("rows %+v", rows)
	}
	r := rows[0]
	if r.Tuple.SrcPort != 40123 || !r.LocalAddr.IsValid() || r.LocalAddr.String() != "10.0.0.5" || !r.FromConnect {
		t.Fatalf("row not enriched: %+v", r)
	}
	st := p.ConnectDedupeStats()
	if st.DuplicatesSuppressed != 1 || st.RowEnriched != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// Egress ledger sees ONE connect per real connect (it used to count 2).
func TestDedupeLedgerSeesOneConnect(t *testing.T) {
	for _, off := range []bool{true, false} {
		p, _ := newSimple(t, off)
		l, err := egressledger.New(egressledger.Options{Dir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		p.EgressLedger = l
		handle(p, spec.tp(dedupeT0), spec.kp(dedupeT0.Add(time.Millisecond), "40000"))
		var total uint64
		for _, r := range l.QueryLive(egressledger.FlowFilter{UID: -1, CGroupID: -1, DestPort: -1}) {
			total += r.Metrics.Connects
		}
		if obs := l.Stats().ObserveCount; obs != total {
			t.Fatalf("off=%v observations=%d != connects=%d", off, obs, total)
		}
		want := uint64(1)
		if off {
			want = 2
		}
		if total != want {
			t.Fatalf("off=%v ledger connects=%d want %d", off, total, want)
		}
	}
}

// Beacon detector sees ONE connect per real connect (it used to be fed both
// records of a pair, doubling its sample count).
func TestDedupeBeaconSeesOneConnect(t *testing.T) {
	for _, off := range []bool{true, false} {
		p, _ := newSimple(t, off)
		p.BeaconDet = beacon.New(beacon.Config{})
		handle(p, spec.tp(dedupeT0), spec.kp(dedupeT0.Add(time.Millisecond), "40000"))
		want := uint64(1)
		if off {
			want = 2
		}
		if got := p.BeaconDet.Stats().Observed; got != want {
			t.Fatalf("off=%v beacon observed=%d want %d", off, got, want)
		}
	}
}
