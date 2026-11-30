package main

import (
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/model"
)

// P2b-H replay tests: scored signals keyed by causal chain.

const (
	cR   = "aaaaaaaaaaaaaaaa" // attacker request R
	cR2  = "bbbbbbbbbbbbbbbb" // benign request R2 (same worker, same unit)
	cR3  = "bbbbbbbbbbbbbbb1"
	cJob = "dddddddddddddddd" // cron job in the same unit
	cA2  = "eeeeeeeeeeeeeeee" // second attacker's request
	cUn  = "9999999999999999" // unit-level root chain of the dropper executor
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func newScorer() *incidentScorer {
	return &incidentScorer{eng: lineagescore.New(lineagescore.Opts{Threshold: 80, Window: time.Hour,
		LineageOf: func(p uint32) uint32 { return p }})}
}

type step struct {
	at     time.Duration
	pid    uint32
	start  uint64
	cg     uint64
	rule   string
	w      int
	sensor string
	kind   string
	tags   map[string]string
}

func alertOf(s step) model.Alert {
	e := model.NewEvent(s.sensor, model.SeverityWarn)
	e.Time = t0.Add(s.at)
	e.PID, e.CGroupID = s.pid, s.cg
	if s.start != 0 {
		e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "b1", StartBootNS: s.start, EventBootNS: s.start + 1, PIDNamespaceID: 1}
	}
	e.Tags["kind"] = s.kind
	for k, v := range s.tags {
		e.Tags[k] = v
	}
	return model.Alert{Event: e, RuleID: s.rule, Reason: "r"}
}

func reqTags(chain, rid, ingress string) map[string]string {
	t := map[string]string{"chain_id": chain, "root_type": "web", "phase": "request", "request_id": rid}
	if ingress != "" {
		t["ingress_ip"] = ingress
		t["ingress_port"] = "51000"
		t["ingress_conn_level"] = "true"
	}
	return t
}

func dropTags(writerChain, rid, ingress, ownChain string) map[string]string {
	t := map[string]string{"chain_id": ownChain, "root_type": "systemd", "phase": "startup",
		"dropped_resolution": "full", "dropped_op": "exec_open", "dropped_by_chain_id": writerChain, "dropped_hop": "1",
		"dropped_by_request_id": rid, "dropped_by_root_type": "web"}
	if ingress != "" {
		t["dropped_by_ingress_ip"] = ingress
	}
	return t
}

// run feeds steps and returns every emitted verdict alert (chain and campaign).
func run(t *testing.T, sc *incidentScorer, steps []step) (inc, camp []*model.Alert) {
	t.Helper()
	for _, s := range steps {
		c, k := sc.score(alertOf(s), s.w)
		if c != nil {
			inc = append(inc, c)
		}
		if k != nil {
			camp = append(camp, k)
		}
	}
	return
}

// The worked attack: web request R -> shell spawn -> curl download -> file write
// -> a SEPARATE process executes the dropped file -> it connects out.
func attackSteps() []step {
	return []step{
		{0, 100, 1000, 7, "web_server_spawns_shell", 20, "ebpf.proc", "proc_spawn", reqTags(cR, "r1", "203.0.113.9")},
		{1 * time.Second, 101, 1100, 7, "download_then_run", 15, "ebpf.proc", "proc_spawn", reqTags(cR, "r1", "203.0.113.9")},
		{2 * time.Second, 101, 1100, 7, "file.write_tmp", 10, "ebpf.filechain", "file_write", reqTags(cR, "r1", "203.0.113.9")},
		// executor: different cgroup, own chain is just a unit root
		{4 * time.Second, 900, 5000, 99, "dropped_file_exec", 20, "ebpf.proc", "proc_spawn", dropTags(cR, "r1", "203.0.113.9", cUn)},
		{5 * time.Second, 900, 5000, 99, "net.new_endpoint", 20, "ebpf.net", "net_connect", dropTags(cR, "r1", "203.0.113.9", cUn)},
	}
}

func TestAcceptance_OneIncidentOnOneChain(t *testing.T) {
	sc := newScorer()
	inc, camp := run(t, sc, attackSteps())
	if len(inc) != 1 {
		t.Fatalf("a multi-step attack must be ONE incident, got %d", len(inc))
	}
	if len(camp) != 0 {
		t.Fatalf("one chain is not a campaign: %d", len(camp))
	}
	a := inc[0]
	tg := a.Event.Tags
	if a.RuleID != "verdict.incident" || tg["chain_id"] != cR || tg["incident_key"] != "c:"+cR {
		t.Fatalf("incident must reference request R's chain: rule=%s tags=%v", a.RuleID, tg)
	}
	if tg["key_kind"] != "request" {
		t.Fatalf("key_kind = %q", tg["key_kind"])
	}
	if tg["incident_root_type"] != "web" || tg["incident_request_id"] != "r1" || tg["incident_ingress"] != "203.0.113.9:51000" {
		t.Fatalf("context tags wrong: %v", tg)
	}
	if tg["trigger_chain_id"] != cUn {
		t.Fatalf("the trigger event's own chain must be kept as trigger_chain_id, got %q", tg["trigger_chain_id"])
	}
	// ordered steps: all five scored steps, in order, including the executor's
	steps := tg["incident_steps"]
	order := []string{"web_server_spawns_shell", "download_then_run", "file.write_tmp", "dropped_file_exec", "net.new_endpoint"}
	last := -1
	for _, r := range order {
		i := strings.Index(steps, r)
		if i < 0 || i < last {
			t.Fatalf("step %s missing or out of order in %q", r, steps)
		}
		last = i
	}
	if tg["verdict_signals"] != "5" || tg["verdict_pidgens"] != "3" {
		t.Fatalf("members: signals=%s pidgens=%s", tg["verdict_signals"], tg["verdict_pidgens"])
	}
	st := sc.eng.Stats()
	if st.MergesViaDropped != 2 {
		t.Fatalf("2 signals joined via the dropped link, got %d", st.MergesViaDropped)
	}
	if st.EventsByKeyKind["request"] != 3 || st.EventsByKeyKind["dropped_chain"] != 2 || st.FallbackShare != 0 {
		t.Fatalf("stats: %+v", st)
	}
	if st.IncidentsByKeyKind["request"] != 1 {
		t.Fatalf("incidents_by_key_kind: %+v", st.IncidentsByKeyKind)
	}
}

func TestAcceptance_BenignActivityInSameUnitDoesNotMerge(t *testing.T) {
	sc := newScorer()
	steps := attackSteps()
	// benign effects of request R2/R3 (same worker pid 100, same cgroup 7) and a
	// cron job in the same unit, interleaved with the attack; each below
	// threshold on its own but their SUM with the attack would be way above.
	benign := []step{
		{500 * time.Millisecond, 100, 1000, 7, "net.new_endpoint", 25, "ebpf.net", "net_connect", reqTags(cR2, "r2", "198.51.100.1")},
		{1500 * time.Millisecond, 100, 1000, 7, "web_server_spawns_shell", 25, "ebpf.proc", "proc_spawn", reqTags(cR3, "r3", "198.51.100.2")},
		{2500 * time.Millisecond, 120, 1300, 7, "file.write_tmp", 25, "ebpf.filechain", "file_write", map[string]string{"chain_id": cJob, "root_type": "cron", "phase": "job", "job_id": "j1"}},
		{3500 * time.Millisecond, 100, 1000, 7, "download_then_run", 25, "ebpf.proc", "proc_spawn", reqTags(cR2, "r2", "198.51.100.1")},
	}
	all := append(append([]step{}, steps...), benign...)
	// replay in time order
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if all[j].at < all[i].at {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
	inc, camp := run(t, sc, all)
	if len(inc) != 1 || inc[0].Event.Tags["chain_id"] != cR {
		t.Fatalf("exactly the attack chain must fire, got %d incidents", len(inc))
	}
	if len(camp) != 0 {
		t.Fatalf("benign chains with different ingress must not form a campaign")
	}
	if strings.Contains(inc[0].Event.Tags["incident_steps"], "ebpf.filechain/file_write file.write_tmp(+25)") {
		t.Fatal("the cron job's step leaked into the attack's narrative")
	}
	if inc[0].Event.Tags["verdict_signals"] != "5" {
		t.Fatalf("attack incident must hold exactly its own 5 signals, got %s", inc[0].Event.Tags["verdict_signals"])
	}
	for _, k := range []string{"c:" + cR2, "c:" + cR3, "c:" + cJob} {
		n, ok := sc.eng.Narrative(k)
		if !ok || n.Fired || n.Score >= 80 {
			t.Fatalf("benign key %s must be separate and below threshold: %+v", k, n)
		}
	}
	if n, _ := sc.eng.Narrative("c:" + cR2); n.Score != 50 {
		t.Fatalf("R2 holds only its own signals: %d", n.Score)
	}
}

func TestAcceptance_TwoAttackersStaySeparate(t *testing.T) {
	sc := newScorer()
	a := attackSteps()
	// attacker 2: different ingress and chain, each half below threshold
	b := []step{
		{0, 200, 2000, 7, "web_server_spawns_shell", 30, "ebpf.proc", "proc_spawn", reqTags(cA2, "r9", "192.0.2.77")},
		{1 * time.Second, 201, 2100, 7, "download_then_run", 20, "ebpf.proc", "proc_spawn", reqTags(cA2, "r9", "192.0.2.77")},
	}
	inc, camp := run(t, sc, append(append([]step{}, a...), b...))
	if len(inc) != 1 || inc[0].Event.Tags["chain_id"] != cR {
		t.Fatalf("only attacker 1 crosses: %d incidents", len(inc))
	}
	if len(camp) != 0 {
		t.Fatal("different ingress ips are different campaigns")
	}
	n, _ := sc.eng.Narrative("c:" + cA2)
	if n.Score != 50 || n.Fired {
		t.Fatalf("attacker 2 kept separate with its own score: %+v", n)
	}
}

func TestSplitAcrossRequests_CampaignReachesThreshold(t *testing.T) {
	sc := newScorer()
	// attacker spreads 4 steps over 4 requests (4 chains), each chain ~30,
	// all from one verified ingress ip. No chain crosses 80.
	ing := "203.0.113.50"
	rules := []string{"web_server_spawns_shell", "download_then_run", "file.write_tmp", "dropped_file_exec"}
	var steps []step
	for i, r := range rules {
		chain := "ab" + strings.Repeat("0", 13) + string(rune('0'+i))
		w := 35
		if i == 3 {
			w = 55 // an IP campaign needs one member signal >= 50 (NAT false-merge guard)
		}
		steps = append(steps, step{time.Duration(i) * time.Minute, uint32(300 + i), uint64(3000 + i), 7, r, w, "ebpf.proc", "proc_spawn", reqTags(chain, "q", ing)})
	}
	inc, camp := run(t, sc, steps)
	if len(inc) != 0 {
		t.Fatalf("no single chain may cross the chain threshold, got %d", len(inc))
	}
	if len(camp) != 1 {
		t.Fatalf("the split attack must reach the campaign threshold, got %d campaigns", len(camp))
	}
	c := camp[0]
	if c.RuleID != "verdict.campaign" || c.Event.Tags["key_kind"] != "campaign" || c.Event.Tags["incident_key"] != "ip:"+ing {
		t.Fatalf("campaign alert: %v %v", c.RuleID, c.Event.Tags)
	}
	if _, has := c.Event.Tags["chain_id"]; has {
		t.Fatal("a campaign alert has no single chain_id")
	}
	if c.Event.Tags["campaign_chains"] != "3" && c.Event.Tags["campaign_chains"] != "4" {
		t.Fatalf("members: %s", c.Event.Tags["campaign_chains"])
	}
	st := sc.eng.Stats()
	if st.Campaigns != 1 || st.IncidentsByKeyKind["campaign"] != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestSharedNAT_BenignChainsNeverFormCampaign(t *testing.T) {
	sc := newScorer()
	ing := "198.51.100.200" // office NAT
	var steps []step
	// 40 benign chains behind one IP, none with any scored signal: no alerts at all
	// (nothing reaches the scorer), plus 10 chains each with the SAME weak rule.
	for i := 0; i < 10; i++ {
		chain := "cd" + strings.Repeat("0", 12) + string(rune('a'+i)) + "0"
		steps = append(steps, step{time.Duration(i) * time.Minute, uint32(400 + i), uint64(4000 + i), 7, "web.weak_noise", 20, "ebpf.proc", "proc_spawn", reqTags(chain, "q", ing)})
	}
	inc, camp := run(t, sc, steps)
	if len(inc) != 0 || len(camp) != 0 {
		t.Fatalf("shared NAT + same weak rule must not create anything: inc=%d camp=%d", len(inc), len(camp))
	}
	// two chains with two weak, distinct rules (< MinRules 3) still no campaign
	_, camp = run(t, sc, []step{
		{11 * time.Minute, 500, 5000, 7, "web.other_a", 30, "ebpf.proc", "proc_spawn", reqTags("cd11111111111111", "q", ing)},
		{12 * time.Minute, 501, 5001, 7, "web.other_b", 30, "ebpf.proc", "proc_spawn", reqTags("cd22222222222222", "q", ing)},
	})
	if len(camp) != 0 {
		t.Fatal("below MinRules must not fire")
	}
	if st := sc.eng.Stats(); st.SplitRiskCampaigns != 1 || st.SplitRiskChains < 2 {
		t.Fatalf("split-risk indicator should flag the shared-ip group: %+v", st)
	}
}

func TestUnrootedFallsBackAndNeverMergesIntoChains(t *testing.T) {
	sc := newScorer()
	// two unrooted signals sharing a cgroup AND a pid with a rooted chain
	steps := []step{
		{0, 100, 1000, 7, "web_server_spawns_shell", 40, "ebpf.proc", "proc_spawn", reqTags(cR, "r1", "")},
		{1 * time.Second, 100, 1000, 7, "net.new_endpoint", 30, "ebpf.net", "net_connect", nil}, // same pid generation, no chain
		{2 * time.Second, 100, 1000, 7, "file.write_tmp", 30, "ebpf.filechain", "file_write", nil},
	}
	inc, _ := run(t, sc, steps)
	// unrooted pair scores 60 and the rooted 40: neither alone reaches 80
	// (a merge of all three would have been 100).
	if len(inc) != 0 {
		t.Fatalf("unrooted evidence merged into a rooted chain: %d incidents", len(inc))
	}
	st := sc.eng.Stats()
	if st.EventsByKeyKind["fallback_pid"] != 2 || st.EventsByKeyKind["request"] != 1 {
		t.Fatalf("labels: %+v", st.EventsByKeyKind)
	}
	if st.FallbackScored != 2 || st.FallbackShare < 0.66 || st.FallbackShare > 0.67 {
		t.Fatalf("fallback_share must be 2/3: %+v", st)
	}
	// the unrooted pair on its own still accumulates (no regression of scoring)
	inc2, _ := run(t, sc, []step{{3 * time.Second, 100, 1000, 7, "net.new_endpoint", 30, "ebpf.net", "net_connect", nil}})
	if len(inc2) != 1 || !strings.HasPrefix(inc2[0].Event.Tags["incident_key"], "g:") || inc2[0].Event.Tags["key_kind"] != "fallback_pid" {
		t.Fatalf("an unrooted process must still score under its labelled fallback: %v", inc2)
	}
	if _, has := inc2[0].Event.Tags["chain_id"]; has {
		t.Fatal("a fallback incident must not claim a chain_id")
	}
}

func TestPIDReuseDoesNotInheritScore(t *testing.T) {
	sc := newScorer()
	run(t, sc, []step{{0, 100, 1000, 7, "net.new_endpoint", 70, "ebpf.net", "net_connect", nil}})
	// pid 100 reused by a NEW process (different start time): fresh bucket
	inc, _ := run(t, sc, []step{{time.Second, 100, 9000, 7, "net.new_endpoint", 30, "ebpf.net", "net_connect", nil}})
	if len(inc) != 0 {
		t.Fatal("a reused pid must not inherit the previous process's evidence")
	}
}

func TestUnkeyedIsSingleton(t *testing.T) {
	sc := newScorer()
	e := model.NewEvent("x", model.SeverityWarn) // no pid, cgroup, chain
	e.Sensor = ""                                // and no sensor name either
	e.Time = t0
	for i := 0; i < 3; i++ {
		c, _ := sc.score(model.Alert{Event: e, RuleID: "r"}, 40)
		if c != nil {
			t.Fatal("unkeyed signals must never merge with each other")
		}
	}
	if st := sc.eng.Stats(); st.Unkeyed != 3 || st.EventsByKeyKind["unkeyed"] != 3 {
		t.Fatalf("unkeyed accounting: %+v", st)
	}
}

func TestStepsAreSanitised(t *testing.T) {
	sc := newScorer()
	s := attackSteps()
	s[0].sensor = "ebpf.proc\nFORGED"
	s[0].kind = "k;ind"
	inc, _ := run(t, sc, s)
	if len(inc) != 1 {
		t.Fatal("expected one incident")
	}
	if strings.ContainsAny(inc[0].Event.Tags["incident_steps"], "\n\x00") {
		t.Fatal("control characters in the step tag")
	}
}

func TestTierEscalationReusesTheSameIncidentKey(t *testing.T) {
	sc := newScorer()
	steps := attackSteps()
	steps = append(steps, step{6 * time.Second, 900, 5000, 99, "revshell.detected", 60, "ebpf.proc", "proc_spawn", dropTags(cR, "r1", "203.0.113.9", cUn)})
	inc, _ := run(t, sc, steps)
	if len(inc) != 2 {
		t.Fatalf("high then critical = 2 verdict alerts, got %d", len(inc))
	}
	for _, a := range inc {
		if a.Event.Tags["incident_key"] != "c:"+cR {
			t.Fatal("an escalation is the SAME incident (same key), not a new one")
		}
	}
	if inc[0].Event.Tags["verdict_tier"] != "high" || inc[1].Event.Tags["verdict_tier"] != "critical" {
		t.Fatalf("tiers: %s %s", inc[0].Event.Tags["verdict_tier"], inc[1].Event.Tags["verdict_tier"])
	}
}

func TestSplitAcrossRequestsWeakOnlyIPIsNotACampaign(t *testing.T) {
	sc := newScorer()
	ing := "203.0.113.51"
	var steps []step
	for i, r := range []string{"web_server_spawns_shell", "download_then_run", "file.write_tmp", "dropped_file_exec"} {
		chain := "ac" + strings.Repeat("0", 13) + string(rune('0'+i))
		steps = append(steps, step{time.Duration(i) * time.Minute, uint32(310 + i), uint64(3100 + i), 7, r, 35, "ebpf.proc", "proc_spawn", reqTags(chain, "q", ing)})
	}
	if inc, camp := run(t, sc, steps); len(inc) != 0 || len(camp) != 0 {
		t.Fatalf("NAT guard: an IP campaign of only weak (<50) signals must not fire: %d %d", len(inc), len(camp))
	}
}

// Identity-less alerts (FIM, netids, log-based sensors) accumulate in a labelled,
// bounded per-sensor bucket instead of one never-merging singleton each.
func TestIdentityLessAlertsUseSensorBucket(t *testing.T) {
	sc := newScorer()
	mk := func(sensor, rule string, i int) model.Alert {
		e := model.NewEvent(sensor, model.SeverityWarn)
		e.Time = t0.Add(time.Duration(i) * time.Second)
		return model.Alert{Event: e, RuleID: rule}
	}
	var fired *model.Alert
	for i := 0; i < 12 && fired == nil; i++ {
		fired, _ = sc.score(mk("fim", "fim.rule"+string(rune('a'+i)), i), 20)
	}
	if fired == nil || fired.Event.Tags["key_kind"] != "fallback_sensor" || fired.Event.Tags["incident_key"] != "s:fim" {
		t.Fatalf("weak FIM signals must reach the bucket threshold: %v", fired)
	}
	if _, has := fired.Event.Tags["chain_id"]; has {
		t.Fatal("a sensor-bucket incident must not claim a chain")
	}
	// another sensor does not share the bucket
	if c, _ := sc.score(mk("netids", "n.rule", 50), 60); c != nil {
		t.Fatal("sensors must not share a bucket")
	}
	if st := sc.eng.Stats(); st.EventsByKeyKind["fallback_sensor"] < 2 || st.FallbackShare != 1 || st.Unkeyed != 0 {
		t.Fatalf("accounting: %+v", st)
	}
}

func TestSynthVerdictsAreNeverRescored(t *testing.T) {
	sc := newScorer()
	for _, id := range []string{"verdict.incident", "verdict.campaign"} {
		e := model.NewEvent("ebpf.proc", model.SeverityHigh)
		e.PID, e.CGroupID = 5, 3
		for i := 0; i < 5; i++ {
			c, k := sc.score(model.Alert{Event: e, RuleID: id}, 100)
			if c != nil || k != nil {
				t.Fatalf("%s must never be scored (feedback loop)", id)
			}
		}
	}
	if st := sc.eng.Stats(); st.EventsScored != 0 {
		t.Fatalf("synthesized verdicts reached the scorer: %+v", st)
	}
	if !isSynthVerdict("verdict.campaign") || !isSynthVerdict("verdict.incident") || isSynthVerdict("verdict.other") {
		t.Fatal("isSynthVerdict")
	}
}

func TestEmitCampaignRearmsOnFailure(t *testing.T) {
	sc := newScorer()
	var camps []*model.Alert
	for i, r := range []string{"a.rule", "b.rule", "c.rule"} {
		tags := map[string]string{"chain_id": "ab" + strings.Repeat("0", 13) + string(rune('0'+i)), "root_type": "ssh", "phase": "admin",
			"session_origin_ip": "198.51.100.7", "session_audit_id": "1000.42"}
		_, k := sc.score(alertOf(step{time.Duration(i) * time.Second, uint32(10 + i), uint64(100 + i), 7, r, 45, "ebpf.proc", "proc_spawn", tags}), 45)
		if k != nil {
			camps = append(camps, k)
		}
	}
	if len(camps) != 1 || camps[0].Event.Tags["incident_key"] != "ses:198.51.100.7:1000.42" {
		t.Fatalf("session campaign over 3 distinct session-rooted chains: %v", camps)
	}
	// the queue is full / the bus is sealed: the send is refused
	if emitCampaign(func(model.Alert) bool { return false }, sc.eng, camps[0]) {
		t.Fatal("refused send must be reported")
	}
	if sc.eng.Stats().CampaignsEmitFailed != 1 {
		t.Fatal("failure must be counted")
	}
	// the NEXT qualifying signal re-emits it (not lost for 6 h)
	tags := map[string]string{"chain_id": "ab" + strings.Repeat("0", 13) + "9", "root_type": "ssh", "phase": "admin",
		"session_origin_ip": "198.51.100.7", "session_audit_id": "1000.42"}
	_, k := sc.score(alertOf(step{10 * time.Second, 19, 109, 7, "d.rule", 45, "ebpf.proc", "proc_spawn", tags}), 45)
	if k == nil {
		t.Fatal("a campaign whose emission failed must be re-armed")
	}
	var got []model.Alert
	if !emitCampaign(func(a model.Alert) bool { got = append(got, a); return true }, sc.eng, k) || len(got) != 1 {
		t.Fatal("accepted send")
	}
}

// Review fixes: read-open taints never re-key, a rooted executor keeps its own
// chain after the exec event, descendants link as dropped_inherited.
func TestDroppedReviewSemantics(t *testing.T) {
	sc := newScorer()
	own := "ee" + strings.Repeat("1", 14)
	rooted := func(over map[string]string) map[string]string {
		m := dropTags(cR, "r1", "", own)
		m["root_type"], m["phase"], m["request_id"] = "web", "request", "r9"
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	// 1. worker read-hit: later requests of the worker keep their own chain
	run(t, sc, []step{{0, 700, 7000, 9, "w.rule", 30, "ebpf.proc", "proc_spawn", rooted(map[string]string{"dropped_op": "read_open", "dropped_worker": "true"})}})
	if _, ok := sc.eng.Narrative("c:" + cR); ok {
		t.Fatal("a read-hit worker's events were scored into the WRITER's incident")
	}
	if n, ok := sc.eng.Narrative("c:" + own); !ok || n.KeyKind != "request" || len(n.LinkedFrom) != 1 || n.LinkedFrom[0] != cR {
		t.Fatalf("the worker's request keeps its own chain with linked_from: %+v", n)
	}
	// 2. executor with a precise own chain: the exec event links, later events do not
	sc2 := newScorer()
	run(t, sc2, []step{
		{0, 800, 8000, 9, "dropped_file_exec", 30, "ebpf.proc", "proc_spawn", rooted(map[string]string{"dropped_link_event": "true"})},
		{time.Second, 800, 8000, 9, "later.unrelated", 30, "ebpf.net", "net_connect", rooted(nil)},
	})
	nw, _ := sc2.eng.Narrative("c:" + cR)
	if len(nw.Steps) != 1 || nw.Steps[0].RuleID != "dropped_file_exec" {
		t.Fatalf("only the exec event joins the writer's incident: %+v", nw)
	}
	no, _ := sc2.eng.Narrative("c:" + own)
	if len(no.Steps) != 1 || no.Steps[0].RuleID != "later.unrelated" || no.LinkedFrom[0] != cR {
		t.Fatalf("later effects keep their own chain with linked_from: %+v", no)
	}
	// 3. unrooted descendant: dropped_inherited, counted separately
	sc3 := newScorer()
	run(t, sc3, []step{{0, 900, 9000, 9, "child.rule", 30, "ebpf.proc", "proc_spawn", map[string]string{
		"dropped_resolution": "full", "dropped_op": "exec_open", "dropped_by_chain_id": cR, "dropped_hop": "1",
		"dropped_by_request_id": "r1", "dropped_by_root_type": "web", "dropped_inherited": "true"}}})
	if st := sc3.eng.Stats(); st.EventsByKeyKind["dropped_inherited"] != 1 {
		t.Fatalf("inherited links counted separately: %+v", st.EventsByKeyKind)
	}
}

// Per-chain combos (option B): the worked attack's in-memory narrative reports
// the dropped-file chain (b) and the web-shell chain (c); the benign request R2
// of the same worker/unit reports none.
func TestChainCombos_WorkedAttackNarrative(t *testing.T) {
	sc := newScorer()
	steps := append(attackSteps(), step{500 * time.Millisecond, 100, 1000, 7, "lolbin.suspicious", 25, "ebpf.proc", "proc_spawn", reqTags(cR2, "r2", "198.51.100.1")})
	run(t, sc, steps)
	n, ok := sc.eng.Narrative("c:" + cR)
	if !ok {
		t.Fatal("no narrative")
	}
	got := map[string]lineagescore.Combo{}
	for _, c := range n.Combos {
		got[c.ID] = c
	}
	b, c := got[lineagescore.ComboDroppedExecConn], got[lineagescore.ComboWebShellConnect]
	if b.ID == "" || c.ID == "" || len(got) != 2 {
		t.Fatalf("want exactly combos (b)+(c), got %+v", n.Combos)
	}
	if b.Confidence != "observed_order" || len(b.Evidence) != 4 || b.Evidence[2].RuleID != "dropped_file_exec" || b.Evidence[3].Role != "executor_connect" {
		t.Fatalf("combo b: %+v", b)
	}
	if len(c.Evidence) != 2 || c.Evidence[0].RuleID != "web_server_spawns_shell" || len(c.PIDGens) != 2 {
		t.Fatalf("combo c: %+v", c)
	}
	if nb, ok := sc.eng.Narrative("c:" + cR2); !ok || len(nb.Combos) != 0 {
		t.Fatalf("benign request must report no combos: %+v", nb)
	}
	if sc.eng.Stats().ChainCombos[lineagescore.ComboDroppedExecConn] != 1 || sc.eng.Stats().ChainCombos[lineagescore.ComboWebShellConnect] != 1 {
		t.Fatalf("counters %+v", sc.eng.Stats().ChainCombos)
	}
}
