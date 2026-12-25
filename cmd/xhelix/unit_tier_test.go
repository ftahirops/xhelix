package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/rulecat"
	"github.com/xhelix/xhelix/pkg/tier"
)

func TestUnitTierAPIEndToEnd(t *testing.T) {
	base := t.TempDir()
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: base})
	ul, err := newUnitLearning(config.BaselineUnitLearningConfig{Enabled: true}, base, nil, nil, scorer, nil)
	if err != nil || ul == nil {
		t.Fatalf("init %v", err)
	}
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour).Add(-3 * time.Hour)
	sha := strings.Repeat("ab", 32)
	obs := baseline.UnitObservation{CGroupClass: "system", Unit: "worker.service", CGroupPath: "/system.slice/worker.service", ExeSHA256: sha, ExePath: "/opt/worker/bin/worker",
		SignalSources: baseline.UnitSigBeacon | baseline.UnitSigTLSNoSNI | baseline.UnitSigRevshell | baseline.UnitSigWebshell | baseline.UnitSigYara | baseline.UnitSigDNSAttribution, Signals: baseline.UnitSigBeacon}
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.Time = 9, hour.Add(time.Minute)
	ev.Tags["kind"], ev.Tags["dst_ip"], ev.Tags["dst_port"], ev.Tags["src_port"] = "net_connect", "203.0.113.66", "443", "4000"
	ul.agg.RecordLossSample(baseline.LossSample{At: hour.Add(-time.Second), Counters: map[string]uint64{"sensor:ebpf": 0}})
	ul.agg.ObserveUnit(ev, obs)
	ul.agg.RecordLossSample(baseline.LossSample{At: now, Counters: map[string]uint64{"sensor:ebpf": 0}})
	ul.store.WriteSync(ul.agg.FlushReady(now))
	ul.store.Stop()

	var alerts []model.Alert
	env := newTierEnv(nil) // reputation disabled => "signal unavailable"
	runner := newTierRunner(ul, env, scorer, func(a model.Alert) { alerts = append(alerts, a) }, nil)
	if runner == nil || runner.Log == nil || runner.LogErr != nil {
		t.Fatalf("runner %+v", runner)
	}
	unitTierState.Store(&unitTiering{runner: runner, env: env, dir: ul.dir})
	t.Cleanup(func() { unitTierState.Store(nil) })
	st := runner.Run(now)
	if st.NewCritical != 1 || st.Alerts != 1 || st.IncidentErrors != 0 || len(alerts) != 1 || alerts[0].RuleID != baseline.CriticalItemRule {
		t.Fatalf("run %+v alerts %d", st, len(alerts))
	}
	if ids, _ := scorer.OpenLearningIncidentIDs(baseline.UnitSubject("worker.service", sha)); len(ids) != 1 {
		t.Fatal("CRITICAL did not open the unit incident")
	}
	// The item log lives under the units store but outside the window walk.
	if _, err := baseline.BuildUnitsReport(baseline.DossierOptions{Dir: ul.dir, Now: now}); err != nil {
		t.Fatalf("item log broke the history walk: %v", err)
	}

	sock := filepath.Join(t.TempDir(), "api.sock")
	srv := localapi.NewServer(sock)
	registerUnitLearningAPI(srv, ul, scorer, nil, "")
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())
	client, err := localapi.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var items unitItemsResponse
	if err := client.Call("behavior.items", map[string]any{"unit": "worker", "tier": "CRITICAL"}, &items); err != nil {
		t.Fatal(err)
	}
	if !items.Enabled || len(items.Items) != 1 || items.Items[0].Key != "egress:203.0.113.66|443|tcp" || !items.Items[0].NeverAllowed || items.Log == nil || items.Log.LastSeq == 0 || items.LastRun == nil {
		t.Fatalf("items %+v", items)
	}
	unavail := false
	for _, r := range items.Items[0].Reasons {
		unavail = unavail || (r.Signal == "reputation" && r.Effect == tier.EffectUnavailable)
	}
	if !unavail {
		t.Fatalf("reputation off must be listed unavailable: %+v", items.Items[0].Reasons)
	}
	if err := client.Call("behavior.items", map[string]any{"unit": "worker", "tier": "EARN"}, &items); err == nil {
		t.Fatal("bad tier accepted")
	}
	var ver itemLogVerifyResponse
	if err := client.Call("behavior.itemlog.verify", nil, &ver); err != nil || !ver.Enabled || ver.Verify == nil || !ver.Verify.OK || ver.Verify.Records == 0 {
		t.Fatalf("verify %+v %v", ver, err)
	}
	var units unitAPIResponse
	if err := client.Call("behavior.units", nil, &units); err != nil {
		t.Fatal(err)
	}
	p := units.Units.Units[0].Profiles[0]
	if p.TierCounts["CRITICAL"] != 1 || p.TieredAt.IsZero() || p.Ready || len(p.OpenIncidents) != 1 {
		t.Fatalf("units tier counts %+v", p)
	}
	var dossier unitAPIResponse
	if err := client.Call("behavior.dossier", map[string]any{"unit": "worker"}, &dossier); err != nil {
		t.Fatal(err)
	}
	if o := dossier.Dossier.Profiles[0].Outbound[0]; o.Tier != tier.Critical || len(o.TierReasons) == 0 || o.Signals[tier.FlagBeacon] != 1 {
		t.Fatalf("dossier inline tier %+v", o)
	}
}

func TestTierAlertIsHardDenyCategory(t *testing.T) {
	r := rulecat.NewResolver()
	if err := r.AddRuntimeFile(filepath.Join("..", "..", "ruleset", "runtime_categories.yaml")); err != nil || r.Len() == 0 {
		t.Fatalf("runtime categories: %v", err)
	}
	if r.Category(baseline.CriticalItemRule) != model.CategoryHardDeny {
		t.Fatalf("%s must be hard_deny so visibility mode emits it", baseline.CriticalItemRule)
	}
}

func TestMergeReputationOffline(t *testing.T) {
	r := mergeReputation(nil, "203.0.113.66", nil)
	if r == nil || r.Ranked || r.RankLoaded || len(r.Lists) != 0 || r.Strength != "none" {
		t.Fatalf("ip-only %+v", r)
	}
	r = mergeReputation(nil, "203.0.113.66", []string{"0x443j.net"})
	if r.DGAScore < tier.DGAHigh {
		t.Fatalf("dga %+v", r)
	}
}
