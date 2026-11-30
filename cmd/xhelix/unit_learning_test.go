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
	"github.com/xhelix/xhelix/sensors"
)

type lossyFakeSensor struct{ h sensors.Health }

func (f lossyFakeSensor) Name() string                                    { return "ebpf" }
func (f lossyFakeSensor) Start(context.Context, chan<- model.Event) error { return nil }
func (f lossyFakeSensor) Stop(context.Context) error                      { return nil }
func (f lossyFakeSensor) Health() sensors.Health                          { return f.h }

func TestUnitLossSampleCoversForkAndKernelDrops(t *testing.T) {
	s := unitLossSample(time.Now(), []sensors.Sensor{lossyFakeSensor{h: sensors.Health{Healthy: true, DropCount: 3, DropForkRateLimited: 7, DropKernel: 2, AttachedPrograms: 4, KernelLossKnown: false}}}, nil, nil, nil)
	if s.Counters["sensor:ebpf"] != 3 || s.Counters["sensor:ebpf:fork_rate_limited"] != 7 || s.Counters["sensor:ebpf:kernel"] != 2 {
		t.Fatalf("counters %v", s.Counters)
	}
	if len(s.Degraded) != 1 || s.Degraded[0] != "sensor:ebpf:kernel_loss_unknown" {
		t.Fatalf("degraded %v", s.Degraded)
	}
	if unitLearningRetention(3) != 14 || unitLearningRetention(0) != 30 || unitLearningRetention(60) != 60 {
		t.Fatal("retention floor")
	}
}

func TestUnitLearningAPI(t *testing.T) {
	base := t.TempDir()
	scorer := baseline.NewScorer(baseline.ScorerConfig{BaselineDir: base})
	ul, err := newUnitLearning(config.BaselineUnitLearningConfig{Enabled: true}, base, nil, nil, scorer, nil)
	if err != nil || ul == nil {
		t.Fatalf("init %v", err)
	}
	if ul.dir != filepath.Join(base, "units") || ul.retention != 30 {
		t.Fatalf("defaults %+v", ul)
	}
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour).Add(-3 * time.Hour)
	ev := model.NewEvent("ebpf.net", model.SeverityInfo)
	ev.PID, ev.Time = 9, hour.Add(time.Minute)
	ev.Tags["kind"], ev.Tags["dst_ip"], ev.Tags["dst_port"], ev.Tags["src_port"] = "net_connect", "10.0.0.5", "5432", "4000"
	sha := strings.Repeat("ab", 32)
	ul.agg.RecordLossSample(baseline.LossSample{At: hour.Add(-time.Second), Counters: map[string]uint64{"sensor:ebpf": 0}})
	ul.agg.ObserveUnit(ev, baseline.UnitObservation{CGroupClass: "system", Unit: "postgres-client.service", CGroupPath: "/system.slice/postgres-client.service", ExeSHA256: sha, DNSName: "db.internal"})
	ul.agg.RecordLossSample(baseline.LossSample{At: now, Counters: map[string]uint64{"sensor:ebpf": 0}})
	ul.store.WriteSync(ul.agg.FlushReady(now))
	ul.store.Stop()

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
	var units unitAPIResponse
	if err := client.Call("behavior.units", nil, &units); err != nil {
		t.Fatal(err)
	}
	if !units.Enabled || units.Units == nil || len(units.Units.Units) != 1 || units.Units.Units[0].Unit != "postgres-client.service" || units.Live == nil || !units.Live.UnitLearning {
		t.Fatalf("units %+v", units)
	}
	p := units.Units.Units[0].Profiles[0]
	if p.Ready || p.CompleteWindows != 1 || p.Assurance != baseline.UnitAssuranceLabel {
		t.Fatalf("profile %+v", p)
	}
	var dossier unitAPIResponse
	if err := client.Call("behavior.dossier", map[string]any{"unit": "postgres-client", "days": 3}, &dossier); err != nil {
		t.Fatal(err)
	}
	d := dossier.Dossier
	if d == nil || len(d.Profiles) != 1 || d.Profiles[0].Outbound[0].Names[0] != "db.internal" || d.LookbackDays != 3 {
		t.Fatalf("dossier %+v", d)
	}
	for _, bad := range []map[string]any{{"unit": "../etc"}, {"unit": "nginx.service", "sha": "XYZ"}, {"unit": "nginx.service", "extra": 1}} {
		if err := client.Call("behavior.dossier", bad, &dossier); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	// Disabled unit learning reports why.
	srv2 := localapi.NewServer(filepath.Join(t.TempDir(), "b.sock"))
	registerUnitLearningAPI(srv2, nil, nil, nil, "baseline.enabled is false")
	if err := srv2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv2.Shutdown(context.Background())
}

func TestUnitLearningDefaultOn(t *testing.T) {
	if !config.Default().Baseline.UnitLearning.Enabled {
		t.Fatal("unit learning must default ON (owner decision)")
	}
}
