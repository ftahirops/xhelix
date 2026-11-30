package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
)

// buildFixtureDossier learns a small php-fpm unit through the real
// aggregator + store + dossier builder so the CLI renders real data.
func buildFixtureDossier(t *testing.T) (*baseline.UnitDossier, *baseline.UnitsReport) {
	t.Helper()
	dir := t.TempDir()
	st, err := baseline.NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := baseline.NewAggregator(baseline.Config{UnitLearning: true, KeepHours: 1})
	sha := strings.Repeat("a1", 32)
	child := strings.Repeat("c3", 32)
	o := baseline.UnitObservation{CGroupClass: "system", Unit: "php-fpm.service", CGroupPath: "/system.slice/php-fpm.service", ExeSHA256: sha, ShaSource: "exec_bound", ExePath: "/usr/sbin/php-fpm8.2"}
	ev := func(at time.Time, sensor, kind string, kv ...string) model.Event {
		e := model.NewEvent(sensor, model.SeverityInfo)
		e.Time, e.PID, e.UID = at, 900, 33
		e.Tags["kind"] = kind
		for i := 0; i+1 < len(kv); i += 2 {
			e.Tags[kv[i]] = kv[i+1]
		}
		return e
	}
	start := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	for day := 0; day < 8; day++ {
		h := start.AddDate(0, 0, day)
		a.RecordLossSample(baseline.LossSample{At: h.Add(-time.Second), Counters: map[string]uint64{"sensor:ebpf": 0}})
		db := o
		db.FlowKnown, db.DNSName, db.SNI = true, "db.internal", "db.internal"
		a.ObserveUnit(ev(h.Add(time.Minute), "ebpf.net", "net_connect", "dst_ip", "10.0.0.5", "dst_port", "3306", "src_port", "41000"), db)
		a.ObserveUnit(ev(h.Add(2*time.Minute), "ebpf.net", "net_bytes", "dst_ip", "10.0.0.5", "dst_port", "3306", "src_port", "41000", "bytes", "4096", "dir", "out", "protocol", "tcp"), db)
		api := o
		api.FlowKnown, api.DNSName, api.SNI = true, "api.wordpress.org", "api.wordpress.org"
		a.ObserveUnit(ev(h.Add(3*time.Minute), "ebpf.net", "net_connect", "dst_ip", "198.143.164.252", "dst_port", "443", "src_port", "41001"), api)
		a.ObserveUnit(ev(h.Add(4*time.Minute), "ebpf.net", "net_accept", "dst_ip", "127.0.0.1", "dst_port", "50000", "src_port", "9000"), o)
		a.ObserveUnit(ev(h, "ebpf.net", "net_bind", "dst_port", "9000", "protocol", "tcp"), o)
		cfg := o
		cfg.AssetClass = "config"
		a.ObserveUnit(ev(h.Add(5*time.Minute), "ebpf.file", "file_open", "path", "/etc/php/8.2/fpm/php.ini", "flags", "0x0"), cfg)
		web := o
		web.AssetClass = "code_root"
		a.ObserveUnit(ev(h.Add(5*time.Minute), "ebpf.file", "file_open", "path", "/var/www/html/index.php", "flags", "0x0"), web)
		a.ObserveUnit(ev(h.Add(6*time.Minute), "ebpf", "db_query", "db_engine", "mysql", "db_verb", "SELECT", "db_object", "wp_options"), o)
		x := o
		x.ExeSHA256, x.ParentSHA256, x.ParentComm, x.ExePath = child, sha, "php-fpm8.2", "/usr/bin/convert"
		spawn := ev(h.Add(7*time.Minute), "ebpf.proc", "proc_spawn", "argv", "convert /tmp/php9f3a.png -resize 300x200 /var/www/html/wp-content/uploads/2026/11/a-300x200.png")
		spawn.Image = "/usr/bin/convert"
		a.ObserveUnit(spawn, x)
		loss := uint64(0)
		if day == 2 {
			loss = 5
		}
		a.RecordLossSample(baseline.LossSample{At: h.Add(2 * time.Hour), Counters: map[string]uint64{"sensor:ebpf": loss}})
		st.WriteSync(a.FlushReady(h.Add(3 * time.Hour)))
		a.RecordLossSample(baseline.LossSample{At: h.Add(3 * time.Hour), Counters: map[string]uint64{"sensor:ebpf": 0}})
	}
	st.Stop()
	now := start.AddDate(0, 0, 8)
	noInc := func(*baseline.Subject) ([]string, error) { return nil, nil }
	d, err := baseline.BuildUnitDossier(baseline.DossierOptions{Dir: dir, Unit: "php-fpm.service", Now: now, Incidents: noInc})
	if err != nil {
		t.Fatal(err)
	}
	u, err := baseline.BuildUnitsReport(baseline.DossierOptions{Dir: dir, Now: now, Incidents: noInc})
	if err != nil {
		t.Fatal(err)
	}
	return d, u
}

func TestBehaviorDossierAndUnitsCLI(t *testing.T) {
	dossier, units := buildFixtureDossier(t)
	socket := filepath.Join(t.TempDir(), "x.sock")
	srv := localapi.NewServer(socket, localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	var gotReq map[string]any
	srv.RegisterHandler("behavior.dossier", func(_ context.Context, raw json.RawMessage) (any, error) {
		_ = json.Unmarshal(raw, &gotReq)
		return unitAPIReply{Enabled: true, Dossier: dossier, UnitNoDigest: 12}, nil
	})
	srv.RegisterHandler("behavior.units", func(context.Context, json.RawMessage) (any, error) {
		return unitAPIReply{Enabled: true, Units: units, Live: &baseline.Stats{UnitLearning: true, UnitObserved: 42, UnitSkipped: map[string]uint64{"user_session": 3}, LossSamples: true}}, nil
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	run := func(args ...string) string {
		cmd := newBehaviorCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(args, "--sock", socket))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}
	out := run("dossier", "php-fpm.service", "--days", "10")
	t.Logf("sample dossier output:\n%s", out)
	for _, want := range []string{
		"=== Behaviour dossier: php-fpm.service ===",
		"assurance: lower-assurance: kernel cgroup->systemd unit + verified exe sha256",
		"state:      READY",
		"7 complete active days (observed 8)",
		"10.0.0.5:3306        tcp    db.internal        db.internal        match  resolved  8",
		"api.wordpress.org",
		"match",
		"listen ports: tcp:9000=8",
		"tcp:9000  loopback",
		"Exec children (spawned by this binary) (1):\n  /usr/bin/convert  sha256=c3c3c3c3c3c3  count=8  parents=php-fpm8.2 (a1a1a1a1a1a1)",
		"convert <tmp> -resize <arg> /var/www/html/wp-content/uploads/<n>/<n>/a-<n>x<n>.png",
		"Files by asset class:",
		"read:config=8",
		"config               r=8      w=0      /etc/php/8.2/fpm/php.ini",
		"DB operations: mysql|SELECT|wp_options=8",
		"Hour-of-day activity",
		"telemetry_loss:sensor:ebpf",
		"NOT LEARNED: 12 events of this unit",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dossier output missing %q", want)
		}
	}
	if gotReq["unit"] != "php-fpm.service" || gotReq["days"] != float64(10) {
		t.Fatalf("request %v", gotReq)
	}
	js := run("dossier", "php-fpm.service", "--json")
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js), &parsed); err != nil || parsed["dossier"] == nil {
		t.Fatalf("json output: %v", err)
	}
	uo := run("units")
	t.Logf("sample units output:\n%s", uo)
	for _, want := range []string{"php-fpm.service", "READY", "skipped=user_session:3", "7/1/0"} {
		if !strings.Contains(uo, want) {
			t.Errorf("units output missing %q", want)
		}
	}
}
