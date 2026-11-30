package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tier"
)

func tieredFixture(t *testing.T) *baseline.UnitDossier {
	t.Helper()
	dir := t.TempDir()
	st, err := baseline.NewStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a1", 32)
	at := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	src := baseline.UnitSignalNames(baseline.UnitSigBeacon | baseline.UnitSigTLSNoSNI | baseline.UnitSigRevshell | baseline.UnitSigWebshell | baseline.UnitSigYara | baseline.UnitSigIntelBadIP | baseline.UnitSigIMDSUnexpected | baseline.UnitSigRecorded | baseline.UnitSigDNSAttribution)
	w := &baseline.Window{Binary: "php-fpm.service", Subject: baseline.UnitSubject("php-fpm.service", sha), Hour: at, Events: 5, SignalSources: src,
		ExePaths: map[string]uint64{"/usr/sbin/php-fpm8.2": 5},
		NetOut: map[string]*baseline.NetOutStat{
			"10.0.0.5|3306":     {IP: "10.0.0.5", Port: 3306, Proto: "tcp", Connects: 4, FirstSeen: at, LastSeen: at},
			"203.0.113.66|443":  {IP: "203.0.113.66", Port: 443, Proto: "tcp", Connects: 9, FirstSeen: at, LastSeen: at, Signals: map[string]uint64{tier.FlagBeacon: 9}},
			"198.51.100.4|8443": {IP: "198.51.100.4", Port: 8443, Proto: "tcp", Connects: 1, FirstSeen: at, LastSeen: at, Names: []string{"evil\x1b[31m.example"}},
		},
		FileAccess: map[string]uint64{"read:config": 2},
	}
	st.WriteSync([]*baseline.Window{w})
	st.Stop()
	env := &baseline.TierEnv{
		Reputation: func(string, []string) *tier.Reputation { return &tier.Reputation{Strength: "none"} },
		DestClass: func(ip net.IP, _ string, _ uint16) (string, string) {
			if ip.IsPrivate() {
				return "private", "rfc1918"
			}
			return "unknown", ""
		},
		PackageOwned: func(string, string) (tier.Tri, string) { return tier.Yes, "dpkg:php8.2-fpm" },
	}
	d, err := baseline.BuildUnitDossier(baseline.DossierOptions{Dir: dir, Unit: "php-fpm.service", Now: at.AddDate(0, 0, 1), Incidents: func(*baseline.Subject) ([]string, error) { return nil, nil }, Tier: env})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBehaviorTieredDossierItemsCLI(t *testing.T) {
	d := tieredFixture(t)
	var items []*baseline.TieredItem
	for _, p := range d.Profiles {
		items = append(items, p.Items...)
	}
	socket := filepath.Join(t.TempDir(), "x.sock")
	srv := localapi.NewServer(socket, localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	srv.RegisterHandler("behavior.dossier", func(context.Context, json.RawMessage) (any, error) {
		return unitAPIReply{Enabled: true, Dossier: d}, nil
	})
	var gotReq map[string]any
	srv.RegisterHandler("behavior.items", func(_ context.Context, raw json.RawMessage) (any, error) {
		_ = json.Unmarshal(raw, &gotReq)
		counts := map[string]int{}
		var out []*baseline.TieredItem
		for _, it := range items {
			counts[it.Tier.String()]++
			if f, _ := gotReq["tier"].(string); f == "" || strings.EqualFold(f, it.Tier.String()) {
				out = append(out, it)
			}
		}
		return unitItemsReply{Enabled: true, Unit: "php-fpm.service", Rubric: tier.RubricVersion, Counts: counts, Items: out, Log: &tier.LogStats{LastSeq: 4, Items: 4}}, nil
	})
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	run := func(wantErr bool, args ...string) string {
		cmd := newBehaviorCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append(args, "--sock", socket))
		err := cmd.Execute()
		if (err != nil) != wantErr {
			t.Fatalf("%v: err=%v\n%s", args, err, out.String())
		}
		return out.String()
	}
	out := run(false, "dossier", "php-fpm.service")
	t.Logf("sample tiered dossier output:\n%s", out)
	for _, want := range []string{
		"tiers:      CRITICAL=1 WARN=0 NEUTRAL=2 SAFE=1",
		"  TIER",
		"!! CRITICAL (NEVER ALLOWED)  203.0.113.66:443",
		"SAFE",
		"read:config=2[NEUTRAL]",
		"Reasons:",
		"[!! CRITICAL (NEVER ALLOWED)] egress egress:203.0.113.66|443",
		"beacon_unknown_or_bare_ip",
		"1 CRITICAL learned item(s): never allowed into policy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dossier missing %q", want)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatal("untrusted escape sequence reached the terminal")
	}

	out = run(false, "items", "php-fpm.service")
	t.Logf("sample items output:\n%s", out)
	for _, want := range []string{"=== Learned items: php-fpm.service (rubric " + tier.RubricVersion + ") ===", "counts: CRITICAL=1 WARN=0 NEUTRAL=2 SAFE=1", "TIER", "egress:10.0.0.5|3306", "!! CRITICAL (NEVER ALLOWED)", "evidence only"} {
		if !strings.Contains(out, want) {
			t.Errorf("items missing %q", want)
		}
	}
	out = run(false, "items", "php-fpm.service", "--tier", "critical")
	if gotReq["tier"] != "critical" || strings.Contains(out, "egress:10.0.0.5|3306") || !strings.Contains(out, "203.0.113.66") {
		t.Fatalf("tier filter: %v\n%s", gotReq, out)
	}
	run(true, "items", "php-fpm.service", "--tier", "earn")
	out = run(false, "items", "php-fpm.service", "--json")
	var reply unitItemsReply
	if err := json.Unmarshal([]byte(out), &reply); err != nil || len(reply.Items) != 4 || reply.Items[0].Reasons == nil {
		t.Fatalf("json %v %d", err, len(reply.Items))
	}
}

func TestItemLogVerifyCLIOffline(t *testing.T) {
	dir := t.TempDir()
	l, err := tier.OpenItemLog(dir, tier.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append([]tier.Record{{Unit: "a.service", SHA256: "s", Kind: tier.KindEgress, Key: "egress:" + string(rune('a'+i)), Tier: tier.Neutral, Change: tier.ChangeFirstSeen}}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	run := func(wantErr bool, args ...string) string {
		cmd := newBehaviorCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); (err != nil) != wantErr {
			t.Fatalf("%v: %v\n%s", args, err, out.String())
		}
		return out.String()
	}
	out := run(false, "itemlog", "verify", "--dir", dir)
	if !strings.Contains(out, ": OK") || !strings.Contains(out, "records 3 in 1 segment(s), seq 1..3") {
		t.Fatalf("verify ok:\n%s", out)
	}
	segs, _ := filepath.Glob(filepath.Join(dir, "items-*.jsonl"))
	raw, _ := os.ReadFile(segs[0])
	os.WriteFile(segs[0], bytes.Replace(raw, []byte(`"key":"egress:b"`), []byte(`"key":"egress:B"`), 1), 0o600)
	out = run(true, "itemlog", "verify", "--dir", dir)
	t.Logf("sample tampered verify output:\n%s", out)
	if !strings.Contains(out, "FAILED") || !strings.Contains(out, "at seq 2") {
		t.Fatalf("tamper not reported:\n%s", out)
	}
}
