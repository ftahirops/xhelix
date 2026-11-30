package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.Preset != "server" {
		t.Errorf("default preset = %q, want server", cfg.Preset)
	}
	if cfg.Storage.Hot.Path == "" {
		t.Error("default hot path should be set")
	}
	if !cfg.Sensors.Heartbeat.Enabled {
		t.Error("heartbeat sensor should be enabled by default")
	}
}

func TestTelemetryHealthDefaultsAndOverrides(t *testing.T) {
	defaults := Default().TelemetryHealth
	if !defaults.Enabled || defaults.Interval != 10*time.Second || defaults.MinLost != 1 || defaults.Cooldown != 5*time.Minute {
		t.Fatalf("unexpected loss-monitor defaults: %+v", defaults)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("telemetry_health:\n  enabled: false\n  interval: 2s\n  min_lost: 9\n  cooldown: 1m\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.TelemetryHealth
	if h.Enabled || h.Interval != 2*time.Second || h.MinLost != 9 || h.Cooldown != time.Minute {
		t.Fatalf("overrides lost: %+v", h)
	}
}

func TestTelemetryMetricsOptInAndLoopbackDefault(t *testing.T) {
	defaults := Default().TelemetryMetrics
	if defaults.Enabled || defaults.Listen != "127.0.0.1:9464" {
		t.Fatalf("unsafe metrics defaults: %+v", defaults)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("telemetry_metrics:\n  enabled: true\n  listen: '[::1]:19464'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TelemetryMetrics.Enabled || cfg.TelemetryMetrics.Listen != "[::1]:19464" {
		t.Fatalf("metrics override lost: %+v", cfg.TelemetryMetrics)
	}
}

func TestLoadMissingFileReturnsDefault(t *testing.T) {
	cfg, err := Load("/does/not/exist.yaml")
	if err != nil {
		t.Fatalf("expected no error for missing file, got %v", err)
	}
	if cfg.Preset != "server" {
		t.Errorf("preset = %q, want server", cfg.Preset)
	}
}

func TestXGenStackIncidentBridgeConfigIsExplicitAndNonRoot(t *testing.T) {
	if got := Default().XGenStackIncidents; got.Enabled || got.SocketPath != "" || got.PeerUID != 0 {
		t.Fatalf("bridge must default disabled: %+v", got)
	}
	valid := "baseline:\n  enabled: true\nxgenstack_incident_bridge:\n  enabled: true\n  socket_path: /run/xhelix-runtime/xhelix-xgenstack-incidents.sock\n  peer_uid: 1234\n"
	path := filepath.Join(t.TempDir(), "bridge.yaml")
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.XGenStackIncidents.Enabled || cfg.XGenStackIncidents.PeerUID != 1234 || cfg.XGenStackIncidents.SocketPath != "/run/xhelix-runtime/xhelix-xgenstack-incidents.sock" {
		t.Fatalf("bridge config not loaded: %+v", cfg.XGenStackIncidents)
	}
	for _, bad := range []string{
		"xgenstack_incident_bridge:\n  enabled: true\n  socket_path: /run/xhelix-runtime/xhelix-xgenstack-incidents.sock\n  peer_uid: 0\n",
		"baseline:\n  enabled: true\nxgenstack_incident_bridge:\n  enabled: true\n  socket_path: /run/xhelix/xgenstack.sock\n  peer_uid: 1234\n",
		"xgenstack_incident_bridge:\n  enabled: false\n  socket_path: /run/xhelix-runtime/xhelix-xgenstack-incidents.sock\n  peer_uid: 1234\n",
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("unsafe bridge configuration accepted:\n%s", bad)
		}
	}
}

func TestMirrorRequiresLocalChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mirror.yaml")
	if err := os.WriteFile(path, []byte("chain:\n  enabled: false\n  mirror:\n    url: https://mirror.example/v1/append\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("mirror was accepted while local chain was disabled")
	}
}

func TestChainMirrorYAMLLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mirror.yaml")
	body := []byte("chain:\n  enabled: true\n  mirror:\n    url: https://mirror.example/v1/append\n    host_id: node-a\n    client_cert: /etc/xhelix/client.crt\n    client_key: /etc/xhelix/client.key\n    ca_bundle: /etc/xhelix/ca.pem\n    timeout: 5s\n    max_queue: 512\n    max_in_flight: 4\n    max_outbox_entries: 128\n    max_outbox_bytes: 2097152\n")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Chain.Mirror
	if got.URL != "https://mirror.example/v1/append" || got.HostID != "node-a" || got.Timeout != 5*time.Second || got.MaxQueue != 512 || got.MaxInFlight != 4 || got.MaxOutboxEntries != 128 || got.MaxOutboxBytes != 2097152 {
		t.Fatalf("chain mirror config not loaded exactly: %+v", got)
	}
}

func TestLoadOverridesPresetWatchPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.yaml")
	body := []byte(`
preset: desktop
sensors:
  fim:
    enabled: true
`)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Preset != "desktop" {
		t.Errorf("preset = %q, want desktop", cfg.Preset)
	}
	if len(cfg.Sensors.FIM.WatchPaths) == 0 {
		t.Error("preset should populate watch paths")
	}
}

func TestConfig_ProtectedServicesLoad(t *testing.T) {
	yml := `
protected_services:
  enabled: true
  services:
    - name: nginx-main
      kind: nginx
      role: reverse_proxy
      unit: nginx.service
      exec_path: /usr/sbin/nginx
      cgroup_prefix: /system.slice/nginx.service
      contract:
        write_roots: ["/var/log/nginx", "/run/nginx"]
        upstream_cidrs: ["10.0.0.0/24"]
        strict_read_only: true
      response:
        deception:
          enabled: true
          fake_exec: true
          sinkhole: true
          decoy_fs: true
          poison_dns: true
`
	tmp := writeTempFile(t, yml)
	defer os.Remove(tmp)

	cfg, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ProtectedServices.Enabled {
		t.Fatal("ProtectedServices should be enabled")
	}
	if len(cfg.ProtectedServices.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(cfg.ProtectedServices.Services))
	}
	s := cfg.ProtectedServices.Services[0]
	if s.Name != "nginx-main" || string(s.Kind) != "nginx" || string(s.Role) != "reverse_proxy" {
		t.Errorf("metadata wrong: %+v", s)
	}
	if s.Unit != "nginx.service" || s.ExecPath != "/usr/sbin/nginx" {
		t.Errorf("identity wrong: %+v", s)
	}
	if len(s.Contract.WriteRoots) != 2 {
		t.Errorf("WriteRoots: %v", s.Contract.WriteRoots)
	}
	if len(s.Contract.UpstreamCIDRs) != 1 || s.Contract.UpstreamCIDRs[0] != "10.0.0.0/24" {
		t.Errorf("UpstreamCIDRs: %v", s.Contract.UpstreamCIDRs)
	}
	if !s.Contract.StrictReadOnly {
		t.Error("StrictReadOnly should be true")
	}
	d := s.Response.Deception
	if !d.Enabled || !d.FakeExec || !d.Sinkhole || !d.DecoyFS || !d.PoisonDNS {
		t.Errorf("Deception flags wrong: %+v", d)
	}
}

func TestConfig_ProtectedServicesEmptyOK(t *testing.T) {
	yml := `logging: {level: info}`
	tmp := writeTempFile(t, yml)
	defer os.Remove(tmp)
	cfg, err := Load(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProtectedServices.Enabled {
		t.Fatal("absent protected_services block should default to disabled")
	}
	if len(cfg.ProtectedServices.Services) != 0 {
		t.Fatal("absent block should yield empty Services slice")
	}
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp("", "xhelix-cfg-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func TestApplyPreset_FillsTakeoverDefaults(t *testing.T) {
	cfg := ApplyPreset(Config{Preset: "server"})
	if cfg.Takeover.TickInterval != 5*time.Second {
		t.Errorf("TickInterval = %v, want 5s", cfg.Takeover.TickInterval)
	}
	if cfg.Takeover.MinScore != 50 {
		t.Errorf("MinScore = %d, want 50", cfg.Takeover.MinScore)
	}
	if cfg.Takeover.Active {
		t.Error("Active should NOT auto-enable")
	}
}

func TestApplyPreset_PreservesUserTakeoverOverrides(t *testing.T) {
	cfg := ApplyPreset(Config{
		Preset: "server",
		Takeover: TakeoverConfig{
			Active:       true,
			TickInterval: 10 * time.Second,
			MinScore:     75,
		},
	})
	if !cfg.Takeover.Active {
		t.Error("user Active=true should be preserved")
	}
	if cfg.Takeover.TickInterval != 10*time.Second {
		t.Errorf("user TickInterval=10s preserved? got %v", cfg.Takeover.TickInterval)
	}
	if cfg.Takeover.MinScore != 75 {
		t.Errorf("user MinScore=75 preserved? got %d", cfg.Takeover.MinScore)
	}
}

func TestApplyPreset_FillsForensicIngestDefaults(t *testing.T) {
	cfg := ApplyPreset(Config{Preset: "container-host"})
	if cfg.ForensicIngest.Dir != "/var/lib/xhelix/forensic" {
		t.Errorf("Dir = %q, want /var/lib/xhelix/forensic", cfg.ForensicIngest.Dir)
	}
	if cfg.ForensicIngest.ScanInterval != 5*time.Second {
		t.Errorf("ScanInterval = %v, want 5s", cfg.ForensicIngest.ScanInterval)
	}
	if cfg.ForensicIngest.PollInterval != 250*time.Millisecond {
		t.Errorf("PollInterval = %v, want 250ms", cfg.ForensicIngest.PollInterval)
	}
	if cfg.ForensicIngest.Enabled {
		t.Error("Enabled should NOT auto-enable")
	}
}

func TestApplyPreset_PreservesUserForensicOverrides(t *testing.T) {
	cfg := ApplyPreset(Config{
		Preset: "server",
		ForensicIngest: ForensicIngestConfig{
			Enabled:      true,
			Dir:          "/srv/xhelix",
			ScanInterval: 30 * time.Second,
		},
	})
	if !cfg.ForensicIngest.Enabled {
		t.Error("user Enabled=true should be preserved")
	}
	if cfg.ForensicIngest.Dir != "/srv/xhelix" {
		t.Errorf("user Dir preserved? got %q", cfg.ForensicIngest.Dir)
	}
	if cfg.ForensicIngest.ScanInterval != 30*time.Second {
		t.Errorf("user ScanInterval preserved? got %v", cfg.ForensicIngest.ScanInterval)
	}
	// PollInterval was zero — preset should still fill it.
	if cfg.ForensicIngest.PollInterval != 250*time.Millisecond {
		t.Errorf("PollInterval should be default-filled: got %v", cfg.ForensicIngest.PollInterval)
	}
}

func TestApplyPreset_ProtectedServicesStayEmpty(t *testing.T) {
	cfg := ApplyPreset(Config{Preset: "server"})
	if cfg.ProtectedServices.Enabled {
		t.Error("Enabled should NOT auto-enable")
	}
	if len(cfg.ProtectedServices.Services) != 0 {
		t.Errorf("Services should be empty, got %d", len(cfg.ProtectedServices.Services))
	}
}

func TestApplyPreset_AllPresetsGetTheDefaults(t *testing.T) {
	for _, p := range []string{"desktop", "server", "container-host", ""} {
		cfg := ApplyPreset(Config{Preset: p})
		if cfg.Takeover.TickInterval == 0 {
			t.Errorf("preset %q: Takeover.TickInterval not defaulted", p)
		}
		if cfg.ForensicIngest.Dir == "" {
			t.Errorf("preset %q: ForensicIngest.Dir not defaulted", p)
		}
	}
}

func TestDefault_DetectionAlertModeIsVisibility(t *testing.T) {
	c := Default()
	if c.Detection.AlertMode != "visibility" {
		t.Fatalf("default AlertMode must be 'visibility' for safety, got %q", c.Detection.AlertMode)
	}
}

func TestLoad_DetectionAlertMode_FromYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte("detection:\n  alert_mode: detection\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Detection.AlertMode != "detection" {
		t.Fatalf("got %q", c.Detection.AlertMode)
	}
}

func TestLoad_DetectionAlertMode_RejectsUnknown(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte("detection:\n  alert_mode: bogus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatalf("unknown alert_mode must be a load error")
	}
}

func TestLoad_DetectionAlertMode_EmptyDefaultsToVisibility(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	// A config that doesn't mention detection at all must still end up visibility.
	if err := os.WriteFile(p, []byte("preset: server\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Detection.AlertMode != "visibility" {
		t.Fatalf("absent detection block must default to visibility, got %q", c.Detection.AlertMode)
	}
}

func TestDetection_FleetRarity_DefaultsOff(t *testing.T) {
	c := Default()
	if c.Detection.FleetRarity {
		t.Fatal("FleetRarity must default OFF")
	}
	if c.Detection.FleetMinCohort != 5 {
		t.Fatalf("FleetMinCohort default: got %d want 5", c.Detection.FleetMinCohort)
	}
}

func TestDetection_FleetRarity_FromYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte("detection:\n  fleet_rarity: true\n  fleet_min_cohort: 10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Detection.FleetRarity {
		t.Fatal("fleet_rarity should load true")
	}
	if c.Detection.FleetMinCohort != 10 {
		t.Fatalf("fleet_min_cohort: got %d want 10", c.Detection.FleetMinCohort)
	}
}

func TestDetection_FleetMinCohort_EmptyDefaults(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	// fleet_rarity set but no min_cohort → normalize() must default it to 5.
	if err := os.WriteFile(p, []byte("detection:\n  fleet_rarity: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Detection.FleetMinCohort != 5 {
		t.Fatalf("absent fleet_min_cohort must default to 5, got %d", c.Detection.FleetMinCohort)
	}
}

func TestConfig_WorkflowChain_DefaultRecordWindowClosed(t *testing.T) {
	c := Default()
	if c.WorkflowChain.RecordWindow {
		t.Error("WorkflowChain.RecordWindow must default to false (no learning until operator opens it)")
	}
}

func TestConfig_Recorder_DefaultDisabled(t *testing.T) {
	c := Default()
	if c.Recorder.Enabled {
		t.Error("recorder must default disabled")
	}
	if c.Recorder.ExemplarsPerShape != 20 || c.Recorder.RetentionDays != 30 {
		t.Errorf("recorder defaults wrong: %+v", c.Recorder)
	}
	if c.Recorder.Path != "/var/lib/xhelix/recorder.db" {
		t.Errorf("recorder path wrong: %q", c.Recorder.Path)
	}
	if c.Recorder.IdleFlushSeconds != 60 {
		t.Errorf("recorder idle flush seconds wrong: %d", c.Recorder.IdleFlushSeconds)
	}
}

func TestRequiredIntelligenceConfigIsExplicit(t *testing.T) {
	if len(Default().Baseline.RequiredIntelligence) != 0 {
		t.Fatal("unexpected implicit source requirement")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("baseline:\n  required_intelligence:\n    - name: static:operator\n      max_age: 24h\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Baseline.RequiredIntelligence
	if len(p) != 1 || p[0].Name != "static:operator" || p[0].MaxAge != 24*time.Hour {
		t.Fatal("source policy lost", p)
	}
}

func TestConfig_Reputation_Defaults(t *testing.T) {
	r := Default().Reputation
	if !r.Enabled || !r.Oracles.Enabled || !r.Oracles.Quad9 || !r.Oracles.Cloudflare {
		t.Fatalf("reputation feeds + oracles must default on: %+v", r)
	}
	if r.Oracles.NextDNSProfile != "" || r.Oracles.SpamhausDQSKey != "" || r.AbuseCHAuthKey != "" {
		t.Fatalf("key-gated / NextDNS must default off: %+v", r)
	}
	// Owner decision 2026-11-30: the Tranco popularity list is ON by default
	// (it dampens single-feed threat-list hits on top-ranked apex domains).
	if r.RankListURL != "https://tranco-list.eu/top-1m.csv.zip" || r.RankTopN != 100_000 {
		t.Fatalf("rank list must default to the Tranco top-1M, top 100k: %+v", r)
	}
	if r.Oracles.CacheTTL != 24*time.Hour || r.Oracles.SelfTestInterval != 24*time.Hour || r.RefreshInterval != 6*time.Hour {
		t.Fatalf("reputation durations: %+v", r)
	}
	if err := Default().validateReputation(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

func TestConfig_Reputation_LoadAndValidate(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := Load(write("reputation:\n  disabled_feeds: [hagezi_nrd7]\n  oracles:\n    cloudflare: false\n    nextdns_profile: abc123\n"))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Reputation
	if !r.Enabled || r.Oracles.Cloudflare || !r.Oracles.Quad9 || r.Oracles.NextDNSProfile != "abc123" || len(r.DisabledFeeds) != 1 {
		t.Fatalf("merge over defaults broken: %+v", r)
	}
	for _, bad := range []string{
		"reputation:\n  refresh_interval: 1m\n",
		"reputation:\n  cache_dir: relative/dir\n",
		"reputation:\n  feed_urls: {hagezi_tif: ftp://x}\n",
		"reputation:\n  feed_urls: {hagezi_tif: \"http://mirror.example/tif.txt\"}\n",
		"reputation:\n  feed_urls: {urlhaus_hostfile: \"http://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt\"}\n",
		"reputation:\n  oracles:\n    global_qps: 500\n",
		"reputation:\n  oracles:\n    cache_ttl: 1m\n",
		"reputation:\n  oracles:\n    nextdns_api_key: k\n",
		"reputation:\n  oracles:\n    nextdns_profile: \"../x\"\n",
	} {
		if _, err := Load(write(bad)); err == nil {
			t.Errorf("accepted invalid config:\n%s", bad)
		}
	}
	if _, err := Load(write("reputation:\n  feed_urls: {hagezi_tif: \"https://mirror.example/tif.txt\"}\n")); err != nil {
		t.Errorf("https feed_url rejected: %v", err)
	}
	// Disabled section is not validated further.
	if _, err := Load(write("reputation:\n  enabled: false\n  refresh_interval: 1m\n")); err != nil {
		t.Errorf("disabled reputation must not be validated: %v", err)
	}
}

func TestDNSCaptureDefaultOnAndOverridable(t *testing.T) {
	if !Default().Sensors.DNSCapture.Enabled {
		t.Fatal("sensors.dns_capture.enabled must default to true")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "x.yaml")
	if err := os.WriteFile(path, []byte("sensors:\n  dns_capture:\n    enabled: false\n    rate_per_cpu: 512\n    attribution_horizon: 5m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Sensors.DNSCapture; c.Enabled || c.RatePerCPU != 512 || c.AttributionHorizon != 5*time.Minute {
		t.Fatalf("override: %+v", c)
	}
	path2 := filepath.Join(dir, "y.yaml")
	if err := os.WriteFile(path2, []byte("sensors:\n  ebpf:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path2); err != nil || !cfg.Sensors.DNSCapture.Enabled {
		t.Fatalf("partial sensors block dropped the default: %v %+v", err, cfg.Sensors.DNSCapture)
	}
}

func TestFCGIPortsDefaultAndValidation(t *testing.T) {
	if got := (FCGIConfig{}).FCGIPorts(); len(got) != 4 || got[0] != 9000 || got[3] != 9003 {
		t.Fatalf("default %v", got)
	}
	got := (FCGIConfig{Ports: []int{9100, 9100, 0, 70000, -1, 9101}}).FCGIPorts()
	if len(got) != 2 || got[0] != 9100 || got[1] != 9101 {
		t.Fatalf("validated %v", got)
	}
	if got := (FCGIConfig{Ports: []int{0, 99999}}).FCGIPorts(); len(got) != 4 {
		t.Fatalf("all-invalid falls back to default: %v", got)
	}
	if Default().WorkflowChain.LearnRequestChains {
		t.Fatal("learn_request_chains must default false")
	}
}

func TestFCGIUnixPathList(t *testing.T) {
	var c FCGIConfig
	if got := c.FCGIUnixPathList(); len(got) != len(DefaultFCGIUnixPaths) || got[0] != "/run/php/*.sock" {
		t.Fatalf("default=%v", got)
	}
	c.UnixPaths = []string{}
	if got := c.FCGIUnixPathList(); len(got) != 0 {
		t.Fatalf("explicit empty must disable: %v", got)
	}
	c.UnixPaths = []string{"/a.sock", "", "/a.sock", "/b/*.sock"}
	if got := c.FCGIUnixPathList(); len(got) != 2 || got[1] != "/b/*.sock" {
		t.Fatalf("dedup/blank: %v", got)
	}
	many := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		many = append(many, "/p/"+string(rune('a'+i%26))+string(rune('a'+i/26))+".sock")
	}
	c.UnixPaths = many
	if got := c.FCGIUnixPathList(); len(got) != MaxFCGIUnixPaths {
		t.Fatalf("cap: %d", len(got))
	}
}

func TestFCGIClientExeAllowlist(t *testing.T) {
	var c FCGIConfig
	got := c.FCGIClientExeList()
	want := map[string]bool{"/usr/sbin/nginx": true, "/usr/sbin/apache2": true, "/usr/sbin/httpd": true, "/usr/bin/caddy": true,
		"/usr/sbin/haproxy": true, "/usr/sbin/lighttpd": true, "/usr/local/nginx/sbin/nginx": true}
	if len(got) != len(want) {
		t.Fatalf("defaults=%v", got)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("unexpected default %q", p)
		}
	}
	// explicit empty accepts NO writer (disables the edge join); relative paths
	// and basenames can never match a canonical exec path and are dropped
	if l := (FCGIConfig{ClientExes: []string{}}).FCGIClientExeList(); len(l) != 0 {
		t.Fatalf("explicit empty list=%v", l)
	}
	if l := (FCGIConfig{ClientExes: []string{"nginx", "./nginx", "/opt/web/nginx", "/opt/web/nginx"}}).FCGIClientExeList(); len(l) != 1 || l[0] != "/opt/web/nginx" {
		t.Fatalf("cleaned list=%v", l)
	}
	if d := (FCGIConfig{}).FCGIPendingTTL(); d.Seconds() != 60 {
		t.Fatalf("default ttl=%v", d)
	}
	if d := (FCGIConfig{PendingTTLSeconds: 999999}).FCGIPendingTTL(); d.Hours() != 1 {
		t.Fatalf("capped ttl=%v", d)
	}
	if len((FCGIConfig{}).FCGIWorkerExeList()) == 0 || len((FCGIConfig{WorkerExes: []string{}}).FCGIWorkerExeList()) != 0 {
		t.Fatal("worker exe defaults/explicit-empty")
	}
}

func TestConfig_Pipeline_DedupeConnectDefaultsOn(t *testing.T) {
	if !Default().Pipeline.DedupeConnect {
		t.Fatal("pipeline.dedupe_connect must default to true")
	}
}
