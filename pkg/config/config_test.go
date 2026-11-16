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
