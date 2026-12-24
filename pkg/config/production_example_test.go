package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

const productionExample = "../../examples/xhelix.production.yaml"

// The production preset must load through the real loader, and must not
// contain keys the Config struct silently ignores (Load is not strict, so a
// typo'd cap would otherwise be a no-op).
func TestProductionExampleLoadsAndIsStrict(t *testing.T) {
	data, err := os.ReadFile(productionExample)
	if err != nil {
		t.Fatal(err)
	}
	var strict Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&strict); err != nil {
		t.Fatalf("unknown or invalid keys in production example: %v", err)
	}

	cfg, err := Load(productionExample)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Chain.Enabled || cfg.Chain.MaxBatches != 2000 || cfg.Chain.MaxBytes != 1<<30 {
		t.Errorf("chain caps not applied: %+v", cfg.Chain)
	}
	if cfg.Sensors.EBPF.Scope != "workloads" || !cfg.Sensors.EBPF.Enabled {
		t.Errorf("scoped collection not applied: %+v", cfg.Sensors.EBPF)
	}
	if cfg.Storage.Archive.MaxSizeMB == 0 || cfg.Storage.Archive.RetentionDays == 0 || cfg.Storage.Archive.MinFreeMB == 0 {
		t.Errorf("archive caps not applied: %+v", cfg.Storage.Archive)
	}
	// A cage can only be armed with the egress guard enforcing on the dedicated
	// root that xhelix.slice provides; the preset used to omit both.
	if cfg.Hardening.Egressguard.Mode != "enforce" || cfg.Hardening.Egressguard.DedicatedCgroupRoot != "/sys/fs/cgroup/xhelix.slice" {
		t.Errorf("preset cannot arm a cage: egressguard=%+v", cfg.Hardening.Egressguard)
	}
	// Staged rollout: the example ships at the audit stage, never enforce.
	if cfg.Hardening.Seccomp.Mode != "audit" || cfg.Hardening.Landlock.Mode != "dry-run" {
		t.Errorf("hardening must start at audit stage: seccomp=%q landlock=%q",
			cfg.Hardening.Seccomp.Mode, cfg.Hardening.Landlock.Mode)
	}
}

// The shipped default must not turn the chain on.
func TestChainStaysOffByDefault(t *testing.T) {
	if Default().Chain.Enabled {
		t.Fatal("chain.enabled default changed")
	}
}

// The chain's legacy-adoption opt-in exists, defaults to OFF (silent adoption would
// let a deleted prefix plus a deleted checkpoint pass), and is read from YAML.
func TestChainAdoptUnanchoredPrefixDefaultsOffAndLoads(t *testing.T) {
	if Default().Chain.AdoptUnanchoredPrefix {
		t.Fatal("chain.adopt_unanchored_prefix must default to false")
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("chain:\n  enabled: true\n  adopt_unanchored_prefix: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil || !cfg.Chain.AdoptUnanchoredPrefix {
		t.Fatalf("not loaded: %v %+v", err, cfg.Chain)
	}
}
