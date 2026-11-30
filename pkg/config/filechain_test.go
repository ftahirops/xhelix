package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileChainDefaultsAndOverrides(t *testing.T) {
	d := Default().Sensors.FileChain
	if !d.Enabled || d.FileChainMaxAge() != 24*time.Hour || len(d.FileChainClassList()) != len(DefaultFileChainClasses) {
		t.Fatalf("defaults: %+v age=%v", d, d.FileChainMaxAge())
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	y := "sensors:\n  filechain:\n    max_age_hours: 6\n    classes: [\"/tmp\", \"/srv/*/web\", \"relative\", \"/tmp\", \"\"]\n    benign_writer_exes: [\"mybuild\"]\n    max_hops: 2\n"
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	fc := cfg.Sensors.FileChain
	if !fc.Enabled {
		t.Fatal("enabled must stay true when the file does not mention it (default true)")
	}
	if fc.FileChainMaxAge() != 6*time.Hour || fc.MaxHops != 2 || len(fc.BenignWriterExes) != 1 {
		t.Fatalf("overrides: %+v", fc)
	}
	got := fc.FileChainClassList()
	if len(got) != 2 || got[0] != "/tmp" || got[1] != "/srv/*/web" {
		t.Fatalf("class list must drop relative/blank/duplicate entries: %v", got)
	}
	if err := os.WriteFile(path, []byte("sensors:\n  filechain:\n    enabled: false\n    classes: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ = Load(path)
	if cfg.Sensors.FileChain.Enabled || len(cfg.Sensors.FileChain.FileChainClassList()) != 0 {
		t.Fatalf("explicit disable / empty class list: %+v", cfg.Sensors.FileChain)
	}
}

func TestFileChainBounds(t *testing.T) {
	c := FileChainConfig{MaxAgeHours: 100000}
	if c.FileChainMaxAge() != 720*time.Hour {
		t.Fatalf("max age not capped: %v", c.FileChainMaxAge())
	}
	c.MaxAgeHours = -3
	if c.FileChainMaxAge() != 24*time.Hour {
		t.Fatalf("negative age must fall back to the default: %v", c.FileChainMaxAge())
	}
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, "/p"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	c.Classes = many
	if len(c.FileChainClassList()) != MaxFileChainClasses {
		t.Fatalf("class list unbounded: %d", len(c.FileChainClassList()))
	}
}
