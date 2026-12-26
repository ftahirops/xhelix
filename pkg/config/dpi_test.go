package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDPIDefaultsAndOverrides(t *testing.T) {
	d := Default().Sensors.DPI
	if !d.Enabled || d.IncludeLoopback {
		t.Fatalf("defaults must be enabled=true include_loopback=false: %+v", d)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("sensors:\n  dpi:\n    include_loopback: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Sensors.DPI.Enabled || !c.Sensors.DPI.IncludeLoopback {
		t.Fatalf("include_loopback override must keep enabled=true: %+v", c.Sensors.DPI)
	}
	if err := os.WriteFile(p, []byte("sensors:\n  dpi:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sensors.DPI.Enabled || c.Sensors.DPI.IncludeLoopback {
		t.Fatalf("enabled:false override lost: %+v", c.Sensors.DPI)
	}
}
