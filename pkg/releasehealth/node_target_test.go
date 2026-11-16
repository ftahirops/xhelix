//go:build linux

package releasehealth

import (
	"context"
	"strings"
	"testing"
)

func TestDaemonMachineTargetIsNotAHealthSourceName(t *testing.T) {
	cfg := testConfig()
	cfg.NodeID = "machine:" + strings.Repeat("a", 32)
	good := Source{Name: "task_probe", Check: func(context.Context) error { return nil }}
	f, err := New(cfg, []Source{good}, func(Fault) error { return nil })
	if err != nil {
		t.Fatalf("real daemon target rejected: %v", err)
	}
	if got := f.Status().NodeID; got != cfg.NodeID {
		t.Fatalf("target was normalized: %q", got)
	}
	if err := f.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	good.Name = "task:probe"
	if _, err := New(cfg, []Source{good}, func(Fault) error { return nil }); err == nil {
		t.Fatal("node syntax leaked into strict health-source names")
	}
	for _, bad := range []string{"machine:bad\n", "machine:bad\x00", " machine:bad", strings.Repeat("a", 129)} {
		cfg.NodeID = bad
		good.Name = "task_probe"
		if _, err := New(cfg, []Source{good}, func(Fault) error { return nil }); err == nil {
			t.Fatalf("unsafe target accepted: %q", bad)
		}
	}
}
