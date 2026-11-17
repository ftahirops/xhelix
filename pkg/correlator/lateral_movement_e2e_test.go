package correlator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/xhelix/xhelix/pkg/model"
)

func TestTaintedSecretEgressRuleMatchesPipelineTaintStates(t *testing.T) {
	src, err := os.ReadFile("../../ruleset/correlator/lateral_movement.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lateral.yaml"), src, 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadFromDir(dir)
	if err != nil {
		t.Fatalf("load shipped lateral-movement rules: %v", err)
	}

	var alerts []model.Alert
	eng, err := New(func(a model.Alert) { alerts = append(alerts, a) })
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Load(rules); err != nil {
		t.Fatalf("compile shipped lateral-movement rules: %v", err)
	}
	now := time.Now()
	eng.Ingest(context.Background(), model.Event{
		ID: ulid.Make(), Time: now, Sensor: "ebpf.file",
		Tags: map[string]string{
			"kind": "file_open", "secret_taint": "secret_touched",
			"cgroup_id": "987", "pkg_install_window": "false",
		},
	})
	eng.Ingest(context.Background(), model.Event{
		ID: ulid.Make(), Time: now.Add(time.Second), Sensor: "ebpf.net",
		Tags: map[string]string{
			"kind": "net_connect", "outbound": "true",
			"secret_taint": "secret_touched", "cgroup_id": "987",
			"pkg_install_window": "false",
		},
	})

	for _, a := range alerts {
		if a.RuleID == "tainted_secret_egress" {
			return
		}
	}
	t.Fatalf("shipped tainted-secret egress rule did not fire; alerts=%+v sessions=%d", alerts, eng.SessionCount())
}
