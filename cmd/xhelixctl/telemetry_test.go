package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
	"github.com/xhelix/xhelix/sensors"
)

func TestTelemetryHealthCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.sock")
	s := localapi.NewServer(path)
	s.RegisterHandler("telemetry.health", func(context.Context, json.RawMessage) (any, error) {
		return map[string]any{"enabled": true, "sources": []telemetryhealth.Health{{Counter: telemetryhealth.Counter{Name: "sensor:ebpf"}, DeltaLost: 7, LostRate: 0.7, LossFraction: 0.1, Degraded: true}}, "alerts": map[string]int{"dropped": 2}}, nil
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	for _, asJSON := range []bool{false, true} {
		cmd := newTelemetryCmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		args := []string{"health", "--sock", path}
		if asJSON {
			args = append(args, "--json")
		}
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if asJSON {
			if !json.Valid(output.Bytes()) || !strings.Contains(output.String(), `"delta_lost":7`) {
				t.Fatalf("missing JSON counters: %s", &output)
			}
		} else if !strings.Contains(output.String(), "sensor:ebpf") || !strings.Contains(output.String(), "degraded") || !strings.Contains(output.String(), "10.00") {
			t.Fatalf("missing operator health: %s", &output)
		}
	}
}

func TestTelemetryHealthProgramStates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.sock")
	s := localapi.NewServer(path)
	s.RegisterHandler("telemetry.health", func(context.Context, json.RawMessage) (any, error) {
		progs := []sensors.ProgramHealth{
			{Name: "tp_proc_spawn", Hook: "tracepoint/sched/sched_process_exec", State: "attached"},
			{Name: "kp_loaded_only", State: "loaded"},
			{Name: "xh_fc_x", State: "skipped", Reason: "not supported"},
			{Name: "xdp_drop", State: "not_loaded", Reason: "enforcement-only"},
		}
		return map[string]any{"enabled": true, "sensor_coverage": []map[string]any{{"name": "ebpf", "healthy": true, "programs": progs}}}, nil
	})
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	cmd := newTelemetryCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"health", "--sock", path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[0] == "ebpf" {
			rows[f[2]] = f[3:6]
		}
	}
	for name, want := range map[string][]string{
		"tp_proc_spawn":  {"true", "true", "attached"},
		"kp_loaded_only": {"true", "false", "loaded"},
		"xh_fc_x":        {"false", "false", "skipped"},
		"xdp_drop":       {"false", "false", "unavailable"},
	} {
		if got := rows[name]; strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("%s = %v, want %v\n%s", name, got, want, &out)
		}
	}
}
