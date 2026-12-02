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

// Scoped collection is visible to the operator: the mode, how many events
// were filtered (never called loss), and each workload's exact emitted and
// lost counts. Host mode prints no workload table.
func TestTelemetryHealthShowsScopeAndWorkloadLoss(t *testing.T) {
	render := func(coverage map[string]any) string {
		path := filepath.Join(t.TempDir(), "api.sock")
		s := localapi.NewServer(path)
		s.RegisterHandler("telemetry.health", func(context.Context, json.RawMessage) (any, error) {
			return map[string]any{"enabled": true, "sensor_coverage": []map[string]any{coverage}}, nil
		})
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer s.Shutdown(context.Background())
		cmd := newTelemetryCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"health", "--sock", path})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	scoped := render(map[string]any{"name": "ebpf", "healthy": true, "scope_mode": "workloads", "scope_slices": 2,
		"scoped_out": 60512, "scope_in_scope": 9008,
		"scope_workloads": []sensors.ScopeWorkload{
			{Slice: "/sys/fs/cgroup/xhelix.slice/xhelix-app1.slice", Emitted: 2909, Lost: 6099},
			{Slice: "/sys/fs/cgroup/xhelix.slice/xhelix-app2.slice", Emitted: 338, Lost: 0},
		}})
	fields := map[string][]string{}
	for _, line := range strings.Split(scoped, "\n") {
		if f := strings.Fields(line); len(f) >= 4 {
			fields[f[0]] = f[1:]
		}
	}
	if got := strings.Join(fields["workloads"], " "); got != "2 9008 60512" {
		t.Fatalf("scope row = %q, want slices, in-scope and filtered counts\n%s", got, scoped)
	}
	if !strings.Contains(scoped, "FILTERED (not loss)") {
		t.Fatalf("filtered events are not labelled as not-loss:\n%s", scoped)
	}
	app1 := fields["/sys/fs/cgroup/xhelix.slice/xhelix-app1.slice"]
	app2 := fields["/sys/fs/cgroup/xhelix.slice/xhelix-app2.slice"]
	if strings.Join(app1, " ") != "2909 6099 67.7065" || strings.Join(app2, " ") != "338 0 0.0000" {
		t.Fatalf("workload rows: app1=%v app2=%v\n%s", app1, app2, scoped)
	}
	host := render(map[string]any{"name": "ebpf", "healthy": true, "scope_mode": "host"})
	if !strings.Contains(host, "host") || strings.Contains(host, "WORKLOAD SLICE") {
		t.Fatalf("host mode output:\n%s", host)
	}
}
