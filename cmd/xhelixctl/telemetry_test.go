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
