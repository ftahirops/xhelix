package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
	"github.com/xhelix/xhelix/sensors"
)

type healthSensor struct{ health sensors.Health }

func (s healthSensor) Name() string                                    { return "test" }
func (s healthSensor) Start(context.Context, chan<- model.Event) error { return nil }
func (s healthSensor) Stop(context.Context) error                      { return nil }
func (s healthSensor) Health() sensors.Health                          { return s.health }

func TestHealthDoesNotHideTelemetryFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members []sensors.Sensor
		want    string
	}{
		{"empty", nil, "unavailable"},
		{"active", []sensors.Sensor{healthSensor{sensors.Health{Healthy: true}}}, "healthy"},
		{"failed", []sensors.Sensor{healthSensor{sensors.Health{Reason: "object missing"}}}, "degraded"},
		{"partial", []sensors.Sensor{healthSensor{sensors.Health{Healthy: true, SkippedPrograms: 2}}}, "degraded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(Config{Sensors: tc.members})
			w := httptest.NewRecorder()
			s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
			var result struct {
				Status   string            `json:"status"`
				Failures map[string]string `json:"sensor_failures"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Status != tc.want {
				t.Fatalf("status=%q want %q", result.Status, tc.want)
			}
			if tc.want == "degraded" && result.Failures["test"] == "" {
				t.Fatal("coverage failure has no explanation")
			}
		})
	}
}

func TestHealthSurfacesCurrentLossWindow(t *testing.T) {
	s := NewServer(Config{Sensors: []sensors.Sensor{healthSensor{sensors.Health{Healthy: true}}},
		TelemetryHealth: func() []telemetryhealth.Health {
			return []telemetryhealth.Health{{Counter: telemetryhealth.Counter{Name: "alert:sinks"}, DeltaLost: 3, Degraded: true}}
		},
	})
	w := httptest.NewRecorder()
	s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var result struct {
		Status   string
		Failures map[string]string `json:"sensor_failures"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "degraded" || result.Failures["alert:sinks"] == "" {
		t.Fatalf("loss hidden by healthy sensors: %+v", result)
	}
}
