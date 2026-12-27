package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/sensors/dpiscoped"
)

// The daemon's JSON (sensors/dpiscoped.Health) must decode into the local
// mirror and print counters and WARN lines.
func TestPrintDPIScopedFromDaemonJSON(t *testing.T) {
	st := dpiscoped.Stats{SendCalls: 500, InScope: 100, RingRead: 80, Workloads: []dpiscoped.WorkloadStats{
		{Name: "busy", Seen: 1000, Emitted: 900, Lost: 100, User: dpiscoped.UserCounts{Read: 900, Attached: 800, GaveUp: 20, PendingDropped: 5}},
		{Name: "quiet", Seen: 50, Emitted: 50, User: dpiscoped.UserCounts{Read: 50, Attached: 50}},
	}}
	raw, err := json.Marshal(dpiscoped.BuildHealth(st, nil))
	if err != nil {
		t.Fatal(err)
	}
	var h dpiScopedHealth
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	printDPIScoped(&buf, &h)
	out := buf.String()
	for _, want := range []string{"busy", "quiet", "running", "WARN: dpi-scoped workload busy: 125 of 1000"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "WARN: dpi-scoped workload quiet") {
		t.Errorf("quiet workload warned:\n%s", out)
	}
}

func TestPrintDPIScopedNotRunning(t *testing.T) {
	raw, _ := json.Marshal(dpiscoped.BuildHealth(dpiscoped.Stats{}, errString("object missing")))
	var h dpiScopedHealth
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	printDPIScoped(&buf, &h)
	if !strings.Contains(buf.String(), "NOT RUNNING: object missing") || !strings.Contains(buf.String(), "WARN: dpi-scoped:") {
		t.Fatalf("%s", buf.String())
	}
	buf.Reset()
	printDPIScoped(&buf, nil)
	if buf.Len() != 0 {
		t.Fatal("host mode must print nothing")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
