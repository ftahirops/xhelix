package telemetryhealth

import (
	"bytes"
	"strings"
	"testing"
)

func TestWritePrometheusBoundsLabelsAndExportsLoss(t *testing.T) {
	sources := []Health{
		{Counter: Counter{Name: "sensor:ebpf", Total: 14, Lost: 9, QueueDepth: 3, QueueCapacity: 8}, Degraded: true},
		{Counter: Counter{Name: `sensor:/secret/path?tenant=acme`, Lost: 99}},
	}
	var out bytes.Buffer
	if err := WritePrometheus(&out, sources); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `xhelix_telemetry_source_lost_total{source="ebpf"} 9`) {
		t.Fatalf("missing known source metric: %s", got)
	}
	if !strings.Contains(got, `xhelix_telemetry_source_events_total{source="ebpf"} 14`) || !strings.Contains(got, `xhelix_telemetry_queue_depth{source="ebpf"} 3`) || !strings.Contains(got, `xhelix_telemetry_queue_capacity{source="ebpf"} 8`) {
		t.Fatalf("missing stable event/queue metrics: %s", got)
	}
	if !strings.Contains(got, `xhelix_telemetry_source_degraded{source="ebpf"} 1`) {
		t.Fatalf("missing degraded metric: %s", got)
	}
	if strings.Contains(got, "secret") || strings.Contains(got, "acme") {
		t.Fatalf("unbounded label escaped: %s", got)
	}
}

func TestWritePrometheusExportsRuntimeCoverageAndOutcomes(t *testing.T) {
	var out bytes.Buffer
	err := WritePrometheusRuntime(&out, nil, Runtime{
		KernelProgramsLoaded: 4, KernelProgramsAttached: 3, KernelProgramsSkipped: 1,
		BPFLSMExecAttached: true, BPFLSMSocketAttached: false,
		BPFLSMExecDenied: 7, BPFLSMSocketDenied: 2, BPFLSMCountersKnown: true,
		VerifiedPolicies: 5, InvalidPolicies: 1, EnforcingPolicies: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"xhelix_kernel_programs_loaded 4", "xhelix_kernel_programs_attached 3",
		"xhelix_kernel_programs_skipped 1", "xhelix_policy_verified 5",
		"xhelix_policy_invalid 1", "xhelix_policy_enforcing 0",
		"xhelix_bpflsm_exec_attached 1", "xhelix_bpflsm_socket_attached 0",
		"xhelix_bpflsm_exec_denied_total 7", "xhelix_bpflsm_socket_denied_total 2",
		"xhelix_bpflsm_counters_known 1",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing metric %q in output:\n%s", want, got)
		}
	}
	if strings.Contains(got, "policy_name") || strings.Contains(got, "path=") {
		t.Fatalf("dynamic labels leaked into metric output: %s", got)
	}
}
