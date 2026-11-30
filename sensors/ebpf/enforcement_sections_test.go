package ebpf

import "testing"

func TestEnforcementOnlySectionIsNotSkippedCoverage(t *testing.T) {
	for _, sec := range []string{"xdp", "xdp/drop"} {
		if !isEnforcementOnlySection(sec) {
			t.Fatalf("%q must be treated as enforcement-only", sec)
		}
	}
	for _, sec := range []string{"kprobe/tcp_connect", "tracepoint/sched/sched_process_exec", "fentry/security_file_open", "uprobe/SSL_read", "xdpx"} {
		if isEnforcementOnlySection(sec) {
			t.Fatalf("%q is an observation hook and must still count as skipped when unsupported", sec)
		}
	}
}
