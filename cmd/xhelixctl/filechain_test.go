package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/sensors"
)

func TestPrintFilechainStatsShowsGuardLossAndExclusions(t *testing.T) {
	var st pipeline.FileChainStats
	st.Enabled, st.Active, st.MaxAgeSeconds = true, true, 86400
	st.Counters = map[string]uint64{"hits": 4, "exec_of_written_but_untainted": 1}
	st.Guard = pipeline.FileChainGuard{ExecsOfWritten: 4, Tainted: 3, ExecOfWrittenUntaint: 1, UntaintedRatio: 0.25, RatioDefined: true, LossBeside: 2}
	st.Loss = pipeline.FileChainLoss{DropKernel: 1, DropRingbuf: 1}
	st.Kernel = &sensors.FileChainHealth{Armed: true, MapEntries: 7, MapCapacity: 65536, Counters: map[string]uint64{"map_inserts": 9, "write_events_ratelimited": 1}, PlainEvictionsEstimate: 2,
		Degraded: true, DegradedReason: "fentry/security_path_chmod skipped: chmod-only blind spot",
		Hooks: map[string]string{"fentry/security_file_open": "attached"}, Classes: []sensors.FileChainClass{{Index: 0, Pattern: "/tmp", Dirs: []string{"/tmp"}}}, ClassWrites: []uint64{9}}
	st.Degraded, st.DegradedReason = true, "fentry/security_path_chmod skipped: chmod-only blind spot"
	st.Definitions = []string{"NOT SEEN: files written before xhelix started"}
	var b bytes.Buffer
	printFilechainStats(&b, st)
	out := b.String()
	for _, want := range []string{"exec_of_written_but_untainted=1", "untainted_ratio=0.250000", "loss_beside=2", "plain_lru_evictions_estimate (new keys - promoted - live) = 2", "DEGRADED: fentry/security_path_chmod skipped: chmod-only blind spot", "NOT coverage", "COVERAGE", "NOT SEEN", "class[0] /tmp dirs=1 writes=9"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	b.Reset()
	printFilechainStats(&b, pipeline.FileChainStats{Reason: "disabled"})
	if !strings.Contains(b.String(), "disabled") {
		t.Fatalf("disabled output: %q", b.String())
	}
}
