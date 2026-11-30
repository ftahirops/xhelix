package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/connstate"
)

// The CLI must say what each ratio measures, show the loss counters beside
// them, and not invent ratios before any flow exists.
func TestNetflowStatsOutputLabelsRatiosAndLoss(t *testing.T) {
	var st connstate.FlowStats
	var b bytes.Buffer
	printNetflowStats(&b, st)
	if !strings.Contains(b.String(), "ratios: n/a") || strings.Contains(b.String(), "process_attach_ratio=") {
		t.Fatalf("empty table must not print ratios:\n%s", b.String())
	}
	st.FlowsTotal, st.RatiosDefined = 10, true
	st.ProcessAttachRatio, st.DirectionKnownRatio = 1, 0.8
	st.DirectionProvenRatio, st.DirectionHeuristicShare = 0.6, 0.2
	st.ConsumerSawNonOutbound = 0
	st.UnknownBytesShare = 0.25
	st.InboundListedPeer, st.RowsEvictedProcQuota = 3, 9
	st.FlowsByOrigin.Connect, st.FlowsByOrigin.Accept, st.FlowsByOrigin.Unknown = 5, 3, 2
	st.Loss = connstate.LossCounters{RingbufDrops: 1, ConsumerDrops: 2, DecodeDrops: 3, KernelDrops: 4}
	b.Reset()
	printNetflowStats(&b, st)
	out := b.String()
	for _, want := range []string{
		"process_attach_ratio=1.0000", "flows with a known owning pid / flows tracked",
		"direction_proven_ratio=0.6000", "connect/accept EVENT", "direction_heuristic_share=0.2000", "NOT proven",
		"direction_known_ratio=0.8000", "unknown_bytes_share=0.2500", "consumer_saw_non_outbound=0", "inbound_listed_peer=3", "proc_quota=9",
		"accepted_counted_outbound=0", "MUST be 0",
		"ringbuf=1 consumer=2 decode=3 kernel=4", "connect=5 accept=3 unknown=2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
