package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// newNetflowCmd: network -> process attribution accuracy (roadmap P2b-B).
func newNetflowCmd() *cobra.Command {
	root := &cobra.Command{Use: "netflow", Short: "Network flow -> process/direction attribution accuracy"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show flow-origin counters, attach/direction ratios and telemetry loss",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var st connstate.FlowStats
			if err := c.Call("netflow.stats", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(st)
			}
			printNetflowStats(os.Stdout, st)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)
	return root
}

func printNetflowStats(w io.Writer, st connstate.FlowStats) {
	fmt.Fprintf(w, "flows tracked since start: %d (live rows %d)\n", st.FlowsTotal, st.LiveRows)
	fmt.Fprintf(w, "  by origin: connect=%d accept=%d unknown=%d unknown_bidirectional=%d bidirectional=%d  (preexisting_flows=%d, udp_first_datagram=%d)\n",
		st.FlowsByOrigin.Connect, st.FlowsByOrigin.Accept, st.FlowsByOrigin.Unknown, st.FlowsByOrigin.UnknownBidirectional, st.FlowsByOrigin.Bidirectional,
		st.PreexistingFlows, st.UDPFirstDatagramOrigin)
	if !st.RatiosDefined {
		fmt.Fprintln(w, "ratios: n/a (no flows tracked yet)")
	} else {
		fmt.Fprintf(w, "process_attach_ratio=%.4f   = flows with a known owning pid / flows tracked (caveat: counts rows; the pid is whoever did the I/O, which for an inherited socket is not necessarily the opener; says nothing about flows whose records were lost)\n", st.ProcessAttachRatio)
		fmt.Fprintf(w, "direction_proven_ratio=%.4f   = flows whose direction rests on a connect/accept EVENT / flows tracked (live target >= 0.99)\n", st.DirectionProvenRatio)
		fmt.Fprintf(w, "direction_heuristic_share=%.4f = flows labelled by a heuristic (unconnected-UDP first datagram, bound-port rule, bidirectional) / flows tracked; NOT proven\n", st.DirectionHeuristicShare)
		fmt.Fprintf(w, "direction_known_ratio=%.4f     = proven + heuristic (legacy name; over-states certainty, prefer the split)\n", st.DirectionKnownRatio)
	}
	fmt.Fprintf(w, "unknown_bytes_share=%.4f   (unknown_bytes=%d, udp_peer_unknown_bytes=%d of all net_bytes observed)\n", st.UnknownBytesShare, st.UnknownBytes, st.UDPPeerUnknownBytes)
	fmt.Fprintf(w, "accepted_counted_outbound=%d   (accepted flows handed to an outbound consumer; MUST be 0)\n", st.AcceptedCountedOutbound)
	fmt.Fprintf(w, "consumer_saw_non_outbound=%d   (non-outbound flow records that reached an outbound consumer block; MUST be 0)", st.ConsumerSawNonOutbound)
	if len(st.ConsumerSawNonOutboundBy) > 0 {
		keys := make([]string, 0, len(st.ConsumerSawNonOutboundBy))
		for k := range st.ConsumerSawNonOutboundBy {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, " %s=%d", k, st.ConsumerSawNonOutboundBy[k])
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "withheld from outbound consumers: inbound=%d unknown_origin=%d events; inbound_listed_peer=%d (threat-listed peers of accepted flows: counted, not alerted)\n",
		st.WithheldInbound, st.WithheldUnknown, st.InboundListedPeer)
	fmt.Fprintf(w, "rows evicted: terminal=%d low_value=%d live_connect=%d proc_quota=%d  rows_dropped_cap=%d  origin_index=%d (evicted %d, recovered %d, rows_revived %d)\n",
		st.RowsEvictedTerminal, st.RowsEvictedLowValue, st.RowsEvictedLiveConnect, st.RowsEvictedProcQuota, st.RowsDropped,
		st.OriginIndexSize, st.OriginIndexEvicted, st.OriginsRecovered, st.RowsRevived)
	fmt.Fprintf(w, "housekeeping: origin_upgraded=%d flows_reopened=%d connect_rows_rebound=%d close_no_peer_ignored=%d\n",
		st.OriginUpgraded, st.FlowsReopened, st.ConnectRowsRebound, st.CloseNoPeerIgnored)
	if d := st.ConnectDedupe; d != nil {
		if !d.Enabled {
			fmt.Fprintln(w, "connect dedupe: DISABLED (pipeline.dedupe_connect=false): both raw records of a connect() are evaluated")
		} else {
			fmt.Fprintf(w, "connect dedupe: raw_records=%d evaluated=%d duplicates_suppressed=%d (rule evaluations avoided=%d; records, not connects)\n",
				d.EventsTotal, d.Evaluated, d.DuplicatesSuppressed, d.RuleEvalsAvoided)
			fmt.Fprintf(w, "  duplicate_unmatched=%d (kprobe with no tracepoint partner: promoted, evaluated)  reverse_merged=%d  unpaired_tracepoint=%d (failed/UDP connects: evaluated)  row_enriched=%d chain_retained=%d\n",
				d.DuplicateUnmatched, d.ReverseMerged, d.UnpairedTracepoint, d.RowEnriched, d.ChainRetained)
			fmt.Fprintf(w, "  dedupe state: size=%d evictions=%d expired=%d  (loss counters below apply: a lost record can only turn a pair into a single, never hide a connect)\n",
				d.StateSize, d.StateEvictions, d.StateExpired)
		}
	}
	fmt.Fprintf(w, "telemetry loss (eBPF sensor, same period): ringbuf=%d consumer=%d decode=%d kernel=%d\n",
		st.Loss.RingbufDrops, st.Loss.ConsumerDrops, st.Loss.DecodeDrops, st.Loss.KernelDrops)
	fmt.Fprintf(w, "  unknown-origin flows plausibly explained by that loss (upper-bound estimate, not a measurement): %d of %d unknown\n",
		st.UnknownFromLossEstimate, st.FlowsOriginUnknown)
	fmt.Fprintln(w, "  (ratios cover tracked flows only; a flow whose records were dropped never entered the table, so any loss above bounds the ratios from above)")
}
