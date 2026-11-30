package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// newIncidentChainCmd: chain-keyed incident scoring (roadmap P2b-H).
func newIncidentChainCmd() *cobra.Command {
	root := &cobra.Command{Use: "incident", Short: "Chain-keyed incident scoring: counters and the per-chain narrative"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show chain-keyed scoring counters, fallback_share, campaigns, split-risk and loss counters",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var r lineagescore.Report
			if err := c.Call("incident.stats", nil, &r); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(r)
			}
			printIncidentStats(os.Stdout, r)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)

	var limit int
	show := &cobra.Command{
		Use:   "show <chain_id|key>",
		Short: "Show the bounded ordered narrative of one chain-keyed incident",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var r lineagescore.ShowReport
			if err := c.Call("incident.show", lineagescore.ShowRequest{Key: args[0], Limit: limit}, &r); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(r)
			}
			printIncidentShow(os.Stdout, r)
			return nil
		},
	}
	show.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	show.Flags().BoolVar(&asJSON, "json", false, "print machine-readable output")
	show.Flags().IntVar(&limit, "limit", 50, "max steps/events (<=50)")
	root.AddCommand(show)
	return root
}

func sortedU64Keys(m map[string]uint64) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func printIncidentStats(w io.Writer, r lineagescore.Report) {
	s := r.Scorer
	fmt.Fprintf(w, "events_scored_total=%d  fallback_scored=%d  fallback_share=%.4f  merges_via_dropped_link=%d  campaigns=%d\n",
		s.EventsScored, s.FallbackScored, s.FallbackShare, s.MergesViaDropped, s.Campaigns)
	fmt.Fprintf(w, "split_risk_campaigns=%d  split_risk_chains=%d  states_live=%d  campaigns_live=%d\n",
		s.SplitRiskCampaigns, s.SplitRiskChains, s.StatesLive, s.CampaignsLive)
	fmt.Fprintf(w, "loss: states_evicted=%d states_evicted_in_window=%d fired_states_evicted=%d entries_evicted=%d campaigns_refused=%d (campaign table full) campaigns_emit_failed=%d unkeyed_singletons=%d\n",
		s.StatesEvicted, s.StatesEvictedInWindow, s.FiredStatesEvicted, s.EntriesEvicted, s.CampaignsRefused, s.CampaignsEmitFailed, s.Unkeyed)
	fmt.Fprintf(w, "scorer guards: duplicate_signals_suppressed=%d signals_clamped=%d sensor_buckets=%d sensor_bucket_signals=%d sensor_bucket_overflow=%d linked_from_side_refs=%d campaigns_below_chain_diversity=%d\n",
		s.DuplicateSignalsSuppressed, s.SignalsClamped, s.SensorBuckets, s.SensorBucketSignals, s.SensorBucketOverflow, s.LinkedFromSideRefs, s.CampaignsDiversityRefused)
	if len(s.ChainCombos) > 0 {
		fmt.Fprintln(w, "chain_combos_detected (per-chain observed-order evidence, in memory, since start):")
		for _, k := range sortedU64Keys(s.ChainCombos) {
			fmt.Fprintf(w, "  chain_combos_detected{name=%q} %d\n", san(k), s.ChainCombos[k])
		}
	}
	fmt.Fprintln(w, "events_by_key_kind:")
	for _, k := range sortedU64Keys(s.EventsByKeyKind) {
		fmt.Fprintf(w, "  %-22s %d\n", san(k), s.EventsByKeyKind[k])
	}
	fmt.Fprintln(w, "incidents_by_key_kind:")
	for _, k := range sortedU64Keys(s.IncidentsByKeyKind) {
		fmt.Fprintf(w, "  %-22s %d\n", san(k), s.IncidentsByKeyKind[k])
	}
	if r.Takeover.Present {
		fmt.Fprintf(w, "takeover (shadow-mode planner) keyed_by_chain=%d keyed_by_fallback=%d\n", r.Takeover.KeyedByChain, r.Takeover.KeyedByFallback)
	}
	fmt.Fprintf(w, "incident_graph open=%d chain_keyed=%d fallback_keyed=%d\n", r.IncidentGraph.Open, r.IncidentGraph.ChainKeyedOpen, r.IncidentGraph.FallbackKeyOpen)
	for _, k := range sortedU64Keys(r.LossBeside) {
		fmt.Fprintf(w, "loss_beside %s=%d\n", san(k), r.LossBeside[k])
	}
	fmt.Fprintln(w, "claims:")
	for _, c := range r.Claims {
		fmt.Fprintln(w, "  - "+c)
	}
}

func printIncidentShow(w io.Writer, r lineagescore.ShowReport) {
	fmt.Fprintf(w, "key: %s\n", san(r.Key))
	if n := r.Scorer; n != nil {
		fmt.Fprintf(w, "scorer: kind=%s score=%d tier=%s fired=%v pid_generations=%d root_type=%s phase=%s request_id=%s ingress=%s\n",
			san(n.KeyKind), n.Score, n.Tier, n.Fired, n.PIDGens, san(n.Ctx.RootType), san(n.Ctx.Phase), san(n.Ctx.RequestID), san(n.Ctx.Ingress))
		if len(n.LinkedFrom) > 0 {
			fmt.Fprintf(w, "linked_from (writer chains related by a dropped-file fact; side reference, not merged): %s\n", san(strings.Join(n.LinkedFrom, ",")))
		}
		fmt.Fprintln(w, "ordered steps (scored signals, oldest first):")
		for i, st := range n.Steps {
			i += n.StepOffset
			fmt.Fprintf(w, "  %2d. %s %s/%s %s (+%d) gen=%s\n", i+1, st.At.UTC().Format("2006-01-02T15:04:05Z"), san(st.Sensor), san(st.Kind), san(st.RuleID), st.Weight, san(st.PIDGen))
		}
	}
	if n := r.Scorer; n != nil {
		if len(n.Combos) == 0 {
			fmt.Fprintln(w, "chain combos: none (read-only, in-memory evidence; fallback/coarse keys never carry combos)")
		} else {
			fmt.Fprintln(w, "chain combos (observed order on this chain, NOT proof of causation; in-memory evidence, lost on restart, no score/tier effect):")
			for _, c := range n.Combos {
				var ev []string
				for _, e := range c.Evidence {
					ev = append(ev, fmt.Sprintf("#%d %s=%s gen=%s", e.Index+1, san(e.Role), san(e.RuleID), san(e.PIDGen)))
				}
				var gaps []string
				for _, g := range c.GapsMS {
					gaps = append(gaps, fmt.Sprintf("%dms", g))
				}
				fmt.Fprintf(w, "  %s confidence=%s steps: %s gaps=[%s] pid_generations=%d\n", san(c.ID), san(c.Confidence), strings.Join(ev, " -> "), strings.Join(gaps, ","), len(c.PIDGens))
			}
		}
	}
	if g := r.Graph; g != nil {
		fmt.Fprintf(w, "incident graph: id=%s severity=%s intent=%s evidence=%d\n", san(g.ID), san(g.Severity), san(g.Intent), g.Evidence)
	}
	if len(r.Hot) > 0 {
		fmt.Fprintln(w, "stored events carrying this chain_id (newest first):")
		for _, h := range r.Hot {
			fmt.Fprintf(w, "  %s %s/%s pid=%d comm=%s rule=%s\n", h.Time.UTC().Format("2006-01-02T15:04:05Z"), san(h.Sensor), san(h.Kind), h.PID, san(h.Comm), san(h.Rule))
		}
	}
	if r.HotNote != "" {
		fmt.Fprintln(w, "note: "+san(r.HotNote))
	}
	for _, n := range r.Notes {
		fmt.Fprintln(w, "note: "+san(n))
	}
}
