package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase L3 operator surface: behavior items / behavior itemlog verify.
// Tiering is evidence only; nothing here changes policy or enforcement.

type unitItemsReply struct {
	Enabled  bool                   `json:"enabled"`
	Reason   string                 `json:"reason,omitempty"`
	Unit     string                 `json:"unit,omitempty"`
	Rubric   string                 `json:"rubric,omitempty"`
	Filter   string                 `json:"tier_filter,omitempty"`
	Counts   map[string]int         `json:"counts,omitempty"`
	Items    []*baseline.TieredItem `json:"items"`
	Log      *tier.LogStats         `json:"item_log,omitempty"`
	LogError string                 `json:"item_log_error,omitempty"`
	LastRun  *baseline.TierRunStats `json:"last_run,omitempty"`
	History  []string               `json:"history_errors,omitempty"`
}

type itemLogVerifyReply struct {
	Enabled bool                   `json:"enabled"`
	Reason  string                 `json:"reason,omitempty"`
	Verify  *tier.VerifyResult     `json:"verify,omitempty"`
	Log     *tier.LogStats         `json:"item_log,omitempty"`
	LastRun *baseline.TierRunStats `json:"last_run,omitempty"`
}

func callRaw(sock, method string, req any) (json.RawMessage, error) {
	client, err := localapi.Dial(sock)
	if err != nil {
		return nil, fmt.Errorf("dial behavior API: %w", err)
	}
	defer client.Close()
	var raw json.RawMessage
	if err := client.Call(method, req, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func newBehaviorItemsCmd(sock *string) *cobra.Command {
	var asJSON bool
	var days int
	var sha, tierFilter string
	cmd := &cobra.Command{
		Use:   "items <unit>",
		Short: "List every learned item of a unit with its tier (SAFE/NEUTRAL/WARN/CRITICAL) and reasons",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if tierFilter != "" {
				if _, err := tier.ParseTier(tierFilter); err != nil {
					return err
				}
			}
			raw, err := callRaw(*sock, "behavior.items", map[string]any{"unit": args[0], "sha": sha, "days": days, "tier": tierFilter})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			var reply unitItemsReply
			if err := json.Unmarshal(raw, &reply); err != nil {
				return err
			}
			renderItems(cmd.OutOrStdout(), &reply)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	cmd.Flags().IntVar(&days, "days", 0, "lookback in days (default 14, capped by retention)")
	cmd.Flags().StringVar(&sha, "sha", "", "only this executable sha256")
	cmd.Flags().StringVar(&tierFilter, "tier", "", "only items of this tier (SAFE, NEUTRAL, WARN, CRITICAL)")
	return cmd
}

func newBehaviorItemLogCmd(sock *string) *cobra.Command {
	root := &cobra.Command{Use: "itemlog", Short: "Inspect the hash-chained learned-item log"}
	var asJSON bool
	var dir string
	verify := &cobra.Command{
		Use:   "verify",
		Short: "Re-walk the item log hash chain and report tampering or truncation",
		Args:  cobra.NoArgs,
		// A failed verification is a result, not a usage error.
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var reply itemLogVerifyReply
			if dir != "" {
				// Offline verification of a copied or local log directory.
				res, err := tier.Verify(dir)
				if err != nil {
					return err
				}
				reply = itemLogVerifyReply{Enabled: true, Verify: &res}
			} else {
				raw, err := callRaw(*sock, "behavior.itemlog.verify", nil)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(raw, &reply); err != nil {
					return err
				}
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(reply); err != nil {
					return err
				}
			} else {
				renderItemLogVerify(cmd.OutOrStdout(), &reply)
			}
			if reply.Enabled && reply.Verify != nil && !reply.Verify.OK {
				return fmt.Errorf("item log verification FAILED")
			}
			return nil
		},
	}
	verify.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	verify.Flags().StringVar(&dir, "dir", "", "verify this directory locally instead of asking the daemon")
	root.AddCommand(verify)
	return root
}

func tierLabel(t tier.Tier) string {
	if t == tier.Critical {
		return "!! CRITICAL (NEVER ALLOWED)"
	}
	if t == tier.Untiered {
		return "-"
	}
	return t.String()
}

func tierCountsLine(m map[string]int) string {
	if len(m) == 0 {
		return "-"
	}
	parts := make([]string, 0, 4)
	for _, t := range []tier.Tier{tier.Critical, tier.Warn, tier.Neutral, tier.Safe} {
		parts = append(parts, fmt.Sprintf("%s=%d", t, m[t.String()]))
	}
	return strings.Join(parts, " ")
}

func renderItems(w io.Writer, r *unitItemsReply) {
	if !r.Enabled {
		fmt.Fprintf(w, "tiering unavailable: %s\n", san(r.Reason))
		return
	}
	fmt.Fprintf(w, "=== Learned items: %s (rubric %s) ===\n", san(r.Unit), san(r.Rubric))
	fmt.Fprintln(w, "tiering is evidence only: it never changes policy, allowlists or enforcement")
	fmt.Fprintf(w, "counts: %s", tierCountsLine(r.Counts))
	if r.Filter != "" {
		fmt.Fprintf(w, "  (showing %s only)", san(r.Filter))
	}
	fmt.Fprintln(w)
	if r.LogError != "" {
		fmt.Fprintf(w, "item log: UNAVAILABLE (%s)\n", san(r.LogError))
	} else if r.Log != nil {
		fmt.Fprintf(w, "item log: last seq %d, %d items tracked\n", r.Log.LastSeq, r.Log.Items)
	}
	if r.LastRun != nil {
		fmt.Fprintf(w, "last tier run: %s (%d items, %d new CRITICAL, %d incident errors)\n", ts(r.LastRun.At), r.LastRun.Items, r.LastRun.NewCritical, r.LastRun.IncidentErrors)
	}
	for _, e := range r.History {
		fmt.Fprintf(w, "history: %s\n", san(e))
	}
	if len(r.Items) == 0 {
		fmt.Fprintln(w, "\n(no items)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "\nTIER\tKIND\tSHA256\tITEM")
	for _, it := range r.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", tierLabel(it.Tier), san(string(it.Kind)), san(short(it.SHA256)), san(it.Key))
	}
	tw.Flush()
	renderReasonBlocks(w, r.Items)
}

// renderReasonBlocks prints the reasons of items in the given tiers,
// CRITICAL first (informational reasons only for CRITICAL items).
func renderReasonBlocks(w io.Writer, items []*baseline.TieredItem, tiers ...tier.Tier) {
	if len(tiers) == 0 {
		tiers = []tier.Tier{tier.Critical, tier.Warn, tier.Neutral, tier.Safe}
	}
	printed := false
	for _, want := range tiers {
		for _, it := range items {
			if it.Tier != want {
				continue
			}
			if !printed {
				fmt.Fprintln(w, "\nReasons:")
				printed = true
			}
			fmt.Fprintf(w, "  [%s] %s %s\n", tierLabel(it.Tier), san(string(it.Kind)), san(it.Key))
			for _, rs := range it.Reasons {
				if rs.Effect == tier.EffectInfo && it.Tier != tier.Critical {
					continue
				}
				fmt.Fprintf(w, "      %-11s %s", san(rs.Effect), san(rs.Signal))
				if rs.Value != "" {
					fmt.Fprintf(w, " = %s", san(rs.Value))
				}
				fmt.Fprintln(w)
			}
		}
	}
}

func renderItemLogVerify(w io.Writer, r *itemLogVerifyReply) {
	if !r.Enabled || r.Verify == nil {
		fmt.Fprintf(w, "item log unavailable: %s\n", san(r.Reason))
		return
	}
	v := r.Verify
	state := "OK"
	if !v.OK {
		state = "FAILED"
	}
	fmt.Fprintf(w, "item log %s: %s\n", san(v.Dir), state)
	if v.OK {
		fmt.Fprintf(w, "  records %d in %d segment(s), seq %d..%d\n", v.Records, v.Segments, v.FirstSeq, v.LastSeq)
	} else {
		fmt.Fprintf(w, "  verified prefix: %d record(s) in %d segment(s) before the failure\n", v.Records, v.Segments)
	}
	if v.Pruned {
		fmt.Fprintf(w, "  records before seq %d removed by retention (matches the head's prune point)\n", v.FirstSeq)
	}
	if v.HeadStale {
		fmt.Fprintln(w, "  head lagged the chain tail (unclean shutdown); not tampering")
	}
	if !v.OK {
		fmt.Fprintf(w, "  error: %s", san(v.Error))
		if v.BadSeq != 0 {
			fmt.Fprintf(w, " (at seq %d", v.BadSeq)
			if v.Segment != "" {
				fmt.Fprintf(w, ", segment %s", san(v.Segment))
			}
			fmt.Fprint(w, ")")
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "  note: the chain is hash-linked, not signed; a consistent full rewrite by root is not detectable")
}

// dossierItems flattens the inline tiers of a dossier profile.
func dossierItems(p *baseline.ProfileDossier) []*baseline.TieredItem {
	var out []*baseline.TieredItem
	add := func(kind tier.Kind, key string, t tier.Tier, r []tier.Reason) {
		if t != tier.Untiered {
			out = append(out, &baseline.TieredItem{Kind: kind, Key: key, Tier: t, Reasons: r})
		}
	}
	for _, o := range p.Outbound {
		// Same key as the tier items: transport-keyed records carry their
		// transport, legacy records keep egress:<ip>|<port>.
		key := fmt.Sprintf("egress:%s|%d", o.IP, o.Port)
		if o.Transport != "" && o.Transport != baseline.TransportLegacy {
			key += "|" + o.Transport
		}
		add(tier.KindEgress, key, o.Tier, o.TierReasons)
	}
	for _, in := range p.Inbound {
		add(tier.KindInbound, fmt.Sprintf("inbound:%s:%d|%s|%s", in.Proto, in.LocalPort, in.PeerClass, in.Bucket), in.Tier, in.TierReasons)
	}
	for _, c := range p.ListenPorts {
		add(tier.KindInbound, "listen:"+c.Key, c.Tier, c.TierReasons)
	}
	for _, x := range p.Execs {
		add(tier.KindExec, "exec:"+x.SHA256+"|"+x.Path, x.Tier, x.TierReasons)
	}
	for _, f := range p.SensitiveFiles {
		add(tier.KindFile, "file:"+f.Path, f.Tier, f.TierReasons)
	}
	for _, c := range p.FileAccess {
		add(tier.KindFile, "file_class:"+c.Key, c.Tier, c.TierReasons)
	}
	for _, c := range p.SecretAccess {
		add(tier.KindSecret, "secret:"+c.Key, c.Tier, c.TierReasons)
	}
	for _, c := range p.DBOps {
		add(tier.KindDB, "db:"+c.Key, c.Tier, c.TierReasons)
	}
	return out
}

// tieredCountsLine is countsLine with each entry's tier when tiered.
func tieredCountsLine(list []baseline.CountSummary, max int) string {
	if len(list) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(list))
	for i, c := range list {
		if i >= max {
			parts = append(parts, fmt.Sprintf("(+%d more)", len(list)-i))
			break
		}
		s := fmt.Sprintf("%s=%d", san(c.Key), c.Count)
		if c.Tier != tier.Untiered {
			s += "[" + tierLabel(c.Tier) + "]"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}
