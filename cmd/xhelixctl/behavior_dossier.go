package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tier"
)

// unitAPIReply mirrors cmd/xhelix unitAPIResponse.
type unitAPIReply struct {
	Enabled      bool                  `json:"enabled"`
	Reason       string                `json:"reason,omitempty"`
	Live         *baseline.Stats       `json:"live,omitempty"`
	Store        *baseline.StoreStats  `json:"store,omitempty"`
	Units        *baseline.UnitsReport `json:"units,omitempty"`
	Dossier      *baseline.UnitDossier `json:"dossier,omitempty"`
	UnitNoDigest uint64                `json:"unit_no_digest,omitempty"`
}

func callUnitAPI(sock, method string, req any) (json.RawMessage, *unitAPIReply, error) {
	client, err := localapi.Dial(sock)
	if err != nil {
		return nil, nil, fmt.Errorf("dial behavior API: %w", err)
	}
	defer client.Close()
	var raw json.RawMessage
	if err := client.Call(method, req, &raw); err != nil {
		return nil, nil, err
	}
	var reply unitAPIReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, nil, err
	}
	return raw, &reply, nil
}

func writeJSON(w io.Writer, raw json.RawMessage) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newBehaviorDossierCmd(sock *string) *cobra.Command {
	var asJSON bool
	var days int
	var sha string
	cmd := &cobra.Command{
		Use:   "dossier <unit>",
		Short: "Show everything learned for a systemd unit (per unit + exe sha256 profile)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, reply, err := callUnitAPI(*sock, "behavior.dossier", map[string]any{"unit": args[0], "sha": sha, "days": days})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			if !reply.Enabled || reply.Dossier == nil {
				fmt.Fprintf(cmd.OutOrStdout(), "unit learning disabled: %s\n", san(reply.Reason))
				return nil
			}
			renderDossier(cmd.OutOrStdout(), reply.Dossier, time.Now().UTC())
			if reply.UnitNoDigest > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "\nNOT LEARNED: %d events of this unit since daemon start had no verified executable digest (digest/bind failure, a pre-existing process whose /proc bootstrap failed, or evicted fork image); its behaviour above is incomplete and those hours are not counted as complete.\n", reply.UnitNoDigest)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the raw dossier JSON")
	cmd.Flags().IntVar(&days, "days", 0, "lookback in days (default 14, capped by retention)")
	cmd.Flags().StringVar(&sha, "sha", "", "only this executable sha256")
	return cmd
}

func newBehaviorUnitsCmd(sock *string) *cobra.Command {
	var asJSON bool
	var days int
	cmd := &cobra.Command{
		Use:   "units",
		Short: "List systemd units being learned and their readiness",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, reply, err := callUnitAPI(*sock, "behavior.units", map[string]any{"days": days})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), raw)
			}
			if !reply.Enabled || reply.Units == nil {
				fmt.Fprintf(cmd.OutOrStdout(), "unit learning disabled: %s\n", san(reply.Reason))
				return nil
			}
			renderUnits(cmd.OutOrStdout(), reply)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print raw JSON")
	cmd.Flags().IntVar(&days, "days", 0, "lookback in days (default 14)")
	return cmd
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04")
}

func orDash(list []string) string {
	if len(list) == 0 {
		return "-"
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, san(v))
	}
	return strings.Join(out, ",")
}

// san makes an untrusted string (paths, DNS names, SNI, argv shapes, comms,
// db objects, reasons — all ultimately process- or network-controlled) safe
// for a terminal: C0 controls (including \n and \t, which would forge
// lines/columns), DEL, C1 controls and invalid UTF-8 bytes are escaped as
// \xNN / \u00NN. Printable text is unchanged.
func san(s string) string {
	clean := true
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func dossierBytes(n uint64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.1fG", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1fM", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%.1fK", float64(n)/k)
	}
	return fmt.Sprintf("%d", n)
}

func readyWord(r baseline.ProfileReadiness) string {
	if r.Ready {
		return "READY"
	}
	return "learning"
}

func renderUnits(w io.Writer, reply *unitAPIReply) {
	r := reply.Units
	fmt.Fprintf(w, "Unit learning (%s)\n", san(r.Assurance))
	fmt.Fprintf(w, "readiness: %s\nlookback: %d days\n", san(r.Policy), r.LookbackDays)
	if reply.Live != nil {
		fmt.Fprintf(w, "live: observed=%d open_windows=%d dropped_events=%d loss_sampling=%v", reply.Live.UnitObserved, reply.Live.OpenWindows, reply.Live.DroppedEvents, reply.Live.LossSamples)
		if len(reply.Live.UnitSkipped) > 0 {
			fmt.Fprintf(w, " skipped=%s", formatCounts(reply.Live.UnitSkipped))
		}
		if reply.Live.UnitUnattributed > 0 || reply.Live.UnitTaintedHours > 0 {
			fmt.Fprintf(w, " unattributed=%d tainted_unit_hours=%d", reply.Live.UnitUnattributed, reply.Live.UnitTaintedHours)
		}
		fmt.Fprintln(w)
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "\nUNIT\tSHA256\tSTATE\tSTARTED\tDAYS\tACTIVE\tWINDOWS(ok/incomplete/excluded)\tBLOCKERS\tCRIT\tWARN\tNEUTRAL\tSAFE")
	tiered := time.Time{}
	for _, u := range r.Units {
		for _, p := range u.Profiles {
			tc := func(t tier.Tier) string {
				if p.TierCounts == nil {
					return "-"
				}
				return fmt.Sprint(p.TierCounts[t.String()])
			}
			if p.TieredAt.After(tiered) {
				tiered = p.TieredAt
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.1f\t%d\t%d/%d/%d\t%d\t%s\t%s\t%s\t%s\n", san(u.Unit), san(short(p.SHA256)), readyWord(*p), ts(p.LearningStarted), p.DaysElapsed, p.ActiveDays, p.CompleteWindows, p.IncompleteWindows, p.ExcludedWindows, len(p.Blockers), tc(tier.Critical), tc(tier.Warn), tc(tier.Neutral), tc(tier.Safe))
		}
	}
	defer func() {
		if !tiered.IsZero() {
			fmt.Fprintf(w, "tier counts from the periodic tier run at %s (evidence only; CRITICAL items are never allowed)\n", ts(tiered))
		} else if len(r.Units) > 0 {
			fmt.Fprintln(w, "tier counts: no tier run yet")
		}
	}()
	tw.Flush()
	if len(r.Units) == 0 {
		fmt.Fprintln(w, "(no unit profiles in the lookback window)")
	}
	for _, e := range r.HistoryErrors {
		fmt.Fprintf(w, "history: %s\n", san(e))
	}
}

func formatCounts(m map[string]uint64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", san(k), m[k]))
	}
	return strings.Join(parts, " ")
}

func formatIntCounts(m map[string]int) string {
	c := make(map[string]uint64, len(m))
	for k, v := range m {
		c[k] = uint64(v)
	}
	return formatCounts(c)
}

func renderDossier(w io.Writer, d *baseline.UnitDossier, now time.Time) {
	fmt.Fprintf(w, "=== Behaviour dossier: %s ===\n", san(d.Unit))
	fmt.Fprintf(w, "identity:  %s / %s\n", san(d.IdentitySource), san(d.Fidelity))
	fmt.Fprintf(w, "assurance: %s\n", san(d.Assurance))
	fmt.Fprintf(w, "lookback:  %d days (generated %s)\n", d.LookbackDays, ts(d.GeneratedAt))
	fmt.Fprintf(w, "readiness: %s\n", san(d.Policy))
	for _, e := range d.HistoryErrors {
		fmt.Fprintf(w, "history:   %s\n", san(e))
	}
	if len(d.Profiles) == 0 {
		fmt.Fprintln(w, "\n(no profiles learned for this unit in the lookback window)")
		return
	}
	if d.ProfilesOmitted > 0 {
		fmt.Fprintf(w, "profiles omitted (cap): %d\n", d.ProfilesOmitted)
	}
	for _, p := range d.Profiles {
		r := p.Readiness
		fmt.Fprintf(w, "\n--- profile sha256=%s ---\n", san(r.SHA256))
		fmt.Fprintf(w, "exe:        %s", orDash(p.ExePaths))
		if len(p.ShaSources) > 0 {
			fmt.Fprintf(w, "  (digest source %s)", formatCounts(p.ShaSources))
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "profile_id: %s\n", san(r.ProfileID))
		fmt.Fprintf(w, "state:      %s\n", readyWord(r))
		trunc := ""
		if r.LookbackTruncated {
			trunc = " (at lookback edge; may have started earlier)"
		}
		fmt.Fprintf(w, "learning:   started %s%s, last seen %s, %.2f days elapsed\n", ts(r.LearningStarted), trunc, ts(r.LastSeen), r.DaysElapsed)
		if len(r.TierCounts) > 0 {
			fmt.Fprintf(w, "tiers:      %s  (evidence only; CRITICAL is never allowed into policy)\n", tierCountsLine(r.TierCounts))
		}
		fmt.Fprintf(w, "evidence:   %d complete active days (observed %d); windows %d = %d complete / %d incomplete / %d excluded; events %d\n", r.ActiveDays, r.ObservedDays, r.Windows, r.CompleteWindows, r.IncompleteWindows, r.ExcludedWindows, p.Events)
		if len(r.Blockers) > 0 {
			fmt.Fprintln(w, "blockers:")
			for _, b := range r.Blockers {
				fmt.Fprintf(w, "  - %s\n", san(b))
			}
		}

		fmt.Fprintf(w, "\nOutbound destinations (%d):\n", len(p.Outbound))
		if len(p.Outbound) > 0 {
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "  TIER\tDEST\tPROTO\tNAMES(dns)\tSNI\tMATCH\tDIRECT\tCONN\tSYSCALL\tOUT\tIN\tFIRST\tLAST\tDAYS\tREPUTATION")
			for _, o := range p.Outbound {
				proto := o.Proto
				if proto == "" {
					proto = "udp?"
				}
				fmt.Fprintf(tw, "  %s\t%s:%d\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%d\t%s\n", tierLabel(o.Tier), san(o.IP), o.Port, san(proto), orDash(o.Names), orDash(o.SNIs), san(o.NameMatch), san(directLabel(o.DirectToIP)), o.Connects, o.ConnectSyscalls, dossierBytes(o.BytesOut), dossierBytes(o.BytesIn), ts(o.FirstSeen), ts(o.LastSeen), o.ActiveDays, repString(o.Reputation))
			}
			tw.Flush()
		}
		if p.UnattributedFlowBytes > 0 {
			fmt.Fprintf(w, "  unattributed flow bytes (origin unknown, not assigned): %s\n", dossierBytes(p.UnattributedFlowBytes))
		}
		if len(p.FleetEndpoints) > 0 {
			fmt.Fprintf(w, "  fleet cohorts (/16:port): %s\n", countsLine(p.FleetEndpoints, 12))
		}

		fmt.Fprintf(w, "\nInbound:\n  listen ports: %s\n", tieredCountsLine(p.ListenPorts, 32))
		if len(p.Inbound) > 0 {
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "  TIER\tLOCAL\tPEER CLASS\tBUCKET\tACCEPTS\tIN\tOUT\tFIRST\tLAST")
			for _, in := range p.Inbound {
				fmt.Fprintf(tw, "  %s\t%s:%d\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", tierLabel(in.Tier), san(in.Proto), in.LocalPort, san(in.PeerClass), san(in.Bucket), in.Accepts, dossierBytes(in.BytesIn), dossierBytes(in.BytesOut), ts(in.FirstSeen), ts(in.LastSeen))
			}
			tw.Flush()
		}

		renderExecs(w, "Exec children (spawned by this binary)", p.ChildExecs)
		renderExecs(w, "Exec (this image was executed)", p.Execs)

		fmt.Fprintf(w, "\nFiles by asset class: %s\n", tieredCountsLine(p.FileAccess, 64))
		if len(p.SensitiveFiles) > 0 {
			fmt.Fprintln(w, "  sensitive paths:")
			for _, f := range p.SensitiveFiles {
				fmt.Fprintf(w, "    %-20s r=%-6d w=%-6d %s", san(f.Class), f.Reads, f.Writes, san(f.Path))
				if f.Tier != tier.Untiered {
					fmt.Fprintf(w, "  [%s]", tierLabel(f.Tier))
				}
				fmt.Fprintln(w)
			}
		}
		fmt.Fprintf(w, "\nSecret access: %s\n", tieredCountsLine(p.SecretAccess, 64))
		fmt.Fprintf(w, "DB operations: %s\n", tieredCountsLine(p.DBOps, 64))
		fmt.Fprintf(w, "UIDs: %s\n", uidLine(p.UIDs))
		fmt.Fprintf(w, "Event families: %s\n", countsLine(p.Families, 24))

		if items := dossierItems(p); len(items) > 0 {
			renderReasonBlocks(w, items, tier.Critical, tier.Warn)
			fmt.Fprintln(w, "  (NEUTRAL/SAFE reasons: xhelixctl behavior items <unit> or --json)")
		}

		fmt.Fprintln(w, "\nHour-of-day activity (UTC, events / windows):")
		for h := 0; h < 24; h++ {
			if p.HourWindows[h] == 0 {
				continue
			}
			fmt.Fprintf(w, "  %02d  %-8d %-4d %s\n", h, p.HourOfDay[h], p.HourWindows[h], bar(p.HourOfDay[h], maxHour(p.HourOfDay)))
		}

		if len(r.IncompleteReasons) > 0 || len(r.ExclusionReasons) > 0 || len(r.DroppedFeatures) > 0 || len(p.Truncated) > 0 {
			fmt.Fprintln(w, "\nValidity:")
			if len(r.IncompleteReasons) > 0 {
				fmt.Fprintf(w, "  incomplete reasons: %s\n", formatIntCounts(r.IncompleteReasons))
			}
			if len(r.ExclusionReasons) > 0 {
				fmt.Fprintf(w, "  exclusion reasons:  %s\n", formatIntCounts(r.ExclusionReasons))
			}
			if len(r.DroppedFeatures) > 0 {
				fmt.Fprintf(w, "  overflow (dropped features): %s\n", formatCounts(r.DroppedFeatures))
			}
			if len(p.Truncated) > 0 {
				fmt.Fprintf(w, "  dossier truncated: %s\n", formatCounts(p.Truncated))
			}
			for i, iw := range p.Incomplete {
				if i >= 12 {
					fmt.Fprintf(w, "  ... %d more\n", len(p.Incomplete)-i)
					break
				}
				extra := ""
				if iw.Excluded != "" {
					extra = " excluded: " + san(iw.Excluded)
				}
				fmt.Fprintf(w, "  %s  %s%s\n", ts(iw.Hour), orDash(iw.Reasons), extra)
			}
		}
	}
}

func renderExecs(w io.Writer, title string, execs []*baseline.ExecSummary) {
	fmt.Fprintf(w, "\n%s (%d):\n", title, len(execs))
	for _, x := range execs {
		fmt.Fprintf(w, "  %s  sha256=%s  count=%d  parents=%s (%s)", san(x.Path), san(short(x.SHA256)), x.Count, orDash(x.ParentComms), shortList(x.ParentSHAs))
		if x.Tier != tier.Untiered {
			fmt.Fprintf(w, "  [%s]", tierLabel(x.Tier))
		}
		if len(x.Signals) > 0 {
			fmt.Fprintf(w, "  signals=%s", formatCounts(x.Signals))
		}
		fmt.Fprintln(w)
		shapes := make([]string, 0, len(x.Shapes))
		for s := range x.Shapes {
			shapes = append(shapes, s)
		}
		sort.Slice(shapes, func(i, j int) bool { return x.Shapes[shapes[i]] > x.Shapes[shapes[j]] })
		for _, s := range shapes {
			fmt.Fprintf(w, "      %6d  %s\n", x.Shapes[s], san(s))
		}
		if x.ShapesOther > 0 {
			fmt.Fprintf(w, "      %6d  <other shapes>\n", x.ShapesOther)
		}
	}

}

func shortList(list []string) string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		out = append(out, short(s))
	}
	return orDash(out)
}

func repString(notes []*baseline.ReputationNote) string {
	if len(notes) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(notes))
	for _, n := range notes {
		s := san(n.Query) + "=" + san(n.Strength)
		if len(n.Lists) > 0 {
			s += "[" + orDash(n.Lists) + "]"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

func countsLine(list []baseline.CountSummary, max int) string {
	if len(list) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(list))
	for i, c := range list {
		if i >= max {
			parts = append(parts, fmt.Sprintf("(+%d more)", len(list)-i))
			break
		}
		parts = append(parts, fmt.Sprintf("%s=%d", san(c.Key), c.Count))
	}
	return strings.Join(parts, " ")
}

func uidLine(m map[uint32]uint64) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]uint32, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d=%d", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func maxHour(h [24]uint64) uint64 {
	var m uint64
	for _, v := range h {
		if v > m {
			m = v
		}
	}
	return m
}

func bar(v, max uint64) string {
	if max == 0 {
		return ""
	}
	n := int(v * 30 / max)
	if n == 0 && v > 0 {
		n = 1
	}
	return strings.Repeat("#", n)
}

// directLabel shortens the Phase L2.5 direct-to-IP state for the table.
func directLabel(v string) string {
	switch v {
	case "resolved_by_process":
		return "resolved"
	case "not_resolved_observed":
		return "DIRECT"
	case "":
		return "-"
	}
	return "unavail"
}
