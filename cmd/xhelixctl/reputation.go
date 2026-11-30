package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/localapi"
)

type reputationStatusReply struct {
	Enabled bool             `json:"enabled"`
	Error   string           `json:"error,omitempty"`
	Status  domainrep.Status `json:"status"`
}

func newReputationCmd() *cobra.Command {
	var sock string
	var asJSON bool
	root := &cobra.Command{Use: "reputation", Short: "Domain/IP reputation: feed freshness, resolver-oracle self-tests, lookups"}
	root.PersistentFlags().StringVar(&sock, "sock", defaultSock, "daemon LocalAPI socket")
	root.PersistentFlags().BoolVar(&asJSON, "json", false, "print raw JSON")

	status := &cobra.Command{Use: "status", Short: "Show feed freshness and oracle self-test state", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st reputationStatusReply
			if err := reputationCall(sock, "reputation.status", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(st)
			}
			printReputationStatus(cmd.OutOrStdout(), st)
			return nil
		}}

	var noOracles bool
	check := &cobra.Command{Use: "check <domain|ip>", Short: "Look up one domain or IP (live oracle query unless --offline)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var v domainrep.Verdict
			if err := reputationCall(sock, "reputation.check", map[string]any{"query": args[0], "oracles": !noOracles}, &v); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(v)
			}
			printVerdict(cmd.OutOrStdout(), v, !noOracles)
			return nil
		}}
	check.Flags().BoolVar(&noOracles, "offline", false, "feeds + DGA only; do not send the name to resolver vendors")
	root.AddCommand(status, check)
	return root
}

func reputationCall(sock, method string, params, out any) error {
	c, err := localapi.Dial(sock)
	if err != nil {
		return fmt.Errorf("dial daemon API: %w", err)
	}
	defer c.Close()
	return c.Call(method, params, out)
}

func printReputationStatus(w io.Writer, st reputationStatusReply) {
	if !st.Enabled {
		fmt.Fprintf(w, "reputation: DISABLED (%s)\n", st.Error)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FEED\tCATEGORY\tSTATE\tENTRIES\tAGE\tLAST ERROR")
	for _, f := range st.Status.Feeds {
		state := "on"
		switch {
		case !f.Enabled:
			state = "off: " + f.OffReason
		case !f.Loaded:
			state = "on (not loaded)"
		case f.Stale:
			state = "on (STALE)"
		}
		age := "-"
		if f.AgeSeconds > 0 {
			age = (time.Duration(f.AgeSeconds) * time.Second).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", f.Name, f.Category, state, f.Entries, age, f.LastError)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
	if !st.Status.OraclesEnabled {
		fmt.Fprintln(w, "oracles: disabled")
	} else {
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ORACLE\tSTATE\tSELF-TEST\tQUERIES\tBLOCKS\tERRORS\tDETAIL")
		for _, o := range st.Status.Oracles {
			last := "never"
			if !o.LastSelfTest.IsZero() {
				last = o.LastSelfTest.Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%s\n", o.Name, o.State, last, o.Queries, o.Blocks, o.Errors, o.SelfTestDetail)
		}
		_ = tw.Flush()
		fmt.Fprintf(w, "oracle cache entries: %d, queue drops: %d\n", st.Status.CacheEntries, st.Status.QueueDropped)
	}
	fmt.Fprintf(w, "privacy: %s\n", st.Status.Privacy)
}

func printVerdict(w io.Writer, v domainrep.Verdict, live bool) {
	fmt.Fprintf(w, "%s (%s)\n", v.Query, v.Kind)
	fmt.Fprintf(w, "  strength:   %s\n", v.Strength)
	if v.Registrable != "" {
		fmt.Fprintf(w, "  registrable: %s\n", v.Registrable)
	}
	if len(v.Lists) > 0 {
		fmt.Fprintf(w, "  lists:      %s\n", strings.Join(v.Lists, ", "))
	}
	if v.Kind == "domain" {
		fmt.Fprintf(w, "  dga score:  %.2f (lexical; never a verdict alone)\n", v.DGAScore)
		fmt.Fprintf(w, "  nrd: %v  ranked: %v (rank list loaded: %v)  infra: %v\n", v.NRD, v.Ranked, v.RankLoaded, v.Infra)
	}
	for _, o := range v.Oracle {
		line := fmt.Sprintf("  oracle %-12s blocked=%v", o.Oracle, o.Blocked)
		if o.Signature != "" {
			line += " sig=" + o.Signature
		}
		if o.Reason != "" {
			line += " reason=" + o.Reason
		}
		if o.Error != "" {
			line += " error=" + o.Error
		}
		if o.Cached {
			line += " (cached)"
		}
		fmt.Fprintln(w, line)
	}
	if live && v.Kind == "domain" && len(v.Oracle) == 0 {
		fmt.Fprintln(w, "  oracles: none healthy (see `xhelixctl reputation status`)")
	}
	for _, r := range v.Reasons {
		fmt.Fprintf(w, "  - %s\n", r)
	}
}
