package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cagedns"
)

// `xhelixctl cage dns status`: the refresher's view (cage.dns on the daemon).
func newCageDNSCmd() *cobra.Command {
	root := &cobra.Command{Use: "dns", Short: "Hostname-aware egress for caged workloads (names resolved into the IP allow set)"}
	var sock string
	var asJSON bool
	status := &cobra.Command{Use: "status", Short: "Show declared names, resolved addresses, age and errors", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st cagedns.Status
			if err := cageCall(sock, "cage.dns", nil, &st); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(st)
			}
			fmt.Fprintf(out, "DNS refresh: enabled=%v running=%v\n", st.Enabled, st.Running)
			if st.Note != "" {
				fmt.Fprintf(out, "Note: %s\n", san(st.Note))
			}
			if st.LastRun != "" {
				fmt.Fprintf(out, "Last run: %s   max stale: %ds\n", st.LastRun, st.MaxStaleSecs)
			}
			if st.LastError != "" {
				fmt.Fprintf(out, "Last error: %s\n", san(st.LastError))
			}
			if len(st.LegacyFiles) > 0 {
				fmt.Fprintf(out, "IGNORED unsigned declaration files in %s (they have no effect; hostnames now come only from the signed policy): %s\n", cagedns.DefaultDir, san(strings.Join(st.LegacyFiles, ", ")))
			}
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			for _, w := range st.Workloads {
				fmt.Fprintf(tw, "%s\tallowed=%d\tupdates=%d\t%s\n", san(w.Workload), w.Applied, w.Updates, san(w.LastError))
				for _, n := range w.Names {
					age := "never"
					if n.AgeSeconds >= 0 {
						age = fmt.Sprintf("%ds", n.AgeSeconds)
					}
					fmt.Fprintf(tw, "  %s:%d/%s\t%s\tage=%s\tfail=%d %s\n", san(n.Host), n.Port, san(n.Proto),
						san(strings.Join(n.Addrs, ",")), age, n.Failures, san(n.LastError))
				}
			}
			return tw.Flush()
		}}
	status.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	status.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	root.AddCommand(status)
	return root
}
