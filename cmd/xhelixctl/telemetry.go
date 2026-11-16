package main

import (
	"encoding/json"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
)

func newTelemetryCmd() *cobra.Command {
	root := &cobra.Command{Use: "telemetry", Short: "Inspect evidence loss and queue health"}
	var sock string
	var asJSON bool
	cmd := &cobra.Command{
		Use: "health", Short: "Show per-source loss rates and current coverage",
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial telemetry API: %w", err)
			}
			defer client.Close()
			var report struct {
				Enabled      bool                       `json:"enabled"`
				Sources      []telemetryhealth.Health   `json:"sources"`
				Alerts       json.RawMessage            `json:"alerts"`
				RateDetector baseline.RateDetectorStats `json:"rate_detector"`
			}
			if err := client.Call("telemetry.health", nil, &report); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
			}
			if !report.Enabled {
				fmt.Fprintln(cmd.OutOrStdout(), "Telemetry loss monitoring is disabled.")
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintf(w, "RATE PROFILES\tWARMED\tSTALE WINDOWS\n%d\t%d\t%d\n\n", report.RateDetector.Binaries, report.RateDetector.Warmed, report.RateDetector.StaleWindows)
			fmt.Fprintln(w, "SOURCE\tSTATE\tLOST/WINDOW\tLOST/SEC\tLOSS %\tQUEUE")
			for _, s := range report.Sources {
				state := "healthy"
				if s.Degraded {
					state = "degraded"
				}
				fmt.Fprintf(w, "%s\t%s\t%d\t%.3f\t%.2f\t%d/%d\n", s.Name, state, s.DeltaLost, s.LostRate, 100*s.LossFraction, s.QueueDepth, s.QueueCapacity)
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "daemon LocalAPI socket")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable health")
	root.AddCommand(cmd)
	return root
}
