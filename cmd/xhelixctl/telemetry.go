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
				Enabled         bool                       `json:"enabled"`
				MetricsListener string                     `json:"metrics_listener"`
				Sources         []telemetryhealth.Health   `json:"sources"`
				Alerts          json.RawMessage            `json:"alerts"`
				RateDetector    baseline.RateDetectorStats `json:"rate_detector"`
				SensorCoverage  []struct {
					Name     string `json:"name"`
					Healthy  bool   `json:"healthy"`
					Reason   string `json:"reason"`
					Programs []struct {
						Name     string `json:"name"`
						Loaded   bool   `json:"loaded"`
						Attached bool   `json:"attached"`
						Skipped  bool   `json:"skipped"`
						Reason   string `json:"reason"`
					} `json:"programs"`
				} `json:"sensor_coverage"`
				BPFLSM struct {
					Mode        string `json:"mode"`
					DesiredMode string `json:"desired_mode"`
					Reason      string `json:"reason"`
					Exec        struct {
						Loaded   bool   `json:"loaded"`
						Attached bool   `json:"attached"`
						Reason   string `json:"reason"`
					} `json:"exec"`
					SocketConnect struct {
						Loaded   bool   `json:"loaded"`
						Attached bool   `json:"attached"`
						Reason   string `json:"reason"`
					} `json:"socket_connect"`
					Counters struct {
						ExecAllowed   uint64 `json:"exec_allowed"`
						ExecDenied    uint64 `json:"exec_denied"`
						SocketAllowed uint64 `json:"socket_allowed"`
						SocketDenied  uint64 `json:"socket_denied"`
					} `json:"counters"`
					CountersKnown bool `json:"counters_known"`
				} `json:"bpf_lsm"`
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
			if report.MetricsListener != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Metrics listener: %s\n", report.MetricsListener)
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
			fmt.Fprintln(w, "\nSENSOR\tHEALTH\tPROGRAM\tLOADED\tATTACHED\tSTATUS\tREASON")
			for _, sensor := range report.SensorCoverage {
				state := "healthy"
				if !sensor.Healthy {
					state = "degraded"
				}
				if len(sensor.Programs) == 0 {
					fmt.Fprintf(w, "%s\t%s\t-\t-\t-\t-\t%s\n", sensor.Name, state, sensor.Reason)
				}
				for _, program := range sensor.Programs {
					status := "unavailable"
					if program.Attached {
						status = "attached"
					} else if program.Skipped {
						status = "skipped"
					} else if program.Loaded {
						status = "loaded"
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%t\t%s\t%s\n", sensor.Name, state, program.Name, program.Loaded, program.Attached, status, program.Reason)
				}
			}
			if report.BPFLSM.Mode != "" {
				fmt.Fprintf(w, "\nBPF-LSM DESIRED\tACTUAL\tEXEC\tSOCKET_CONNECT\tREASON\n%s\t%s\t%s\t%s\t%s\n", report.BPFLSM.DesiredMode, report.BPFLSM.Mode, hookState(report.BPFLSM.Exec.Loaded, report.BPFLSM.Exec.Attached, report.BPFLSM.Exec.Reason), hookState(report.BPFLSM.SocketConnect.Loaded, report.BPFLSM.SocketConnect.Attached, report.BPFLSM.SocketConnect.Reason), report.BPFLSM.Reason)
				if report.BPFLSM.CountersKnown {
					fmt.Fprintf(w, "BPF-LSM OUTCOMES\tEXEC ALLOWED\tEXEC DENIED\tSOCKET ALLOWED\tSOCKET DENIED\n\t%d\t%d\t%d\t%d\n", report.BPFLSM.Counters.ExecAllowed, report.BPFLSM.Counters.ExecDenied, report.BPFLSM.Counters.SocketAllowed, report.BPFLSM.Counters.SocketDenied)
				}
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "daemon LocalAPI socket")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable health")
	root.AddCommand(cmd)
	return root
}

func hookState(loaded, attached bool, reason string) string {
	if attached {
		return "attached"
	}
	if loaded {
		return "loaded: " + reason
	}
	if reason != "" {
		return "unavailable: " + reason
	}
	return "unavailable"
}
