package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
	"github.com/xhelix/xhelix/sensors"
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
					Name    string              `json:"name"`
					Healthy bool                `json:"healthy"`
					Reason  string              `json:"reason"`
					Kinds   []sensors.KindCount `json:"kinds"`
					// Scoped collection (kernel sensor only).
					ScopeMode      string                  `json:"scope_mode"`
					ScopeSlices    int                     `json:"scope_slices"`
					ScopedOut      uint64                  `json:"scoped_out"`
					ScopeInScope   uint64                  `json:"scope_in_scope"`
					ScopeWorkloads []sensors.ScopeWorkload `json:"scope_workloads"`
					Programs       []struct {
						Name     string `json:"name"`
						Hook     string `json:"hook,omitempty"`
						State    string `json:"state"`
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
			// The daemon reports each program as {name, hook, state, reason}
			// (sensors.ProgramHealth); derive the boolean view from state.
			for i := range report.SensorCoverage {
				progs := report.SensorCoverage[i].Programs
				for j := range progs {
					progs[j].Loaded, progs[j].Attached, progs[j].Skipped = programFlags(progs[j].State)
				}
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
			for _, sensor := range report.SensorCoverage {
				if len(sensor.Kinds) == 0 {
					continue
				}
				fmt.Fprintf(w, "\n%s KIND\tRECEIVED\tSHED(LOW)\tDROPPED(HIGH)\n", strings.ToUpper(sensor.Name))
				for _, k := range sensor.Kinds {
					fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", k.Kind, k.Received, k.Shed, k.Dropped)
				}
			}
			for _, sensor := range report.SensorCoverage {
				if sensor.ScopeMode == "" {
					continue
				}
				fmt.Fprintf(w, "\n%s SCOPE\tSLICES IN SCOPE\tIN-SCOPE EVENTS\tFILTERED (not loss)\n%s\t%d\t%d\t%d\n",
					strings.ToUpper(sensor.Name), san(sensor.ScopeMode), sensor.ScopeSlices, sensor.ScopeInScope, sensor.ScopedOut)
				if len(sensor.ScopeWorkloads) > 0 {
					fmt.Fprintf(w, "\nWORKLOAD SLICE\tEMITTED\tLOST\tLOSS %%\n")
					for _, wl := range sensor.ScopeWorkloads {
						pct := 0.0
						if total := wl.Emitted + wl.Lost; total > 0 {
							pct = 100 * float64(wl.Lost) / float64(total)
						}
						fmt.Fprintf(w, "%s\t%d\t%d\t%.4f\n", san(wl.Slice), wl.Emitted, wl.Lost, pct)
					}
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

// programFlags maps a sensors.ProgramHealth.State to the loaded/attached/skipped
// view. "attached" implies loaded. States that are neither (not_loaded, failed,
// n/a_*) report all false and are shown with their reason.
func programFlags(state string) (loaded, attached, skipped bool) {
	switch state {
	case "attached":
		return true, true, false
	case "loaded":
		return true, false, false
	case "skipped":
		return false, false, true
	}
	return false, false, false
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
