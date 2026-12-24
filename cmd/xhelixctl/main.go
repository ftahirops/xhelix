// Command xhelixctl is the operator's CLI helper.
//
// Phase-0 subcommands:
//
//	xhelixctl version         print build info
//	xhelixctl events tail     stream events as JSON-lines (stub)
//	xhelixctl rules lint DIR  validate rule files (stub)
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/version"
)

func main() {
	root := &cobra.Command{
		Use:   "xhelixctl",
		Short: "Operator helper for the xhelix daemon",
	}
	root.AddCommand(newVersionCmd())
	root.AddCommand(newEventsCmd())
	root.AddCommand(newRulesCmd())
	root.AddCommand(newPostureCmd())
	root.AddCommand(newHistoryCmd())
	root.AddCommand(newPassportCmd())
	root.AddCommand(newWizardCmd())
	root.AddCommand(newProtectCmd())
	root.AddCommand(newForensicCmd())
	root.AddCommand(newAlertsCmd())
	root.AddCommand(newTakeoverCmd())
	root.AddCommand(newStatusCmd())
	root.AddCommand(newReportCmd())
	root.AddCommand(newCredbrokerCmd())
	root.AddCommand(newEgressCmd())
	root.AddCommand(newCageCmd())
	root.AddCommand(newIntegrityCmd())
	root.AddCommand(newSourceCmd())
	root.AddCommand(newBRPCmd())
	root.AddCommand(newAppidentCmd())
	root.AddCommand(newSecrettaintCmd())
	root.AddCommand(newIncidentsCmd())
	root.AddCommand(newFireRateCmd())
	root.AddCommand(newFlowStatsCmd())
	root.AddCommand(newEndpointScoreCmd())
	root.AddCommand(newTopCmd())
	root.AddCommand(newXhubCmd())
	root.AddCommand(newZoneCmd())
	root.AddCommand(newSafetyCmd())
	root.AddCommand(newTLSCmd())
	root.AddCommand(newTelemetryCmd())
	root.AddCommand(newHealthCmd())
	root.AddCommand(newTracePolicyCmd())
	root.AddCommand(newProcTreeCmd())
	root.AddCommand(newNetflowCmd())
	root.AddCommand(newSessionCmd())
	root.AddCommand(newRequestCmd())
	root.AddCommand(newFilechainCmd())
	root.AddCommand(newIncidentChainCmd())
	root.AddCommand(newHopCmd())
	root.AddCommand(newReputationCmd())
	root.AddCommand(newBehaviorCmd())
	root.AddCommand(newNativeAuthorityCmd())
	root.AddCommand(newNativeReleaseCmd())
	root.AddCommand(newRecorderCmd())
	root.AddCommand(newSynthCmd())
	root.AddCommand(newReviewCmd())
	root.AddCommand(newPolicyCmd())
	root.AddCommand(newShadowCmd())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version and exit",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Printf("xhelixctl %s (commit %s)\n", version.Version, version.Commit)
			return nil
		},
	}
}
