package main

import (
	"encoding/json"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func newNativeReleaseCmd() *cobra.Command {
	var socket string
	root := &cobra.Command{Use: "native-release", Short: "Inspect native release and submit signed authority changes"}
	root.PersistentFlags().StringVar(&socket, "sock", defaultSock, "root-only daemon management socket")
	call := func(cmd *cobra.Command, method string, request any) error {
		client, err := localapi.Dial(socket)
		if err != nil {
			return err
		}
		defer client.Close()
		var result json.RawMessage
		if err := client.Call(method, request, &result); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	root.AddCommand(&cobra.Command{Use: "status", Short: "Show native runtime health and socket counters", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return call(cmd, "native.release.status", struct{}{})
	}})
	root.AddCommand(&cobra.Command{Use: "inspect", Short: "Inspect exact native revision, ownership and holds before signing", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return call(cmd, "native.authority.inspect", struct{}{})
	}})
	root.AddCommand(&cobra.Command{Use: "bindings", Short: "Inspect measured launch admission history before signing", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return call(cmd, "native.confinement.bindings", struct{}{})
	}})
	var manifestPath, bindingPath, retirementPath string
	admit := &cobra.Command{Use: "admit", Short: "Admit an independently signed manifest and measured launch binding", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var request struct {
			Manifest workloadidentity.SignedManifest        `json:"manifest"`
			Binding  secretrelease.SignedConfinementBinding `json:"binding"`
		}
		if err := readWorkloadJSON(manifestPath, &request.Manifest); err != nil {
			return err
		}
		if err := readWorkloadJSON(bindingPath, &request.Binding); err != nil {
			return err
		}
		return call(cmd, "native.confinement.admit", request)
	}}
	admit.Flags().StringVar(&manifestPath, "manifest", "", "independently signed exact workload manifest JSON")
	admit.Flags().StringVar(&bindingPath, "approval", "", "independently signed dynamic binding JSON")
	_ = admit.MarkFlagRequired("manifest")
	_ = admit.MarkFlagRequired("approval")
	retire := &cobra.Command{Use: "retire", Short: "Retire an exact measured launch using separate signed approval", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var request secretrelease.SignedConfinementRetirement
		if err := readWorkloadJSON(retirementPath, &request); err != nil {
			return err
		}
		return call(cmd, "native.confinement.retire", request)
	}}
	retire.Flags().StringVar(&retirementPath, "approval", "", "signed exact binding retirement JSON")
	_ = retire.MarkFlagRequired("approval")
	root.AddCommand(admit, retire)
	var ownershipPath, recoveryPath string
	ownership := &cobra.Command{Use: "ownership", Short: "Apply an independently signed exact ownership lease", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var lease nativecontrol.Lease
		if err := readWorkloadJSON(ownershipPath, &lease); err != nil {
			return err
		}
		return call(cmd, "native.authority.ownership", lease)
	}}
	ownership.Flags().StringVar(&ownershipPath, "approval", "", "signed ownership lease JSON")
	_ = ownership.MarkFlagRequired("approval")
	recovery := &cobra.Command{Use: "recover", Short: "Apply separately signed recovery of an exact native hold", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var approval nativecontrol.Recovery
		if err := readWorkloadJSON(recoveryPath, &approval); err != nil {
			return err
		}
		return call(cmd, "native.authority.recover", approval)
	}}
	recovery.Flags().StringVar(&recoveryPath, "approval", "", "signed native recovery JSON")
	_ = recovery.MarkFlagRequired("approval")
	root.AddCommand(ownership, recovery)
	return root
}
