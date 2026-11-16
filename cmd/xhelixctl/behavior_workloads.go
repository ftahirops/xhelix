package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func readWorkloadJSON(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return fmt.Errorf("workload manifest unreadable or exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing manifest data")
	}
	return nil
}

func newBehaviorWorkloadCmd(sock *string) *cobra.Command {
	root := &cobra.Command{Use: "workload", Short: "Inspect and authenticate generation-bound workload intent"}
	call := func(cmd *cobra.Command, method string, req any) error {
		client, err := localapi.Dial(*sock)
		if err != nil {
			return err
		}
		defer client.Close()
		var result json.RawMessage
		if err := client.Call(method, req, &result); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	root.AddCommand(&cobra.Command{Use: "list", Short: "Show signed intent and recent kernel process references", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return call(cmd, "identity.workloads", nil) }})
	var manifestPath string
	apply := &cobra.Command{Use: "apply", Short: "Submit signed intent; no operation permission is granted", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var signed workloadidentity.SignedManifest
		if err := readWorkloadJSON(manifestPath, &signed); err != nil {
			return err
		}
		return call(cmd, "identity.apply", signed)
	}}
	apply.Flags().StringVar(&manifestPath, "manifest", "", "signed workload manifest JSON")
	_ = apply.MarkFlagRequired("manifest")
	root.AddCommand(apply)
	var input, keyPath, signer string
	sign := &cobra.Command{Use: "sign", Short: "Sign explicit deployment intent offline and print JSON", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var manifest workloadidentity.Manifest
		if err := readWorkloadJSON(input, &manifest); err != nil {
			return err
		}
		key, err := loadPrivateKey(keyPath)
		if err != nil {
			return err
		}
		signed, err := workloadidentity.Sign(manifest, signer, key)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(signed)
	}}
	sign.Flags().StringVar(&input, "input", "", "explicit unsigned manifest JSON")
	sign.Flags().StringVar(&keyPath, "key", "", "deployment-intent Ed25519 key, independent of behavior approval")
	sign.Flags().StringVar(&signer, "signer", "", "intent signer allowed by the local trust floor")
	for _, name := range []string{"input", "key", "signer"} {
		_ = sign.MarkFlagRequired(name)
	}
	root.AddCommand(sign)
	return root
}
