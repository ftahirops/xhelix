package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

func newBehaviorCmd() *cobra.Command {
	var sock, changesPath string
	var proposalIDs []string
	root := &cobra.Command{Use: "behavior", Short: "Review and approve persistent behavior envelopes"}
	root.PersistentFlags().StringSliceVar(&proposalIDs, "proposal", nil, "immutable proposal IDs to admit (repeat or comma separate)")
	root.PersistentFlags().StringVar(&changesPath, "changes", "", "JSON permission changes to review and sign")
	root.PersistentFlags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	readChanges := func() ([]baseline.PermissionChange, error) {
		if changesPath == "" {
			return nil, nil
		}
		f, err := os.Open(changesPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if info.Size() > 2<<20 {
			return nil, fmt.Errorf("changes file exceeds 2 MiB")
		}
		var changes []baseline.PermissionChange
		dec := json.NewDecoder(io.LimitReader(f, (2<<20)+1))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&changes); err != nil {
			return nil, err
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("trailing changes data")
		}
		return changes, nil
	}
	call := func(cmd *cobra.Command, method string, request any) error {
		client, err := localapi.Dial(sock)
		if err != nil {
			return fmt.Errorf("dial behavior API: %w", err)
		}
		defer client.Close()
		var response baseline.Review
		if err := client.Call(method, request, &response); err != nil {
			return err
		}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(response)
	}
	root.AddCommand(&cobra.Command{Use: "review", Short: "Show candidate, blockers, and exact review hash", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		changes, err := readChanges()
		if err != nil {
			return err
		}
		return call(cmd, "behavior.review", map[string]any{"changes": changes, "proposal_ids": proposalIDs})
	}})
	for _, info := range []struct{ use, short, method string }{
		{"intelligence", "Show required intelligence readiness and source validity", "behavior.intelligence"},
		{"learning", "Show mandatory attribution policy and learning exclusions", "behavior.learning"},
	} {
		root.AddCommand(&cobra.Command{Use: info.use, Short: info.short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial behavior API: %w", err)
			}
			defer client.Close()
			var response json.RawMessage
			if err := client.Call(info.method, nil, &response); err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(response)
		}})
	}

	var hash, reason, keyPath, signer string
	var workflows []string
	seal := &cobra.Command{Use: "seal", Short: "Approve the exact reviewed candidate after health checks", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		key, err := loadPrivateKey(keyPath)
		if err != nil {
			return err
		}
		client, err := localapi.Dial(sock)
		if err != nil {
			return err
		}
		defer client.Close()
		changes, err := readChanges()
		if err != nil {
			return err
		}
		var review baseline.Review
		if err := client.Call("behavior.review", map[string]any{"changes": changes, "proposal_ids": proposalIDs}, &review); err != nil {
			return err
		}
		if review.Hash != hash {
			return fmt.Errorf("candidate changed; review before signing")
		}
		if !review.Ready {
			return fmt.Errorf("candidate blocked: %v", review.Blockers)
		}
		now := time.Now().UTC()
		authorization, err := baseline.SignAuthorization(baseline.Authorization{ProposalIDs: proposalIDs, Changes: changes, Target: review.Target, Hash: hash, Signer: signer, Reason: reason, Workflows: workflows, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, key)
		if err != nil {
			return err
		}
		var result baseline.Review
		if err := client.Call("behavior.seal", map[string]any{"authorization": authorization}, &result); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	seal.Flags().StringVar(&hash, "review-hash", "", "hash returned by behavior review")
	seal.Flags().StringVar(&reason, "reason", "", "approval rationale")
	seal.Flags().StringSliceVar(&workflows, "workflow", nil, "exact profile IDs from review.workflow_measurements, each exercised and reviewed (repeat or comma separate)")
	_ = seal.MarkFlagRequired("review-hash")
	_ = seal.MarkFlagRequired("reason")
	_ = seal.MarkFlagRequired("workflow")
	seal.Flags().StringVar(&keyPath, "key", "", "operator Ed25519 private key (never sent to daemon)")
	seal.Flags().StringVar(&signer, "signer", "", "trusted key identifier")
	_ = seal.MarkFlagRequired("key")
	_ = seal.MarkFlagRequired("signer")
	root.AddCommand(seal)
	root.AddCommand(newBehaviorIncidentCmd(&sock))
	root.AddCommand(newBehaviorProposalCmd(&sock))
	root.AddCommand(newBehaviorWorkloadCmd(&sock))
	return root
}
