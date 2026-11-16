package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

type behaviorProposalResponse struct {
	Target    string                    `json:"target"`
	Revision  uint64                    `json:"revision"`
	Proposals []baseline.ProposalStatus `json:"proposals"`
}

func newBehaviorProposalCmd(sock *string) *cobra.Command {
	root := &cobra.Command{Use: "proposal", Short: "Create, inspect, or reject immutable behavior proposals"}
	call := func(cmd *cobra.Command, method string, req any) error {
		client, err := localapi.Dial(*sock)
		if err != nil {
			return err
		}
		defer client.Close()
		var response json.RawMessage
		if err := client.Call(method, req, &response); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(response)
	}
	root.AddCommand(&cobra.Command{Use: "list", Short: "Inspect proposal evidence, blockers and decisions", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return call(cmd, "behavior.proposals", nil) }})
	var profile, from, until, reason, evidence string
	create := &cobra.Command{Use: "create", Short: "Snapshot one profile from a completed observation interval", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		start, err := time.Parse(time.RFC3339, from)
		if err != nil {
			return err
		}
		end, err := time.Parse(time.RFC3339, until)
		if err != nil {
			return err
		}
		return call(cmd, "behavior.proposal.create", baseline.ProposalRequest{ProfileID: profile, From: start, Until: end, Reason: reason, EvidenceID: evidence})
	}}
	create.Flags().StringVar(&profile, "profile-id", "", "subject-qualified profile identity from observed windows/verdicts")
	create.Flags().StringVar(&from, "from", "", "inclusive completed hour, RFC3339")
	create.Flags().StringVar(&until, "until", "", "exclusive completed hour, RFC3339")
	create.Flags().StringVar(&reason, "reason", "", "proposal rationale")
	create.Flags().StringVar(&evidence, "evidence-id", "", "observation or review evidence reference")
	for _, name := range []string{"profile-id", "from", "until", "reason", "evidence-id"} {
		_ = create.MarkFlagRequired(name)
	}
	root.AddCommand(create)
	var id, keyPath, signer, rejectReason string
	var revision uint64
	reject := &cobra.Command{Use: "reject", Short: "Sign rejection of an exact proposal/store revision", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		key, err := loadPrivateKey(keyPath)
		if err != nil {
			return err
		}
		client, err := localapi.Dial(*sock)
		if err != nil {
			return err
		}
		defer client.Close()
		var review behaviorProposalResponse
		if err := client.Call("behavior.proposals", nil, &review); err != nil {
			return err
		}
		if review.Revision != revision {
			return fmt.Errorf("proposal revision changed; inspect list again")
		}
		pending := false
		for _, p := range review.Proposals {
			if p.Proposal.ID == id && p.Status == "pending" {
				pending = true
			}
		}
		if !pending {
			return fmt.Errorf("proposal is not pending")
		}
		now := time.Now().UTC()
		a, err := baseline.SignProposalRejection(baseline.ProposalRejection{Target: review.Target, ProposalID: id, StoreRevision: revision, Signer: signer, Reason: rejectReason, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, key)
		if err != nil {
			return err
		}
		var result behaviorProposalResponse
		if err := client.Call("behavior.proposal.reject", map[string]any{"authorization": a}, &result); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	reject.Flags().StringVar(&id, "proposal-id", "", "immutable proposal identifier")
	reject.Flags().Uint64Var(&revision, "review-revision", 0, "exact store revision inspected with list")
	reject.Flags().StringVar(&keyPath, "key", "", "operator private key (never sent to daemon)")
	reject.Flags().StringVar(&signer, "signer", "", "trusted signer identifier")
	reject.Flags().StringVar(&rejectReason, "reason", "", "reviewed rejection rationale")
	for _, name := range []string{"proposal-id", "review-revision", "key", "signer", "reason"} {
		_ = reject.MarkFlagRequired(name)
	}
	root.AddCommand(reject)
	return root
}
