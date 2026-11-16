package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
)

type behaviorIncidentResponse struct {
	Target string                 `json:"target"`
	State  baseline.IncidentState `json:"state"`
}

func newBehaviorIncidentCmd(sock *string) *cobra.Command {
	root := &cobra.Command{Use: "incident", Short: "Manage persistent learning restrictions"}
	call := func(cmd *cobra.Command, method string, req any) error {
		client, err := localapi.Dial(*sock)
		if err != nil {
			return err
		}
		defer client.Close()
		var response behaviorIncidentResponse
		if err := client.Call(method, req, &response); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(response)
	}
	root.AddCommand(&cobra.Command{Use: "list", Short: "Inspect restrictions, revision and target before release", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return call(cmd, "behavior.incidents", nil)
	}})
	var scope, organization, app, tenant, reason, evidence string
	open := &cobra.Command{Use: "open", Short: "Persist a learning freeze with incident evidence", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return call(cmd, "behavior.incident.open", map[string]any{"scope": baseline.IncidentScope{Kind: scope, Organization: organization, Application: app, Tenant: tenant}, "reason": reason, "evidence_id": evidence})
	}}
	open.Flags().StringVar(&scope, "scope", "", "explicit host or application scope")
	open.Flags().StringVar(&app, "application", "", "application ID for application scope")
	open.Flags().StringVar(&organization, "organization", "", "organization ID (empty retains legacy cross-organization scope)")
	open.Flags().StringVar(&tenant, "tenant", "", "exact tenant ID (empty is unknown tenant)")
	open.Flags().StringVar(&reason, "reason", "", "incident rationale")
	open.Flags().StringVar(&evidence, "evidence-id", "", "xhelix alert or evidence identifier")
	for _, flag := range []string{"scope", "reason", "evidence-id"} {
		_ = open.MarkFlagRequired(flag)
	}
	root.AddCommand(open)
	var id, keyPath, signer, releaseReason string
	var revision uint64
	release := &cobra.Command{Use: "release", Short: "Sign release of the exact reviewed incident revision", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		key, err := loadPrivateKey(keyPath)
		if err != nil {
			return err
		}
		client, err := localapi.Dial(*sock)
		if err != nil {
			return err
		}
		defer client.Close()
		var review behaviorIncidentResponse
		if err := client.Call("behavior.incidents", nil, &review); err != nil {
			return err
		}
		if review.State.Revision != revision {
			return fmt.Errorf("incident revision changed; list and review again")
		}
		active := false
		for _, r := range review.State.Records {
			if r.ID == id && r.ReleasedAt.IsZero() {
				active = true
			}
		}
		if !active {
			return fmt.Errorf("reviewed incident is not active")
		}
		now := time.Now().UTC()
		a, err := baseline.SignIncidentRelease(baseline.IncidentRelease{Target: review.Target, IncidentID: id, Revision: revision, Signer: signer, Reason: releaseReason, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, key)
		if err != nil {
			return err
		}
		var result behaviorIncidentResponse
		if err := client.Call("behavior.incident.release", map[string]any{"authorization": a}, &result); err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	release.Flags().StringVar(&id, "incident-id", "", "incident identifier returned by list")
	release.Flags().Uint64Var(&revision, "review-revision", 0, "exact revision inspected with list")
	release.Flags().StringVar(&keyPath, "key", "", "operator Ed25519 private key (stays local)")
	release.Flags().StringVar(&signer, "signer", "", "trusted signer identifier")
	release.Flags().StringVar(&releaseReason, "reason", "", "reviewed recovery rationale")
	for _, flag := range []string{"incident-id", "review-revision", "key", "signer", "reason"} {
		_ = release.MarkFlagRequired(flag)
	}
	root.AddCommand(release)
	return root
}
