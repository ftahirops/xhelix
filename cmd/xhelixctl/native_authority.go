package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
)

func newNativeAuthorityCmd() *cobra.Command {
	var policyPath string
	root := &cobra.Command{Use: "native-authority", Short: "Inspect and recover offline native-release authority state"}
	root.PersistentFlags().StringVar(&policyPath, "policy", "", "protected native authority JSON configuration")
	_ = root.MarkPersistentFlagRequired("policy")
	session := &cobra.Command{Use: "session", Short: "Repair an unclean session while retaining holds and requiring ownership reapproval"}
	root.AddCommand(session)
	printJSON := func(cmd *cobra.Command, v any) error {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(v)
	}
	session.AddCommand(&cobra.Command{Use: "inspect", Short: "Read exact state/session evidence; refuse a live writer", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := nativecontrol.LoadConfig(policyPath)
		if err != nil {
			return err
		}
		review, err := nativecontrol.InspectSession(cfg)
		if err != nil {
			return err
		}
		return printJSON(cmd, review)
	}})
	var reviewPath, reviewHash, sessionHash, keyPath, signer, reason string
	var revision uint64
	approve := &cobra.Command{Use: "approve", Short: "Sign exact reviewed state/session; does not modify the authority store", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := nativecontrol.LoadConfig(policyPath)
		if err != nil {
			return err
		}
		review, err := nativecontrol.LoadSessionInspection(reviewPath)
		if err != nil {
			return err
		}
		if err = nativecontrol.ValidateSessionInspection(cfg, review); err != nil {
			return err
		}
		if review.State.Revision != revision || review.State.Hash != reviewHash || review.SessionHash != sessionHash {
			return fmt.Errorf("reviewed revision, state hash or session hash changed")
		}
		key, err := nativecontrol.LoadRecoveryPrivateKey(keyPath)
		if err != nil {
			return err
		}
		defer clear(key)
		now := time.Now().UTC()
		a, err := nativecontrol.SignSessionRecovery(nativecontrol.SessionAuthorization{Target: cfg.Target, ResumeBootID: cfg.BootID, SessionHash: sessionHash, ExpectedRevision: revision, ExpectedHash: reviewHash, Reason: reason, Signer: signer, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, key)
		if err != nil {
			return err
		}
		if err = nativecontrol.VerifySessionRecovery(cfg, a); err != nil {
			return err
		}
		return printJSON(cmd, a)
	}}
	approve.Flags().StringVar(&reviewPath, "review", "", "private inspection JSON file copied from the target")
	approve.Flags().Uint64Var(&revision, "review-revision", 0, "exact inspected state revision")
	approve.Flags().StringVar(&reviewHash, "review-hash", "", "exact inspected state hash")
	approve.Flags().StringVar(&sessionHash, "review-session", "", "exact inspected session hash")
	approve.Flags().StringVar(&keyPath, "key", "", "private base64 Ed25519 recovery key; remains local")
	approve.Flags().StringVar(&signer, "signer", "", "configured independent recovery signer")
	approve.Flags().StringVar(&reason, "reason", "", "reviewed rationale for repairing this session")
	for _, name := range []string{"review", "review-revision", "review-hash", "review-session", "key", "signer", "reason"} {
		_ = approve.MarkFlagRequired(name)
	}
	session.AddCommand(approve)
	var approvalPath string
	recover := &cobra.Command{Use: "recover", Short: "Apply signed repair offline; add a host hold and require new ownership leases", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := nativecontrol.LoadConfig(policyPath)
		if err != nil {
			return err
		}
		a, err := nativecontrol.LoadSessionAuthorization(approvalPath)
		if err != nil {
			return err
		}
		receipt, err := nativecontrol.RecoverSession(cfg, a)
		if err != nil {
			return err
		}
		return printJSON(cmd, receipt)
	}}
	recover.Flags().StringVar(&approvalPath, "approval", "", "private signed session-recovery JSON artifact")
	_ = recover.MarkFlagRequired("approval")
	session.AddCommand(recover)
	return root
}
