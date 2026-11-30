package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tracepolicy"
	"gopkg.in/yaml.v3"
)

func newTracePolicyCmd() *cobra.Command {
	root := &cobra.Command{Use: "trace-policy", Short: "Inspect the curated monitor-first kernel trace policy library"}
	var asJSON bool
	var sock string
	list := &cobra.Command{Use: "packs", Short: "List validated built-in tracing policy packs", RunE: func(cmd *cobra.Command, _ []string) error {
		packs, err := tracepolicy.BuiltinPacks()
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(packs)
		}
		w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tMODE\tHOOKS\tUSE CASE")
		for _, p := range packs {
			symbols := make([]string, 0, len(p.Policy.Hooks))
			for _, h := range p.Policy.Hooks {
				symbols = append(symbols, h.Symbol)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, p.Mode, joinTraceHooks(symbols), p.UseCase)
		}
		return w.Flush()
	}}
	list.Flags().BoolVar(&asJSON, "json", false, "print validated pack metadata as JSON")
	validate := &cobra.Command{Use: "validate", Short: "Validate every built-in trace policy pack", RunE: func(cmd *cobra.Command, _ []string) error {
		packs, err := tracepolicy.BuiltinPacks()
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%d monitor-first trace policy packs valid\n", len(packs))
		return nil
	}}
	root.AddCommand(list, validate)
	root.PersistentFlags().StringVar(&sock, "sock", defaultSock, "daemon LocalAPI socket")
	root.AddCommand(newTracePolicyStatusCmd(&asJSON, &sock))
	root.AddCommand(newTracePolicyInstallCmd(&sock))
	root.AddCommand(newTracePolicyBuiltinInstallCmd(&sock))
	root.AddCommand(newTracePolicyEnabledCmd("enable", &sock))
	root.AddCommand(newTracePolicyEnabledCmd("disable", &sock))
	root.AddCommand(newTracePolicyModeCmd(&sock))
	root.AddCommand(newTracePolicyPromoteCmd(&sock))
	root.AddCommand(newTracePolicyDeleteCmd(&sock))
	root.AddCommand(newTracePolicyReloadCmd(&sock))
	return root
}

func tracePolicyCall(sock, method string, params any, result any) error {
	client, err := localapi.Dial(sock)
	if err != nil {
		return fmt.Errorf("dial trace policy API: %w", err)
	}
	defer client.Close()
	return client.Call(method, params, result)
}

func newTracePolicyStatusCmd(asJSON *bool, sock *string) *cobra.Command {
	cmd := &cobra.Command{Use: "status", Aliases: []string{"list"}, Short: "Show desired and effective trace policy state", RunE: func(cmd *cobra.Command, _ []string) error {
		var status tracepolicy.RuntimeStatus
		if err := tracePolicyCall(*sock, "trace.policy.status", nil, &status); err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Generation: %d  Valid: %d  Invalid: %d\n", status.Generation, status.Loaded, len(status.Invalid))
		if status.LastError != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "Store error: %s\n", status.LastError)
		}
		w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tENABLED\tDESIRED\tEFFECTIVE\tATTACHED\tENFORCING\tREASON")
		for _, p := range status.Policies {
			fmt.Fprintf(w, "%s\t%t\t%s\t%s\t%t\t%t\t%s\n", p.Name, p.Enabled, p.DesiredMode, p.EffectiveState, p.Attached, p.Enforcing, p.Reason)
			for _, hook := range p.Hooks {
				state := "unavailable"
				if hook.Attached {
					state = "attached"
				} else if hook.Loaded {
					state = "loaded"
				}
				fmt.Fprintf(w, "  %s (%s)\t\t\t\t%s\t\t%s\n", hook.Symbol, hook.Type, state, hook.Reason)
			}
		}
		invalidNames := make([]string, 0, len(status.Invalid))
		for name := range status.Invalid {
			invalidNames = append(invalidNames, name)
		}
		sort.Strings(invalidNames)
		for _, name := range invalidNames {
			reason := status.Invalid[name]
			fmt.Fprintf(w, "INVALID %s\t\t\t\t\t\t%s\n", name, reason)
		}
		return w.Flush()
	}}
	cmd.Flags().BoolVar(asJSON, "json", false, "print machine-readable status")
	return cmd
}

func newTracePolicyInstallCmd(sock *string) *cobra.Command {
	return &cobra.Command{Use: "install <pack.yaml>", Short: "Validate and atomically install a trace policy pack", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		var pack tracepolicy.Pack
		if err := yaml.Unmarshal(data, &pack); err != nil {
			return fmt.Errorf("parse trace policy pack: %w", err)
		}
		if err := tracePolicyCall(*sock, "trace.policy.install", pack, &map[string]any{}); err != nil {
			return err
		}
		fmt.Printf("Installed validated trace policy pack %s\n", pack.Name)
		return nil
	}}
}

func newTracePolicyBuiltinInstallCmd(sock *string) *cobra.Command {
	return &cobra.Command{Use: "install-builtin <name>", Short: "Install a reviewed built-in monitor-first pack", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		if err := tracePolicyCall(*sock, "trace.policy.install_builtin", map[string]string{"name": args[0]}, &map[string]any{}); err != nil {
			return err
		}
		fmt.Printf("Installed built-in monitor pack %s\n", args[0])
		return nil
	}}
}

func newTracePolicyEnabledCmd(action string, sock *string) *cobra.Command {
	verb := action + "ed"
	if action == "enable" {
		verb = "enabled"
	}
	if action == "disable" {
		verb = "disabled"
	}
	return &cobra.Command{Use: action + " <name>", Short: "Set persistent desired enabled state", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		if err := tracePolicyCall(*sock, "trace.policy."+action, map[string]string{"name": args[0]}, &map[string]any{}); err != nil {
			return err
		}
		fmt.Printf("Trace policy %s %s (inspect effective state with trace-policy status)\n", args[0], verb)
		return nil
	}}
}

func newTracePolicyModeCmd(sock *string) *cobra.Command {
	return &cobra.Command{Use: "mode <name> <monitor|enforce>", Short: "Set persistent desired policy mode", Args: cobra.ExactArgs(2), RunE: func(_ *cobra.Command, args []string) error {
		mode := tracepolicy.Mode(args[1])
		if mode != tracepolicy.ModeMonitor && mode != tracepolicy.ModeEnforce {
			return fmt.Errorf("mode must be monitor or enforce")
		}
		if err := tracePolicyCall(*sock, "trace.policy.mode", map[string]any{"name": args[0], "mode": mode}, &map[string]any{}); err != nil {
			return err
		}
		return nil
	}}
}

func newTracePolicyPromoteCmd(sock *string) *cobra.Command {
	var operator, keyPath string
	cmd := &cobra.Command{Use: "promote <pack.yaml>", Short: "Sign and install an enforce-mode policy pack", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		if operator == "" || keyPath == "" {
			return fmt.Errorf("--operator and --key are required for explicit promotion")
		}
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		var pack tracepolicy.Pack
		if err := yaml.Unmarshal(data, &pack); err != nil {
			return fmt.Errorf("parse trace policy pack: %w", err)
		}
		privateKey, err := readPrivKey(keyPath)
		if err != nil {
			return fmt.Errorf("read promotion key: %w", err)
		}
		promoted, err := tracepolicy.PromotePack(pack, operator, privateKey)
		if err != nil {
			return err
		}
		if err := tracePolicyCall(*sock, "trace.policy.install", promoted, &map[string]any{}); err != nil {
			return err
		}
		fmt.Printf("Promoted and installed %s as enforce mode; runtime attachment state remains visible with trace-policy status\n", promoted.Name)
		return nil
	}}
	cmd.Flags().StringVar(&operator, "operator", "", "operator identity recorded in the signed promotion")
	cmd.Flags().StringVar(&keyPath, "key", "", "path to offline Ed25519 private key")
	return cmd
}

func newTracePolicyDeleteCmd(sock *string) *cobra.Command {
	return &cobra.Command{Use: "delete <name>", Short: "Remove a persistent trace policy pack", Args: cobra.ExactArgs(1), RunE: func(_ *cobra.Command, args []string) error {
		return tracePolicyCall(*sock, "trace.policy.delete", map[string]string{"name": args[0]}, &map[string]any{})
	}}
}

func newTracePolicyReloadCmd(sock *string) *cobra.Command {
	return &cobra.Command{Use: "reload", Short: "Reload the verified trace policy store", Args: cobra.NoArgs, RunE: func(_ *cobra.Command, _ []string) error {
		return tracePolicyCall(*sock, "trace.policy.reload", nil, &map[string]any{})
	}}
}

func joinTraceHooks(values []string) string {
	out := ""
	for i, v := range values {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}
