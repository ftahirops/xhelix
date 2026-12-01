package main

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Workload cage, piece 1: the workload registry
// (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md). These commands only read and
// write registry files. They grant nothing, cage nothing, talk to no daemon,
// and never install a systemd unit or restart a service: `add` and `show`
// PRINT the unit files for the owner to install.
func newCageCmd() *cobra.Command {
	root := &cobra.Command{Use: "cage", Short: "Workload cage: per-application default-deny egress (registry only so far; nothing is caged by these commands)"}
	root.AddCommand(newCageWorkloadCmd())
	return root
}

func newCageWorkloadCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{Use: "workload", Short: "Name the applications that get their own policy (names only: grants and cages nothing)"}
	cmd.PersistentFlags().StringVar(&dir, "dir", cageworkload.DefaultDir, "workload registry directory")
	cmd.AddCommand(newCageWorkloadListCmd(&dir), newCageWorkloadShowCmd(&dir), newCageWorkloadAddCmd(&dir), newCageWorkloadRemoveCmd(&dir))
	return cmd
}

func newCageWorkloadListCmd(dir *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{Use: "list", Short: "List registered workloads", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			reg, err := cageworkload.Load(*dir)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				list := reg.All()
				if list == nil {
					list = []cageworkload.Workload{}
				}
				return json.NewEncoder(out).Encode(map[string]any{"dir": *dir, "workloads": list})
			}
			if reg.Len() == 0 {
				fmt.Fprintf(out, "No workloads registered in %s.\n", san(*dir))
				return nil
			}
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tKIND\tUNIT / USER\tCAGE SLICE")
			for _, w := range reg.All() {
				target := w.Unit
				if w.Kind == cageworkload.KindLauncher {
					target = "user " + w.User
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", san(w.Name), san(w.Kind), san(target), san(w.SlicePath()))
			}
			return tw.Flush()
		}}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func printCageWorkload(out io.Writer, w cageworkload.Workload) error {
	fmt.Fprintf(out, "Workload      %s\nKind          %s\n", san(w.Name), san(w.Kind))
	if w.Kind == cageworkload.KindSystemd {
		fmt.Fprintf(out, "Unit          %s\n", san(w.Unit))
	} else {
		fmt.Fprintf(out, "Runs as       %s (started through the xhelix launcher; not built yet)\n", san(w.User))
	}
	fmt.Fprintf(out, "Cage slice    %s\nLearning key  %s\n", san(w.SlicePath()), san(w.LearningKey()))
	fmt.Fprintf(out, "\nNothing is installed or restarted by xhelix. To enroll the workload, install:\n")
	fmt.Fprintf(out, "\n--- %s\n%s", san(cageworkload.SliceUnitPath(w.Name)), cageworkload.RenderSliceUnit(w))
	if w.Kind == cageworkload.KindSystemd {
		drop, err := cageworkload.RenderDropIn(w)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "\n--- %s\n%s", san(cageworkload.DropInPath(w)), drop)
		// Single quotes are safe: the validated unit and name cannot contain one.
		fmt.Fprintf(out, "\nThen: systemctl daemon-reload && systemctl start -- '%s' && systemctl restart -- '%s'\n", san(w.SliceUnit()), san(w.Unit))
	}
	fmt.Fprintf(out, "\nEnrolling moves the app into its slice. It is NOT caged by that: no policy exists yet.\n")
	return nil
}

func newCageWorkloadShowCmd(dir *string) *cobra.Command {
	return &cobra.Command{Use: "show <name>", Short: "Show one workload and the unit files to install for it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := cageworkload.Load(*dir)
			if err != nil {
				return err
			}
			w, ok := reg.ByName(args[0])
			if !ok {
				return fmt.Errorf("workload %q is not registered in %s", san(args[0]), san(*dir))
			}
			return printCageWorkload(cmd.OutOrStdout(), w)
		}}
}

func newCageWorkloadAddCmd(dir *string) *cobra.Command {
	var w cageworkload.Workload
	cmd := &cobra.Command{Use: "add", Short: "Register a workload (writes one registry file; prints, never installs, its unit files)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := cageworkload.Add(*dir, w); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Registered workload %s in %s/%s.yaml\n\n", san(w.Name), san(*dir), san(w.Name))
			return printCageWorkload(out, w)
		}}
	cmd.Flags().StringVar(&w.Name, "name", "", "workload name: [a-z0-9_], no '-'")
	cmd.Flags().StringVar(&w.Kind, "kind", "", "systemd | launcher")
	cmd.Flags().StringVar(&w.Unit, "unit", "", "systemd service unit (kind systemd), e.g. php-fpm@project1.service")
	cmd.Flags().StringVar(&w.User, "user", "", "non-root account to run as (kind launcher)")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("kind")
	return cmd
}

func newCageWorkloadRemoveCmd(dir *string) *cobra.Command {
	return &cobra.Command{Use: "remove <name>", Short: "Remove a workload's registry file (does not touch systemd units or a running app)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := cageworkload.Remove(*dir, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed workload %s from the registry. Its slice unit and drop-in, if installed, are untouched.\n", san(args[0]))
			return nil
		}}
}
