package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedeny"
	"github.com/xhelix/xhelix/pkg/cagedns"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Workload cage, piece 1: the workload registry
// (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md). These commands only read and
// write registry files. They grant nothing, cage nothing, talk to no daemon,
// and never install a systemd unit or restart a service: `add` and `show`
// PRINT the unit files for the owner to install.
func newCageCmd() *cobra.Command {
	root := &cobra.Command{Use: "cage", Short: "Workload cage: per-application default-deny egress (registry only so far; nothing is caged by these commands)"}
	root.AddCommand(newCageWorkloadCmd(), newCageAddCmd(), newCageStatusCmd(), newCageRemoveCmd(), newCageVerifyCmd(), newCageRunCmd(), newCageRunContainerCmd(), newCageDNSCmd(),
		newCageBoundaryCmd(), newCageExplainCmd(), newCageEffectiveCmd()) // read-only views: cage_explain.go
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
				if w.Kind == cageworkload.KindLauncher || w.Kind == cageworkload.KindContainer {
					target = "user " + w.User
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", san(w.Name), san(w.Kind), san(target), san(w.SlicePath()))
			}
			return tw.Flush()
		}}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

// cageIdentity answers who a workload runs as; tests replace it (the real one
// runs systemctl).
var cageIdentity cagearm.IdentityFunc = cagearm.SystemctlIdentity

func printCageWorkload(out io.Writer, w cageworkload.Workload) error {
	fmt.Fprintf(out, "Workload      %s\nKind          %s\n", san(w.Name), san(w.Kind))
	if w.Kind == cageworkload.KindContainer {
		return printCageContainer(out, w)
	}
	if w.Kind == cageworkload.KindSystemd {
		fmt.Fprintf(out, "Unit          %s\n", san(w.Unit))
	} else {
		fmt.Fprintf(out, "Runs as       %s (start it with: xhelixctl cage run %s -- /absolute/command args)\n", san(w.User), san(w.Name))
	}
	fmt.Fprintf(out, "Cage slice    %s\nLearning key  %s\n", san(w.SlicePath()), san(w.LearningKey()))
	if v := cagearm.CheckWorkloadRoot(w, cageIdentity, nil); v.Refuse {
		fmt.Fprintf(out, "\nWARNING       %s\n              `cage add` will REFUSE to arm this workload: root can leave its cage slice.\n", san(v.Reason))
	}
	fmt.Fprintf(out, "\nNothing is installed or restarted by xhelix. To enroll the workload, install:\n")
	fmt.Fprintf(out, "\n--- %s\n%s", san(cageworkload.SliceUnitPath(w.Name)), cageworkload.RenderSliceUnit(w))
	if w.Kind == cageworkload.KindSystemd {
		drop, err := cageworkload.RenderDropIn(w)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "\n--- %s\n%s", san(cageworkload.DropInPath(w)), drop)
		if hard, err := cageworkload.RenderHardeningDropIn(w); err == nil {
			fmt.Fprintf(out, "\nOptional sandboxing (recommended; check the app still works with it):\n--- %s\n%s", san(cageworkload.HardeningDropInPath(w)), hard)
		}
		// Single quotes are safe: the validated unit and name cannot contain one.
		fmt.Fprintf(out, "\nThen: systemctl daemon-reload && systemctl start -- '%s' && systemctl restart -- '%s'\n", san(w.SliceUnit()), san(w.Unit))
	}
	fmt.Fprintf(out, "\nEnrolling moves the app into its slice. It is NOT caged by that: no policy exists yet.\n")
	fmt.Fprintf(out, "The xhelix daemon reads the workload registry once, at start: after adding or removing a workload run\n    systemctl restart xhelix\nor scoped collection and learning will not see it (`xhelixctl health` reports the mismatch).\n")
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
	cmd.Flags().StringVar(&w.Kind, "kind", "", "systemd | launcher | container")
	cmd.Flags().StringVar(&w.Unit, "unit", "", "systemd service unit (kind systemd), e.g. php-fpm@project1.service")
	cmd.Flags().StringVar(&w.User, "user", "", "non-root account to run as (kind launcher), or numeric uid:gid (kind container)")
	cmd.Flags().StringSliceVar(&w.UnixAllow, "unix-allow", nil, "unix socket the workload may connect to without an alert (absolute path or @abstract; repeatable)")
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

// cageCall asks the daemon (root-only socket).
func cageCall(sock, method string, req map[string]any, out any) error {
	raw, err := callRaw(sock, method, req)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func newCageAddCmd() *cobra.Command {
	var sock, sha, dir string
	cmd := &cobra.Command{Use: "add <workload>", Short: "Arm the kernel egress cage of a workload from its ACTIVE signed policy (its slice must be empty: stop the service first)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var armed struct {
				cagearm.Record
				cageHostnames
			}
			if err := cageCall(sock, "cage.arm", map[string]any{"workload": args[0], "sha256": sha}, &armed); err != nil {
				return err
			}
			rec := armed.Record
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Armed workload %s: policy version %d, %d allowed egress entries, slice cgroup id %d.\n", san(rec.Workload), rec.PolicyVersion, rec.Entries, rec.SliceID)
			fmt.Fprintln(out, armed.describe())
			fmt.Fprintln(out, inboundSummary(rec))
			for _, w := range rec.LocalPivotWarnings {
				fmt.Fprintln(out, "WARNING: "+san(w))
			}
			reg, err := cageworkload.Load(dir)
			if err != nil {
				return err
			}
			w, ok := reg.ByName(rec.Workload)
			if !ok || w.Kind != cageworkload.KindSystemd {
				if ok && w.Kind == cageworkload.KindContainer {
					fmt.Fprintf(out, "\nStart the container with: xhelixctl cage run-container %s -- [options] <image> (or the systemd unit printed by `cage workload show %s`); it now starts caged.\n", san(w.Name), san(w.Name))
					return nil
				}
				fmt.Fprintf(out, "\nStart the workload through its launcher; it now starts caged.\n")
				return nil
			}
			gated, err := cageworkload.RenderGatedDropIn(w)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "\nInstall this start gate, then start the service. Nothing is installed or restarted by xhelix.\n\n--- %s\n%s", san(cageworkload.DropInPath(w)), gated)
			fmt.Fprintf(out, "\nThen: systemctl daemon-reload && systemctl start -- '%s'\n", san(w.Unit))
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().StringVar(&sha, "sha", "", "sha256 of the workload's main binary, when it has several active policies")
	cmd.Flags().StringVar(&dir, "dir", cageworkload.DefaultDir, "workload registry directory")
	return cmd
}

func newCageStatusCmd() *cobra.Command {
	var sock string
	var asJSON bool
	cmd := &cobra.Command{Use: "status", Short: "Show each workload's cage state, verified against the kernel", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var list []struct {
				cagearm.Status
				cageHostnames
			}
			if err := cageCall(sock, "cage.status", nil, &list); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(out).Encode(list)
			}
			if len(list) == 0 {
				fmt.Fprintln(out, "No workloads registered.")
				return nil
			}
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "WORKLOAD\tSTATE\tPOLICY\tENTRIES\tHOSTNAMES (signed policy)\tNOTE")
			for _, st := range list {
				pol, entries := "-", "-"
				if st.Record != nil {
					pol, entries = fmt.Sprintf("v%d", st.Record.PolicyVersion), fmt.Sprint(st.Record.Entries)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", san(st.Workload), san(string(st.State)), pol, entries, st.hostnamesColumn(), san(st.Reason))
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			printCageDenials(out, sock)
			for _, st := range list {
				if st.Record == nil {
					continue
				}
				for _, w := range st.Record.LocalPivotWarnings {
					fmt.Fprintf(out, "WARNING %s: %s\n", san(st.Workload), san(w))
				}
			}
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

// printCageDenials is the denied-connection table of `cage status`: what the
// kernel cage refused per workload (exact count), how many distinct
// destinations, and how many denials the kernel's bounded map no longer holds
// a destination for.
func printCageDenials(out io.Writer, sock string) {
	var st cagedeny.Status
	if err := cageCall(sock, "cage.denied", nil, &st); err != nil {
		fmt.Fprintf(out, "\nDenied connections: not available (%s)\n", san(err.Error()))
		return
	}
	names := make([]string, 0, len(st.Workloads))
	for n := range st.Workloads {
		names = append(names, n)
	}
	sort.Strings(names)
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nWORKLOAD\tALLOWED\tDENIED\tDESTINATIONS\tALSO ALLOWED\tEVICTED\tLAST DENIAL\tEVENTS HELD BACK")
	for _, n := range names {
		w := st.Workloads[n]
		last := "-"
		if !w.LastDenial.IsZero() {
			last = w.LastDenial.Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%s\t%d\n", san(w.Workload), w.Allowed, w.Denied, w.Tuples, w.Mixed, w.Evicted, last, w.Suppressed)
	}
	_ = tw.Flush()
	for _, n := range names {
		for _, t := range st.Workloads[n].Top {
			host := san(t.IP)
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			fmt.Fprintf(out, "  %s  %s %s:%d/%s  denied %d, allowed %d\n", san(n), t.Op, host, t.Port, san(t.Proto), t.Denied, t.Allowed)
		}
	}
	if st.KernelLost > 0 || st.PollErrors > 0 {
		fmt.Fprintf(out, "kernel could not record %d verdicts; %d failed counter reads (last: %s)\n", st.KernelLost, st.PollErrors, san(st.LastError))
	}
}

func newCageRemoveCmd() *cobra.Command {
	var sock string
	cmd := &cobra.Command{Use: "remove <workload>", Short: "Remove a workload's kernel cage (its slice must be empty: stop the service first)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var ok map[string]any
			if err := cageCall(sock, "cage.disarm", map[string]any{"workload": args[0]}, &ok); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed the cage of %s. Remove its start gate from the drop-in too, or the service will not start.\n", san(args[0]))
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	return cmd
}

// cageGate is the start gate decision, shared by `cage verify` (the unit's
// ExecCondition) and `cage run` (the launcher). nil means "may start": the
// workload was never caged, or its cage is armed and the daemon verified it.
// It fails CLOSED: a receipt that cannot be checked keeps the workload down.
func cageGate(name, sock, receiptsDir string) error { return cageGateMode(name, sock, receiptsDir, false) }

// cageGateMode is cageGate; requireCaged is for the unit drop-in that is rendered
// only for an ARMED workload: its presence means the workload MUST be caged, so
// no receipt, an unreachable daemon or an Unarmed answer all refuse.
func cageGateMode(name, sock, receiptsDir string, requireCaged bool) error {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return fmt.Errorf("invalid workload name")
	}
	if derr := cagearm.CheckReceiptDir(receiptsDir); derr != nil && !errors.Is(derr, os.ErrNotExist) {
		return fmt.Errorf("cage gate: %v; refusing to start", derr)
	}
	receipt := filepath.Join(receiptsDir, name+".json")
	_, statErr := os.Lstat(receipt)
	hasReceipt := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("cage gate: cannot inspect the receipt of %s: %v", san(name), statErr)
	}
	if requireCaged && !hasReceipt {
		return fmt.Errorf("cage gate: %s is gated as caged but there is no receipt in %s (deleted, or never armed); refusing to start", san(name), san(receiptsDir))
	}
	var st cagearm.Status
	if err := cageCall(sock, "cage.verify", map[string]any{"workload": name}, &st); err != nil {
		if !hasReceipt && !requireCaged {
			return nil // never caged: nothing to wait for
		}
		return fmt.Errorf("cage gate: %s is caged but the xhelix daemon cannot confirm it (%v); refusing to start", san(name), err)
	}
	switch st.State {
	case cagearm.StateUnarmed:
		if hasReceipt || requireCaged {
			return fmt.Errorf("cage gate: %s is gated as caged but the daemon reports it unarmed; refusing to start", san(name))
		}
		return nil
	case cagearm.StateArmed:
		return nil
	}
	if strings.HasPrefix(st.Reason, cagearm.RootReasonPrefix) {
		return fmt.Errorf("cage gate: %s REFUSED because it runs as root (%s). A root process can leave its cage slice, so the cage would not hold; run the service as a dedicated non-root account (User=)", san(name), san(st.Reason))
	}
	return fmt.Errorf("cage gate: %s cage is not in force: %s; refusing to start", san(name), san(st.Reason))
}

// newCageVerifyCmd is the service start gate. Exit status is the answer:
//
//	0  the workload is not caged (no receipt), or its cage is armed and verified
//	1  anything else, including "cannot ask the daemon while a receipt exists"
func newCageVerifyCmd() *cobra.Command {
	var sock, dir string
	var require, deep bool
	cmd := &cobra.Command{Use: "verify <workload>", Short: "Start gate: succeed only if the workload is not caged or its cage is verified (--require-caged: it MUST be caged); --deep: compare the signed policy with the kernel allow set", Args: cobra.ExactArgs(1), SilenceUsage: true,
		Long: "Without --deep this is the fast start gate (the unit's ExecCondition): exit 0 when the\n" +
			"workload is not caged or its cage is armed and verified, 1 otherwise.\n\n" +
			"--deep is a separate, operator-run consistency check and must NOT be used as the start gate:\n" +
			"it reads the kernel allow set back and compares it with the signed policy's expanded set\n" +
			"(static entries plus the current answers of its hostnames). It prints every MISSING\n" +
			"(required, not in kernel) and EXTRA (in kernel, not justified) tuple and exits 1 on any\n" +
			"difference, on an unverified cage, or when the daemon is unreachable.\n\n" + cageCoverage,
		RunE: func(cmd *cobra.Command, args []string) error {
			if deep {
				return cageDeepVerify(cmd.OutOrStdout(), sock, args[0])
			}
			return cageGateMode(args[0], sock, dir, require)
		}}
	cmd.Flags().BoolVar(&deep, "deep", false, "compare the signed policy with the kernel readback instead of running the start gate")
	cmd.Flags().BoolVar(&require, "require-caged", false, "fail closed when there is no receipt or the workload is unarmed (rendered into the gated drop-in)")
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().StringVar(&dir, "receipts", cagearm.DefaultDir, "cage receipt directory")
	return cmd
}

// cageHostnames is the hostnames part of cage.arm / cage.status: the names
// listed in the workload's ACTIVE SIGNED policy (egress_named). They are
// resolved into the allow set only when the daemon runs with
// cage.dns_refresh: true.
type cageHostnames struct {
	Hostnames      []cagedns.Name `json:"hostnames"`
	HostnamesError string         `json:"hostnames_error,omitempty"`
}

func (h cageHostnames) list() string {
	parts := make([]string, 0, len(h.Hostnames))
	for _, n := range h.Hostnames {
		parts = append(parts, fmt.Sprintf("%s:%d/%s", san(n.Host), n.Port, san(n.Proto)))
	}
	return strings.Join(parts, ", ")
}

func (h cageHostnames) hostnamesColumn() string {
	switch {
	case h.HostnamesError != "":
		return "? (" + san(h.HostnamesError) + ")"
	case len(h.Hostnames) == 0:
		return "-"
	}
	return h.list()
}

func (h cageHostnames) describe() string {
	switch {
	case h.HostnamesError != "":
		return "Hostnames of the active signed policy could not be read: " + san(h.HostnamesError)
	case len(h.Hostnames) == 0:
		return "Hostnames in the signed policy: none (IP entries only)."
	}
	return "Hostnames in the signed policy: " + h.list() + "\n(resolved into the allow set only when the daemon runs with cage.dns_refresh: true; each resolves only to public addresses and never beyond what its DNS answers)"
}
