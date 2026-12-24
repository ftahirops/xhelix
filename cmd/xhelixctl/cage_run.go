package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Seams for tests: the real launcher replaces this process with systemd-run.
var (
	cageRunExec   = syscall.Exec
	cageRunLookup = user.Lookup
	cageRunEUID   = os.Geteuid
	cageRunPath   = exec.LookPath
	cageRunStat   = os.Stat
)

func newCageRunCmd() *cobra.Command {
	var sock, dir, receipts string
	var hardened, detach bool
	cmd := &cobra.Command{Use: "run <workload> -- /absolute/command [args...]", SilenceUsage: true,
		Short: "Start a command inside a launcher workload's cage slice as its non-root user (passes the same fail-closed start gate as a service)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, argv := args[0], args[1:]
			if cageRunEUID() != 0 {
				return fmt.Errorf("cage run needs root: it starts a transient systemd unit")
			}
			reg, err := cageworkload.Load(dir)
			if err != nil {
				return err
			}
			w, ok := reg.ByName(name)
			if !ok {
				return fmt.Errorf("workload %q is not registered (see: xhelixctl cage workload list)", san(name))
			}
			if w.Kind != cageworkload.KindLauncher {
				return fmt.Errorf("workload %s is kind %q: start it through its systemd unit %q", san(name), w.Kind, san(w.Unit))
			}
			// The installed slice unit carries RefuseManualStop; a launch into a
			// slice systemd merely invents transiently would silently lose it.
			if _, err := cageRunStat(cageworkload.SliceUnitPath(w.Name)); err != nil {
				return fmt.Errorf("the cage slice unit %s is not installed: install the file printed by `xhelixctl cage workload show %s`", san(cageworkload.SliceUnitPath(w.Name)), san(name))
			}
			if err := cageGate(w.Name, sock, receipts); err != nil {
				return err
			}
			u, err := cageRunLookup(w.User)
			if err != nil {
				return fmt.Errorf("workload user %q: %v", san(w.User), err)
			}
			uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
			gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("workload user %q has a non-numeric uid or gid", san(w.User))
			}
			launch, err := cageworkload.LaunchArgs(w, uint32(uid), uint32(gid), argv, hardened, detach)
			if err != nil {
				return err
			}
			bin, err := cageRunPath("systemd-run")
			if err != nil {
				return fmt.Errorf("systemd-run not found: %v", err)
			}
			return cageRunExec(bin, launch, os.Environ())
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().StringVar(&dir, "dir", cageworkload.DefaultDir, "workload registry directory")
	cmd.Flags().StringVar(&receipts, "receipts", cagearm.DefaultDir, "cage receipt directory")
	cmd.Flags().BoolVar(&hardened, "hardened", false, "apply the xhelix hardening profile to the launched process")
	cmd.Flags().BoolVar(&detach, "detach", false, "return once the unit is started instead of waiting for the command")
	return cmd
}
