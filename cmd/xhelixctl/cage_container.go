package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Seams for tests.
var (
	// cageContainerDriver returns the engine's cgroup driver. Only "systemd"
	// places --cgroup-parent=xhelix-NAME.slice under /xhelix.slice; the
	// cgroupfs driver would create a top-level cgroup outside the cage.
	cageContainerDriver = engineCgroupDriver
	cageContainerEval   = filepath.EvalSymlinks
	cageContainerEnv    = os.Getenv
)

func engineCgroupDriver(bin, engine string) (string, error) {
	format := "{{.CgroupDriver}}"
	if engine == "podman" {
		format = "{{.Host.CgroupManager}}"
	}
	var out bytes.Buffer
	c := exec.Command(bin, "info", "--format", format)
	c.Stdout = &out
	if err := c.Run(); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

// newCageRunContainerCmd is `cage run-container`: the container twin of `cage
// run`. Everything after `--` is the engine's own syntax (options, image,
// command) and is vetted by cageworkload.ContainerRunArgs before anything is
// executed; the start gate is the same cageGate the units use.
func newCageRunContainerCmd() *cobra.Command {
	var sock, dir, receipts, engine string
	cmd := &cobra.Command{Use: "run-container <workload> -- [docker options] <image> [command...]", SilenceUsage: true,
		Short: "Start a container inside a container workload's cage slice, hardened (non-root, no capabilities, read-only) and behind the same fail-closed start gate",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 1 {
				return fmt.Errorf("usage: cage run-container <workload> -- [options] <image> [command...] (the \"--\" is required so the engine's options are not read as ours)")
			}
			name, rest := args[0], args[1:]
			if cageRunEUID() != 0 {
				return fmt.Errorf("cage run-container needs root: it starts a container through the engine")
			}
			reg, err := cageworkload.Load(dir)
			if err != nil {
				return err
			}
			w, ok := reg.ByName(name)
			if !ok {
				return fmt.Errorf("workload %q is not registered (see: xhelixctl cage workload list)", san(name))
			}
			if w.Kind != cageworkload.KindContainer {
				return fmt.Errorf("workload %s is kind %q, not %q", san(name), w.Kind, cageworkload.KindContainer)
			}
			// A different daemon than the local one would put the container
			// under a cgroup this host's cage knows nothing about.
			for _, v := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "CONTAINER_HOST"} {
				if cageContainerEnv(v) != "" {
					return fmt.Errorf("%s is set: the container would not run on this host's cage (unset it)", v)
				}
			}
			argv, err := cageworkload.ContainerRunArgs(w, cageworkload.ContainerOpts{Engine: engine, Resolve: cageContainerEval}, rest)
			if err != nil {
				return fmt.Errorf("refused: %w", err)
			}
			if _, err := cageRunStat(cageworkload.SliceUnitPath(w.Name)); err != nil {
				return fmt.Errorf("the cage slice unit %s is not installed: install the file printed by `xhelixctl cage workload show %s`", san(cageworkload.SliceUnitPath(w.Name)), san(name))
			}
			if err := cageGate(w.Name, sock, receipts); err != nil {
				return err
			}
			bin, err := cageRunPath(argv[0])
			if err != nil {
				return fmt.Errorf("%s not found: %v", argv[0], err)
			}
			drv, err := cageContainerDriver(bin, argv[0])
			if err != nil {
				return fmt.Errorf("cannot read %s's cgroup driver: %v", argv[0], err)
			}
			if drv != "systemd" {
				return fmt.Errorf("%s uses the %q cgroup driver: the cage slice only contains containers under the systemd driver (set \"exec-opts\": [\"native.cgroupdriver=systemd\"])", argv[0], drv)
			}
			return cageRunExec(bin, argv, os.Environ())
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "root-only daemon socket")
	cmd.Flags().StringVar(&dir, "dir", cageworkload.DefaultDir, "workload registry directory")
	cmd.Flags().StringVar(&receipts, "receipts", cagearm.DefaultDir, "cage receipt directory")
	cmd.Flags().StringVar(&engine, "engine", "docker", "container engine: docker | podman")
	return cmd
}

// printCageContainer is `cage workload show` for a container workload: the
// slice unit, the hardened command, the compose service and the gated unit.
func printCageContainer(out io.Writer, w cageworkload.Workload) error {
	fmt.Fprintf(out, "Runs as       %s (numeric, non-root; start it with: xhelixctl cage run-container %s -- [options] <image> [command...])\n", san(w.User), san(w.Name))
	fmt.Fprintf(out, "Cage slice    %s\nLearning key  %s\n", san(w.SlicePath()), san(w.LearningKey()))
	fmt.Fprintf(out, "\nNothing is installed or restarted by xhelix. To enroll the workload, install:\n")
	fmt.Fprintf(out, "\n--- %s\n%s", san(cageworkload.SliceUnitPath(w.Name)), cageworkload.RenderSliceUnit(w))
	fmt.Fprintf(out, "\nThen: systemctl daemon-reload && systemctl start -- '%s'\n", san(w.SliceUnit()))
	cmdline, err := cageworkload.RenderContainerRunCommand(w, "docker")
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nThe equivalent hardened command (replace IMAGE; `cage run-container` builds and vets it for you and adds the start gate):\n%s", cmdline)
	comp, err := cageworkload.RenderContainerCompose(w)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nCompose service (compose cannot run the start gate: start it from the unit below):\n%s", comp)
	unit, err := cageworkload.RenderContainerUnit(w, []string{"IMAGE"})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nSystemd unit with the start gate (edit ExecStart's options, image and command; it is vetted when rendered by `cage workload show`, and again on every start):\n%s", unit)
	fmt.Fprintf(out, "\nA container started any other way is NOT in the slice and NOT caged. Never mount the engine socket into a caged container.\n")
	return nil
}
