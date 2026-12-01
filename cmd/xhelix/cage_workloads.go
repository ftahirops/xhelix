package main

import (
	"fmt"
	"log/slog"
	"sync"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Workload cage, piece 2: the daemon reads the workload registry ONCE at
// start and hands the same snapshot to unit learning and to the shadow gate,
// so both file a registered workload's events under the same key. Registering
// a workload therefore takes effect at the next daemon start.
//
// If the registry cannot be loaded nothing is resolved: processes under the
// cage root are then skipped by learning (never filed under another identity)
// and the error is logged. The daemon does not fail to start over it.
var (
	cageWorkloadDir  = cageworkload.DefaultDir
	cageWorkloadOnce sync.Once
	cageWorkloadReg  *cageworkload.Registry
)

func cageWorkloadRegistry(log *slog.Logger) *cageworkload.Registry {
	cageWorkloadOnce.Do(func() {
		if log == nil {
			log = slog.Default()
		}
		reg, err := cageworkload.Load(cageWorkloadDir)
		if err != nil {
			log.Error("workload registry not loaded; no workload is resolved until this is fixed and the daemon restarted", "dir", cageWorkloadDir, "err", err)
			reg, _ = cageworkload.New(nil)
		} else if reg.Len() > 0 {
			log.Info("workload registry loaded", "dir", cageWorkloadDir, "workloads", reg.Len())
		}
		cageWorkloadReg = reg
	})
	return cageWorkloadReg
}

// cageStrayResolver reports a registered workload's unit running outside its
// cage slice; cageWorkloadRegistered reports registry membership. Both feed
// the shadow gate's observation holes.
func cageStrayResolver(log *slog.Logger) baseline.WorkloadResolver {
	reg := cageWorkloadRegistry(log)
	return func(cgroupPath string) (string, bool) {
		w, ok := reg.StrayUnit(cgroupPath)
		return w.Name, ok
	}
}

func cageWorkloadRegistered(log *slog.Logger) func(string) bool {
	reg := cageWorkloadRegistry(log)
	return func(name string) bool {
		_, ok := reg.ByName(name)
		return ok
	}
}

func cageWorkloadResolver(log *slog.Logger) baseline.WorkloadResolver {
	reg := cageWorkloadRegistry(log)
	return func(cgroupPath string) (string, bool) {
		w, ok := reg.ResolveCgroup(cgroupPath)
		return w.Name, ok
	}
}

// cgroupFSRoot is where cgroup v2 is mounted.
const cgroupFSRoot = "/sys/fs/cgroup"

// ebpfScopeSlices turns sensors.ebpf.scope into the sensor's scope function.
// "host" (or empty) returns nil: host-wide collection. "workloads" returns
// the cage-slice directories of the registered workloads; the sensor then
// emits events only for processes inside them. An unknown value is an error:
// a typo must not silently fall back to collecting the whole host.
func ebpfScopeSlices(scope string, log *slog.Logger) (func() []string, error) {
	switch scope {
	case "", "host":
		return nil, nil
	case "workloads":
		reg := cageWorkloadRegistry(log)
		paths := make([]string, 0, reg.Len())
		for _, w := range reg.All() {
			paths = append(paths, cgroupFSRoot+w.SlicePath())
		}
		if log != nil {
			log.Info("eBPF sensor scoped to registered workloads; nothing else on the host is collected", "workloads", len(paths))
		}
		return func() []string { return paths }, nil
	default:
		return nil, fmt.Errorf("sensors.ebpf.scope %q: want \"host\" or \"workloads\"", scope)
	}
}
