package pipeline

import (
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

// CageWorkloadResolver maps cage slices to registered workloads
// (pkg/cageworkload). Both functions decide from kernel-derived values only.
type CageWorkloadResolver struct {
	// ByCgroupPath: the workload whose cage slice contains this cgroup path.
	ByCgroupPath func(cgroupPath string) (name string, ok bool)
	// BySliceID: the workload whose cage slice has this cgroup id.
	BySliceID func(sliceID uint64) (name string, ok bool)
	// UnixAllowed: the workload may connect to this unix socket path without a
	// report (its learned set). nil: only the built-in system sockets are allowed.
	UnixAllowed func(workload, path string) bool
	// DestAllowed: the workload's ARMED policy lists this destination (proto
	// "tcp"/"udp"). nil, or any doubt: false, so the pivot signals still fire.
	DestAllowed func(workload string, ip netip.Addr, port uint16, proto string) bool
	// SoleWorkload: the name of the only registered workload, when there is
	// exactly one. Names a scoped event whose process is already gone.
	SoleWorkload func() (name string, ok bool)
	// ByCgroupID: the workload owning the cgroup (slice or below) with this id.
	ByCgroupID func(cgroupID uint64) (name string, ok bool)
}

// procCgroupPath reads the cgroup-v2 path of a live process. A variable so
// tests can substitute it.
var procCgroupPath = func(pid uint64) (string, bool) {
	data, err := os.ReadFile("/proc/" + strconv.FormatUint(pid, 10) + "/cgroup")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::"), true
		}
	}
	return "", false
}

// enrichCgroupMove decides what a cgroup_move record means. The kernel
// reports that a process of a registered workload moved a task to another
// cgroup; here the task's resulting cgroup path says whether it is still in
// that workload's cage slice.
//
//	left_cage = "true"     the task is now outside the mover's workload slice
//	                       (in no workload, or in another workload's slice)
//	left_cage = "false"    it stayed inside the slice (a move between the
//	                       workload's own sub-cgroups)
//	left_cage = "unknown"  the task was gone before its cgroup could be read
//
// In scoped collection a task that left its slice is invisible to the sensor
// from that moment, and a caged workload that left is no longer caged, so
// "true" is a critical fact. "unknown" is not treated as safe.
func (p *Pipeline) enrichCgroupMove(ev *model.Event) {
	if ev == nil || ev.Sensor != "ebpf.cgroup" || ev.Tags["kind"] != "cgroup_move" {
		return
	}
	// These tags are derived here; never trust them from the event.
	for _, k := range []string{"left_cage", "src_workload", "dst_workload", "dst_cgroup_path"} {
		delete(ev.Tags, k)
	}
	if p == nil || p.CageWorkloads == nil || p.CageWorkloads.ByCgroupPath == nil || p.CageWorkloads.BySliceID == nil {
		return
	}
	sliceID, err1 := strconv.ParseUint(ev.Tags["src_slice_id"], 10, 64)
	target, err2 := strconv.ParseUint(ev.Tags["target_pid"], 10, 32)
	if err1 != nil || err2 != nil || sliceID == 0 || target == 0 {
		ev.Tags["left_cage"] = "unknown"
		return
	}
	src, ok := p.CageWorkloads.BySliceID(sliceID)
	if !ok {
		// The mover's slice is no longer a registered workload's slice.
		ev.Tags["left_cage"] = "unknown"
		return
	}
	ev.Tags["src_workload"] = src
	path, ok := procCgroupPath(target)
	if !ok {
		ev.Tags["left_cage"] = "unknown"
		return
	}
	ev.Tags["dst_cgroup_path"] = path
	dst, inWorkload := p.CageWorkloads.ByCgroupPath(path)
	if inWorkload {
		ev.Tags["dst_workload"] = dst
	}
	if inWorkload && dst == src {
		ev.Tags["left_cage"] = "false"
		return
	}
	ev.Tags["left_cage"] = "true"
	ev.Severity = model.SeverityCritical
}
