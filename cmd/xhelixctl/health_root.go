package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// A root process in a caged workload's slice can leave the slice and with it
// the cage (the kernel sensor reports the move, but only after the fact). The
// start gate refuses a unit that runs as root; this check catches the rest:
// a root process that was started into the slice by hand, a setuid binary, a
// service whose drop-in changed after arming.

// rootProcFindings turns the per-workload scan into health findings. Every
// workload that has a receipt is scanned (armed, or armed but unverified).
// A scan that cannot complete is a FAILURE, never "no root processes".
func rootProcFindings(cages []cagearm.Status, scan func(workload string) ([]cagearm.RootProc, error)) []healthFinding {
	var out []healthFinding
	checked, bad := 0, 0
	for _, st := range cages {
		if st.Record == nil {
			continue // not caged: nothing to protect
		}
		checked++
		procs, err := scan(st.Workload)
		switch {
		case err != nil:
			bad++
			out = append(out, healthFinding{Name: "cage_root_" + st.Workload, Detail: fmt.Sprintf("cannot scan the slice for root processes: %v", err)})
		case len(procs) > 0:
			bad++
			var parts []string
			for _, p := range procs {
				parts = append(parts, fmt.Sprintf("pid %d (%s, uid/euid/suid/fsuid %s)", p.PID, p.Comm, p.UIDs))
			}
			out = append(out, healthFinding{Name: "cage_root_" + st.Workload, Detail: "root process(es) in the caged slice, which can leave the cage: " + strings.Join(parts, "; ")})
		}
	}
	if bad == 0 {
		out = append(out, healthFinding{Name: "cage_root_procs", OK: true, Detail: fmt.Sprintf("%d caged workload slice(s) scanned, no uid-0 process", checked)})
	}
	return out
}

// scanSliceForRoot reads the slice's cgroup tree and /proc. An absent slice
// (the workload is stopped and systemd removed it) has no processes.
func scanSliceForRoot(cgroupFS, procRoot, workload string) ([]cagearm.RootProc, error) {
	dir := cgroupFS + cageworkload.SlicePath(workload)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return cagearm.FindRootProcs(dir, procRoot)
}
