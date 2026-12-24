//go:build linux

package egressguard

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// systemCgroupRoot is where cgroup v2 is mounted.
const systemCgroupRoot = "/sys/fs/cgroup"

// cgroup2SuperMagic is CGROUP2_SUPER_MAGIC from linux/magic.h.
const cgroup2SuperMagic = 0x63677270

// requireCgroup2 refuses a root that is not a cgroup v2 mount. The dedicated
// root is operator configuration: if it pointed at an ordinary directory, a
// live cage's cgroup would never be found under it and look "gone".
func requireCgroup2(root string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		return fmt.Errorf("egressguard: cannot stat the dedicated cgroup root %s: %w", root, err)
	}
	if uint64(st.Type) != cgroup2SuperMagic {
		return fmt.Errorf("egressguard: %s is not a cgroup2 mount (filesystem type %#x): refusing to treat cgroups missing under it as gone", root, uint64(st.Type))
	}
	return nil
}

// vanishedForSure reports nil only when NO directory anywhere under sysRoot has
// this cgroup id. A cgroup that "vanished" from the dedicated root but still
// exists elsewhere means the root is wrong or the cgroup moved: pruning its
// policy rows and link pins would silently uncage a LIVE workload (the daemon
// would log a warning and the workload would run unrestricted). Any error while
// looking is treated as "not sure" and refuses the prune.
func vanishedForSure(sysRoot string, id uint64) error {
	fd, _, err := openUniqueCgroup(sysRoot, id)
	if err == nil {
		_ = unix.Close(fd)
		return fmt.Errorf("egressguard: cgroup %d is gone from the dedicated root but still exists under %s: refusing to prune the pins of a live cage (is dedicated_cgroup_root wrong?)", id, sysRoot)
	}
	if isCgroupGone(err) {
		return nil
	}
	return fmt.Errorf("egressguard: cannot confirm cgroup %d is gone (%v): refusing to prune", id, err)
}
