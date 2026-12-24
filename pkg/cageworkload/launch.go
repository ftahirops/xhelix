package cageworkload

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// LaunchArgs builds the systemd-run command line that starts argv inside the
// workload's cage slice as its (non-root) user. It is the launcher for
// applications that have no systemd unit of their own (kind "launcher").
//
// It returns the argument vector (argv[0] is "systemd-run"). Nothing is
// executed here; the caller runs it after the start gate has passed.
//
// Refusals, each a way the cage would be bypassed or the launch ambiguous:
//   - not a launcher workload (a systemd workload is started through its unit)
//   - uid or gid 0: root can leave its cage slice (proven in the VM harness)
//   - a command that is not an absolute path, or contains NUL: no PATH search
//     decides what runs
func LaunchArgs(w Workload, uid, gid uint32, argv []string, hardened, detach bool) ([]string, error) {
	if w.Kind != KindLauncher {
		return nil, fmt.Errorf("workload %q is kind %q: start it through its systemd unit %q", w.Name, w.Kind, w.Unit)
	}
	if uid == 0 || gid == 0 {
		return nil, fmt.Errorf("workload %q resolves to uid %d gid %d: a caged workload must not run as root (root can leave its cage)", w.Name, uid, gid)
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("no command given")
	}
	if !strings.HasPrefix(argv[0], "/") {
		return nil, fmt.Errorf("command %q is not an absolute path: the launcher never searches PATH", argv[0])
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("argument contains a NUL byte")
		}
	}
	out := []string{"systemd-run", "--quiet", "--collect",
		"--slice=" + w.SliceUnit(),
		"--uid=" + strconv.FormatUint(uint64(uid), 10),
		"--gid=" + strconv.FormatUint(uint64(gid), 10),
		"--property=Description=xhelix workload " + w.Name}
	if !detach {
		out = append(out, "--pipe", "--wait")
	}
	if hardened {
		for _, d := range hardeningProfile {
			out = append(out, "--property="+d)
		}
	}
	out = append(out, "--")
	return append(out, argv...), nil
}
