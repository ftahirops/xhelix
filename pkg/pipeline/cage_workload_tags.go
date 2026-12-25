package pipeline

import (
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

// Tags this file derives (never trusted from an event):
//
//	cage_workload    the registered workload whose cage slice the process is
//	                 in. Set only for the two cases a rule needs it (uid 0, and
//	                 a unix-socket connect), so an ordinary event costs nothing.
//	unix_risk        "high" (a socket that hands out host authority),
//	                 "unlisted" (any other path not on the allowlist),
//	                 or absent (allowlisted). Set on unix_connect events only.
//	unix_risk_kind   what the high-risk socket is (docker, containerd, ...).
//
// The unix-connect event is produced by the kernel sensor (XH_EV_UNIX_CONNECT,
// sensors/ebpf): sensor "ebpf.unix" (its own sensor: it has no IP tuple, so no
// ebpf.net consumer should see it), tags unix_connect="true",
// unix_path=<the peer's bound sun_path; abstract names start with "@">. Only
// scoped mode reports it, and only connects of registered workloads.

var derivedCageTags = []string{"cage_workload", "unix_risk", "unix_risk_kind"}

// highRiskUnixSockets are sockets whose peer can run code or read secrets as
// root or as another user. Matched on the cleaned path, with /var/run folded
// into /run.
var highRiskExact = map[string]string{
	"/run/docker.sock":                     "docker",
	"/run/podman/podman.sock":              "docker",
	"/run/containerd/containerd.sock":      "containerd",
	"/run/crio/crio.sock":                  "containerd",
	"/run/cri-dockerd.sock":                "containerd",
	"/run/dbus/system_bus_socket":          "dbus",
	"/run/systemd/private":                 "systemd",
	"/run/snapd.socket":                    "snapd",
	"/run/lxd/unix.socket":                 "lxd",
	"/var/lib/lxd/unix.socket":             "lxd",
	"/var/snap/lxd/common/lxd/unix.socket": "lxd",
}

// ClassifyUnixSocket reports whether a unix socket path is high-risk, and
// which kind. It is a pure function of the path. Names are matched by
// pattern as well as by exact path because the same daemons are reachable
// at per-user and per-instance locations.
func ClassifyUnixSocket(p string) (kind string, high bool) {
	if p == "" {
		return "", false
	}
	if strings.HasPrefix(p, "@") {
		// Abstract sockets have no filesystem permissions; the system bus and
		// systemd also listen on abstract names.
		switch {
		case strings.HasPrefix(p, "@/org/freedesktop/systemd1"), strings.HasPrefix(p, "@/org/freedesktop/dbus"), strings.HasPrefix(p, "@dbus-"):
			return "systemd", true
		}
		return "", false
	}
	c := path.Clean(p)
	if strings.HasPrefix(c, "/var/run/") {
		c = "/run/" + strings.TrimPrefix(c, "/var/run/")
	}
	if k, ok := highRiskExact[c]; ok {
		return k, true
	}
	base := path.Base(c)
	switch {
	case base == "docker.sock" || strings.HasPrefix(c, "/run/docker/"):
		return "docker", true
	case base == "podman.sock":
		return "docker", true
	case base == "containerd.sock" || base == "containerd-debug.sock":
		return "containerd", true
	case base == "system_bus_socket":
		return "dbus", true
	case c == "/run/systemd/private" || strings.HasSuffix(c, "/systemd/private"):
		return "systemd", true
	case strings.HasPrefix(base, "agent.") && strings.Contains(c, "/ssh-"):
		return "ssh_agent", true // sshd's forwarded agent: /tmp/ssh-XXXX/agent.<pid>
	case strings.HasPrefix(c, "/run/user/") && (strings.HasSuffix(c, "/keyring/ssh") || strings.Contains(c, "/gnupg/S.gpg-agent")):
		return "ssh_agent", true
	case strings.HasSuffix(c, "/openssh_agent"):
		return "ssh_agent", true
	}
	return "", false
}

// defaultUnixAllow are system sockets every service legitimately uses.
var defaultUnixAllow = map[string]bool{
	"/dev/log":                                         true,
	"/run/systemd/notify":                              true,
	"/run/systemd/journal/stdout":                      true,
	"/run/systemd/journal/socket":                      true,
	"/run/systemd/journal/dev-log":                     true,
	"/run/nscd/socket":                                 true,
	"/run/systemd/resolve/io.systemd.Resolve":          true,
	"/run/systemd/userdb/io.systemd.Multiplexer":       true, // nss-systemd: getpwnam/getgrnam
	"/run/systemd/userdb/io.systemd.DynamicUser":       true,
	"/run/systemd/userdb/io.systemd.NameServiceSwitch": true,
}

// unixAllowed reports whether the workload may connect to this path without a
// report: a system socket on the default list, or one the resolver's
// UnixAllowed hook (the workload's learned set, when one exists) accepts.
func (p *Pipeline) unixAllowed(workload, sock string) bool {
	c := path.Clean(sock)
	if strings.HasPrefix(c, "/var/run/") {
		c = "/run/" + strings.TrimPrefix(c, "/var/run/")
	}
	if defaultUnixAllow[c] {
		return true
	}
	return p.CageWorkloads != nil && p.CageWorkloads.UnixAllowed != nil && p.CageWorkloads.UnixAllowed(workload, sock)
}

// enrichCageWorkload sets the tags above. It reads /proc/<pid>/cgroup, so it
// only runs for events a rule will look at; a process that exited before the
// read is not tagged (the rule then cannot fire: a documented limit).
func (p *Pipeline) enrichCageWorkload(ev *model.Event) {
	if ev == nil {
		return
	}
	for _, k := range derivedCageTags {
		delete(ev.Tags, k)
	}
	isUnix := ev.Sensor == "ebpf.unix" && ev.Tags["unix_connect"] == "true"
	if p != nil && p.CageWorkloads != nil {
		// The sensor's "decoy flood" record carries only the slice id.
		if ev.Sensor == "ebpf.unix" && (ev.Tags["kind"] == "unix_over_budget" || ev.Tags["kind"] == "unix_hi_over_budget") {
			if p.CageWorkloads.BySliceID != nil {
				if id, err := strconv.ParseUint(ev.Tags["src_slice_id"], 10, 64); err == nil && id != 0 {
					if n, found := p.CageWorkloads.BySliceID(id); found {
						ev.Tags["cage_workload"] = n
					}
				}
			}
			return
		}
	}
	if p == nil || p.CageWorkloads == nil || p.CageWorkloads.ByCgroupPath == nil || ev.PID == 0 {
		return
	}
	if ev.UID != 0 && !isUnix {
		return
	}
	var name string
	var ok bool
	// A unix connect carries the cage slice id from the kernel: resolve by it,
	// because the client (a one-shot helper, a fetcher) is often gone before
	// /proc can be read. /proc is the fallback for a record without one.
	if isUnix && p.CageWorkloads.BySliceID != nil {
		if id, err := strconv.ParseUint(ev.Tags["src_slice_id"], 10, 64); err == nil && id != 0 {
			name, ok = p.CageWorkloads.BySliceID(id)
		}
	}
	if !ok {
		cg, found := procCgroupPath(uint64(ev.PID))
		if !found {
			return
		}
		name, ok = p.CageWorkloads.ByCgroupPath(cg)
	}
	if !ok {
		return
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	ev.Tags["cage_workload"] = name
	if !isUnix {
		return
	}
	sock := ev.Tags["unix_path"]
	kind, high := ClassifyUnixSocket(sock)
	// A symlink can point an innocent-looking path at docker.sock. Resolve it
	// best-effort (this daemon's filesystem view, racy by nature) and keep the
	// higher risk.
	if !high && strings.HasPrefix(sock, "/") {
		if real, err := filepath.EvalSymlinks(sock); err == nil && real != sock {
			if k, h := ClassifyUnixSocket(real); h {
				kind, high = k, true
			}
		}
	}
	switch {
	case high:
		ev.Tags["unix_risk"], ev.Tags["unix_risk_kind"] = "high", kind
	case sock == "" || !p.unixAllowed(name, sock):
		ev.Tags["unix_risk"] = "unlisted"
	}
}
