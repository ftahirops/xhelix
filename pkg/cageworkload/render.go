package cageworkload

import "fmt"

// Paths where the owner installs the rendered files. xhelix never writes them
// itself: installing a unit file and restarting a service is an owner action.
func SliceUnitPath(name string) string {
	return "/etc/systemd/system/" + SliceUnit(name)
}

func DropInPath(w Workload) string {
	return "/etc/systemd/system/" + w.Unit + ".d/10-xhelix-cage.conf"
}

// RenderSliceUnit is the workload's cage slice unit. RefuseManualStop matters:
// stopping an armed slice removes the armed cgroup, and the next start of the
// app would run uncaged in a recreated one (VM proof V3).
func RenderSliceUnit(w Workload) string {
	return fmt.Sprintf(`# Installed for xhelix workload %q. Do not stop or remove while the workload is caged.
[Unit]
Description=xhelix cage slice for workload %s
RefuseManualStop=yes
`, w.Name, w.Name)
}

// HardeningLines are the unit properties a caged workload must have (checked by
// pkg/cagearm in Arm and Verify from `systemctl show`): a non-root process that
// can regain privilege (setuid, file capabilities), keep capabilities, delegate
// its cgroup or open raw/netlink/packet sockets can leave or bypass its cage.
// Empty assignments reset the list to the EMPTY set (systemd.exec).
const HardeningLines = `NoNewPrivileges=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
AmbientCapabilities=
Delegate=no
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
`

// GateCommand is the start gate binary. The gated drop-in exists only for an
// armed workload, so it calls `cage verify --require-caged`: no receipt or an
// unarmed answer refuses (a plain `cage verify` still lets a never-caged
// workload start).
const GateCommand = "/usr/local/bin/xhelixctl"

// RenderGatedDropIn is the drop-in for an ARMED workload. On top of Slice= it
// orders the service after the daemon (which re-arms every cage before it
// reports ready) and refuses to start the service unless its cage is verified.
// The '+' prefix runs the check with full privileges outside the service's
// sandbox. Install it only after the policy is active (`cage add`).
func RenderGatedDropIn(w Workload) (string, error) {
	if w.Kind != KindSystemd {
		return "", fmt.Errorf("workload %q: only %q workloads have a drop-in", w.Name, KindSystemd)
	}
	return fmt.Sprintf(`# Installed for xhelix workload %q (caged). Do not remove while it is caged.
[Unit]
After=xhelix.service

[Service]
Slice=%s
ExecCondition=+%s cage verify --require-caged %s
%s`, w.Name, w.SliceUnit(), GateCommand, w.Name, HardeningLines), nil
}

// RenderDropIn is the enrollment drop-in for a systemd workload: it only
// places the service in its cage slice. The fail-closed start gate
// (ExecCondition) is added by the cage-arming step, which ships the command
// the gate calls; rendering it before that command exists would stop the
// service from starting at all.
func RenderDropIn(w Workload) (string, error) {
	if w.Kind != KindSystemd {
		return "", fmt.Errorf("workload %q: only %q workloads have a drop-in", w.Name, KindSystemd)
	}
	return fmt.Sprintf(`# Installed for xhelix workload %q.
[Service]
Slice=%s
%s`, w.Name, w.SliceUnit(), HardeningLines), nil
}
