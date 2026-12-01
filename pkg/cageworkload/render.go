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
`, w.Name, w.SliceUnit()), nil
}
