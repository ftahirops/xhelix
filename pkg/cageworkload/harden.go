package cageworkload

import (
	"fmt"
	"strings"
)

// Hardening profile v1: systemd sandboxing that shrinks what a caged
// workload can do besides the network (the cage covers egress; this covers the
// host). It is rendered as its OWN drop-in so it is opt-in and an operator can
// override any line with a later drop-in (20-local.conf sorts after it).
//
// Deliberately NOT included, because they break ordinary applications:
//
//	MemoryDenyWriteExecute  breaks every JIT (node, java, pypy, php-jit)
//	ReadWritePaths          app-specific: an app that writes files must add its
//	                        own paths, or it fails with EROFS under ProtectSystem=strict
//	PrivateNetwork          would defeat the network cage's purpose
//	SystemCallFilter beyond @system-service  too app-specific to guess
//
// Every line is a documented systemd directive; HardeningDirectives is the
// single list used by both the drop-in and the launcher.
var hardeningProfile = []string{
	"NoNewPrivileges=yes",
	"ProtectSystem=strict",
	"ProtectHome=yes",
	"PrivateTmp=yes",
	"PrivateDevices=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectKernelLogs=yes",
	"ProtectControlGroups=yes",
	"ProtectClock=yes",
	"ProtectHostname=yes",
	"ProtectProc=invisible",
	"ProcSubset=pid",
	"RestrictSUIDSGID=yes",
	"RestrictRealtime=yes",
	"RestrictNamespaces=yes",
	"LockPersonality=yes",
	"RemoveIPC=yes",
	"SystemCallArchitectures=native",
	"SystemCallFilter=@system-service",
	"SystemCallErrorNumber=EPERM",
	"CapabilityBoundingSet=",
	"AmbientCapabilities=",
	"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
}

// HardeningDirectives returns a copy of the profile, one "Key=Value" per line.
func HardeningDirectives() []string { return append([]string(nil), hardeningProfile...) }

// HardeningDropInPath is where the owner installs RenderHardeningDropIn.
func HardeningDropInPath(w Workload) string {
	return "/etc/systemd/system/" + w.Unit + ".d/20-xhelix-hardening.conf"
}

// RenderHardeningDropIn is the opt-in sandboxing drop-in for a systemd
// workload. Install it next to the cage drop-in, then
// `systemd-analyze security <unit>` shows the resulting exposure.
func RenderHardeningDropIn(w Workload) (string, error) {
	if w.Kind != KindSystemd {
		return "", fmt.Errorf("workload %q: only %q workloads have a drop-in", w.Name, KindSystemd)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# xhelix hardening profile v1 for workload %q (opt-in; override any line in a later drop-in).\n", w.Name)
	b.WriteString("# An app that writes files needs ReadWritePaths= for them (ProtectSystem=strict).\n[Service]\n")
	for _, d := range hardeningProfile {
		b.WriteString(d + "\n")
	}
	return b.String(), nil
}
