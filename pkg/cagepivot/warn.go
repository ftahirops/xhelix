// Package cagepivot holds cheap detections for the ways a caged workload can
// reach the network through something that is NOT caged: a loopback or unix
// relay, a donated socket, DNS through an allowed resolver, a scheduled job.
// None of it prevents anything; it turns "missed" into "reported".
package cagepivot

import (
	"fmt"
	"net/netip"
)

// Dest is one allowed egress tuple of a cage policy.
type Dest struct {
	IP    netip.Addr
	Port  uint16
	Proto string
}

var (
	dockerBridge = netip.MustParsePrefix("172.17.0.0/16") // docker0 default
	podmanBridge = netip.MustParsePrefix("10.88.0.0/16")  // podman default
)

// LocalKind says why an address names something on this host or its local
// link (whatever listens there is not inside the cage), or "" for any other
// address.
func LocalKind(ip netip.Addr) string {
	ip = ip.Unmap()
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case ip.IsUnspecified():
		return "unspecified"
	case dockerBridge.Contains(ip), podmanBridge.Contains(ip):
		return "docker-bridge"
	}
	return ""
}

// Warnings returns one loud sentence for each allowed destination that is a
// local pivot. It never blocks anything: the policy is the owner's decision.
func Warnings(dests []Dest) []string {
	var out []string
	for _, d := range dests {
		if k := LocalKind(d.IP); k != "" {
			out = append(out, fmt.Sprintf("local pivot risk: egress to %s:%d/%s (%s) is allowed; whatever listens there is not caged, so it can relay the workload's traffic anywhere",
				d.IP.Unmap(), d.Port, d.Proto, k))
		}
	}
	return out
}
