package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagearm"
)

// inboundSummary tells the operator what bind() policy the kernel now enforces
// for the cage just armed. Every newly armed cage is default-deny for bind():
// a server whose policy carries no listen entries would silently lose its
// listener, so that case is a loud warning, not a quiet default.
func inboundSummary(rec cagearm.Record) string {
	in := rec.Receipt.Inbound
	if in == nil {
		return "Inbound: no bind() policy is enforced for this cage (egress only)."
	}
	if len(in.Ports) == 0 {
		return "WARNING inbound: the policy has NO listen entries, so every bind() and listen() by this workload is REFUSED (EPERM).\n" +
			"A server workload will not start. If it must listen, add its ports to the policy and activate a new version."
	}
	var ports []string
	for _, p := range in.Ports {
		proto := "tcp"
		if p.Protocol == 17 {
			proto = "udp"
		}
		ports = append(ports, fmt.Sprintf("%s/%d", proto, p.Port))
	}
	sort.Strings(ports)
	return "Inbound: bind() is allowed only on " + strings.Join(ports, ", ") + "; every other port is refused (EPERM)."
}
