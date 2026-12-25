package cagearm

import (
	"fmt"
	"sort"
	"strings"
)

// The root check alone does not make the cage hold: a non-root workload that
// can gain privilege (setuid binary, file capabilities), keep or be granted
// capabilities, delegate its cgroup, or open other socket families can still
// leave or bypass the cage slice. These unit properties close those doors, and
// are required in Arm and Verify from `systemctl show` (effective values, so a
// drop-in override that removes one is seen).

// SandboxReasonPrefix starts every Status.Reason that comes from this check.
const SandboxReasonPrefix = "workload unit is not hardened enough to hold a cage"

// SandboxProps lists the `systemctl show -p` properties the check reads.
var SandboxProps = []string{"NoNewPrivileges", "RestrictSUIDSGID", "CapabilityBoundingSet", "AmbientCapabilities", "Delegate", "RestrictAddressFamilies"}

// allowedBoundingCaps is the documented safe subset of CapabilityBoundingSet:
// binding a port below 1024 does not let a process move itself between cgroups
// or reach other namespaces. Everything else is refused.
var allowedBoundingCaps = map[string]bool{"cap_net_bind_service": true}

// allowedFamilies: AF_UNIX is allowed because ordinary services need it (journal,
// sd_notify) and the cage does not cover unix sockets either way (documented
// gap); every other family (AF_NETLINK, AF_PACKET, AF_VSOCK, ...) is refused.
var allowedFamilies = map[string]bool{"AF_INET": true, "AF_INET6": true, "AF_UNIX": true}

// SafeSandbox is a property set that satisfies the check (tests and fakes).
func SafeSandbox() map[string]string {
	return map[string]string{"NoNewPrivileges": "yes", "RestrictSUIDSGID": "yes", "CapabilityBoundingSet": "",
		"AmbientCapabilities": "", "Delegate": "no", "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX"}
}

// DecideSandbox returns the problems found (empty = fine). props == nil means the
// identity source did not report the properties at all, which refuses.
func DecideSandbox(props map[string]string) []string {
	if props == nil {
		return []string{"the unit's sandbox properties were not reported (" + strings.Join(SandboxProps, ", ") + ")"}
	}
	var bad []string
	need := func(k, want string) {
		v, ok := props[k]
		if !ok {
			bad = append(bad, k+" was not reported (need "+k+"="+want+")")
		} else if strings.TrimSpace(v) != want {
			bad = append(bad, fmt.Sprintf("%s=%s (need %s=%s)", k, strings.TrimSpace(v), k, want))
		}
	}
	need("NoNewPrivileges", "yes")
	need("RestrictSUIDSGID", "yes")
	need("Delegate", "no")
	if v, ok := props["AmbientCapabilities"]; !ok {
		bad = append(bad, "AmbientCapabilities was not reported (need it empty)")
	} else if strings.TrimSpace(v) != "" {
		bad = append(bad, fmt.Sprintf("AmbientCapabilities=%s (need it empty)", strings.TrimSpace(v)))
	}
	if v, ok := props["CapabilityBoundingSet"]; !ok {
		bad = append(bad, "CapabilityBoundingSet was not reported (need it empty)")
	} else {
		for _, c := range strings.Fields(v) {
			if !allowedBoundingCaps[strings.ToLower(c)] {
				bad = append(bad, fmt.Sprintf("CapabilityBoundingSet=%s (need it empty, or only cap_net_bind_service)", strings.TrimSpace(v)))
				break
			}
		}
	}
	if v, ok := props["RestrictAddressFamilies"]; !ok {
		bad = append(bad, "RestrictAddressFamilies was not reported (need AF_INET AF_INET6, AF_UNIX optional)")
	} else {
		fams := strings.Fields(v)
		okFams := len(fams) > 0
		for _, f := range fams {
			if !allowedFamilies[f] { // also rejects "~AF_..." deny-lists and "none"-less empties
				okFams = false
			}
		}
		if !okFams {
			bad = append(bad, fmt.Sprintf("RestrictAddressFamilies=%s (need an allow-list of AF_INET AF_INET6, AF_UNIX optional)", strings.TrimSpace(v)))
		}
	}
	sort.Strings(bad)
	return bad
}

func sandboxVerdict(props map[string]string) RootVerdict {
	if bad := DecideSandbox(props); len(bad) > 0 {
		return RootVerdict{Refuse: true, Reason: SandboxReasonPrefix + ": " + strings.Join(bad, "; ") + ". Add them to the unit (xhelixctl cage workload drop-in renders them)"}
	}
	return RootVerdict{}
}
