package cagearm

import (
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"strings"
)

// A caged workload must not run as root: root can write cgroup.procs and move
// itself out of its cage slice (proven in the VM harness, see pkg/cageworkload
// LaunchArgs). The decision is made here, from data, in pure functions.

// RootReasonPrefix starts every Status.Reason that comes from the root check,
// so the start gate and operators can tell "refused because of root" from
// other kernel-state problems.
const RootReasonPrefix = "workload runs as root"

// UnitIdentity is what `systemctl show -p User -p UID -p DynamicUser <unit>`
// says about the account a service runs as. systemctl prints the EFFECTIVE
// value after all drop-ins and resets (`User=` in a drop-in clears it), so
// parsing its output, not the unit file, covers overrides.
type UnitIdentity struct {
	User        string // "" = no User= (systemd then runs a system service as root)
	UID         string // "" or "[not set]" until the unit has started
	DynamicUser bool
	// Props holds the sandbox properties (SandboxProps) as systemctl printed
	// them; a key is present only if systemctl reported it. nil = not asked.
	Props map[string]string
}

// ParseSystemctlShow parses `systemctl show -p User -p UID -p DynamicUser`
// output. It fails when the User line is missing: an answer that does not say
// who the service runs as must not be read as "not root".
func ParseSystemctlShow(out string) (UnitIdentity, error) {
	var id UnitIdentity
	sawUser := false
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if !ok {
			continue
		}
		if isSandboxProp(k) {
			if id.Props == nil {
				id.Props = map[string]string{}
			}
			id.Props[k] = strings.TrimSpace(v)
			continue
		}
		switch k {
		case "User":
			id.User, sawUser = strings.TrimSpace(v), true
		case "UID":
			id.UID = strings.TrimSpace(v)
		case "DynamicUser":
			id.DynamicUser = strings.TrimSpace(v) == "yes"
		}
	}
	if !sawUser {
		return UnitIdentity{}, errors.New("systemctl show did not report User=")
	}
	return id, nil
}

// UIDResolver maps an account name to its uid (false: unknown).
type UIDResolver func(name string) (uint32, bool)

// SystemUIDResolver reads the local account database. With CGO disabled
// os/user parses /etc/passwd only; a name served by another NSS source is
// "unknown" and therefore refused (fail closed).
func SystemUIDResolver(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(n), err == nil
}

// RootVerdict is the decision: Refuse is true when the workload runs as root
// OR when it cannot be shown not to (unknown account, malformed answer).
type RootVerdict struct {
	Refuse bool
	Root   bool // positively uid 0 (as opposed to "could not tell")
	Reason string
}

// numericID parses an all-digit account reference: (value, allDigits, valid).
func numericID(s string) (uint32, bool, bool) {
	if s == "" {
		return 0, false, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, true, false
	}
	return uint32(n), true, true
}

// DecideRoot decides whether a service with this identity may be caged.
//
//   - UID already known (unit running): 0 refuses, whatever User says.
//   - User empty, no DynamicUser: systemd runs it as root: refuse.
//   - DynamicUser=yes: systemd allocates a transient non-root uid, unless the
//     name given is root/0.
//   - User numeric or a name: it must resolve, and to a non-zero uid. An alias
//     of root (a second passwd line with uid 0) resolves to 0 and is refused.
//   - a name that does not resolve is refused: it cannot be shown non-root.
func DecideRoot(id UnitIdentity, resolve UIDResolver) RootVerdict {
	root := func(format string, a ...any) RootVerdict {
		return RootVerdict{Refuse: true, Root: true, Reason: RootReasonPrefix + ": " + fmt.Sprintf(format, a...)}
	}
	unsure := func(format string, a ...any) RootVerdict {
		return RootVerdict{Refuse: true, Reason: "cannot show the workload runs as non-root: " + fmt.Sprintf(format, a...)}
	}
	if resolve == nil {
		resolve = SystemUIDResolver
	}
	uidKnownNonZero := false
	if u := id.UID; u != "" && u != "[not set]" {
		n, isNum, ok := numericID(u)
		switch {
		case !isNum || !ok:
			return unsure("unparseable UID %q", u)
		case n == 0:
			return root("its running uid is 0")
		case n == 0xFFFFFFFF: // systemd's "invalid uid" sentinel
		default:
			uidKnownNonZero = true
		}
	}
	switch {
	case id.User == "" && id.DynamicUser:
		return RootVerdict{} // transient uid allocated by systemd
	case id.User == "":
		if uidKnownNonZero {
			return RootVerdict{}
		}
		return root("the unit has no User=, so systemd runs it as root (set User= to a dedicated account)")
	}
	if n, isNum, ok := numericID(id.User); isNum {
		switch {
		case !ok:
			return unsure("User=%q is not a valid uid", id.User)
		case n == 0:
			return root("User=%s is uid 0", id.User)
		}
		return RootVerdict{}
	}
	if id.DynamicUser {
		// A dynamic user name is not in /etc/passwd before the unit starts;
		// only the literal root (or an alias) is wrong.
		if n, ok := resolve(id.User); ok && n == 0 {
			return root("User=%s resolves to uid 0", id.User)
		}
		return RootVerdict{}
	}
	n, ok := resolve(id.User)
	switch {
	case !ok && uidKnownNonZero:
		return RootVerdict{}
	case !ok:
		return unsure("User=%q does not resolve to an account", id.User)
	case n == 0:
		return root("User=%s resolves to uid 0", id.User)
	}
	return RootVerdict{}
}

func isSandboxProp(k string) bool {
	for _, p := range SandboxProps {
		if p == k {
			return true
		}
	}
	return false
}
