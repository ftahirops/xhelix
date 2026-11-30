package main

import (
	"os/user"
	"strconv"
)

// resolveLoginUID maps an sshd login name to its numeric uid for the session
// chain join (P2b-D). Under CGO_ENABLED=0 os/user reads /etc/passwd only; a
// name that is not there (LDAP/SSSD-only accounts) is reported unresolved and
// its logins are never joined to a session.
func resolveLoginUID(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

// sshLoginDropped is the identity tailer's count of lost "Accepted" lines
// (nil when the identity sensor is disabled). Set by runDaemon before dispatch.
var sshLoginDropped func() uint64
