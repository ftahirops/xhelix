package cagearm

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"time"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// IdentityFunc reports who a workload runs as. The daemon and xhelixctl use
// SystemctlIdentity; tests inject fakes.
type IdentityFunc func(w cageworkload.Workload) (UnitIdentity, error)

// CheckWorkloadRoot is the single decision both Arm and the CLI warnings use.
// A failure to learn the identity refuses (fail closed).
func CheckWorkloadRoot(w cageworkload.Workload, identity IdentityFunc, resolve UIDResolver) RootVerdict {
	if identity == nil {
		return RootVerdict{Refuse: true, Reason: "cannot show the workload runs as non-root: no identity source configured"}
	}
	id, err := identity(w)
	if err != nil {
		return RootVerdict{Refuse: true, Reason: fmt.Sprintf("cannot show the workload runs as non-root: %v", err)}
	}
	return DecideRoot(id, resolve)
}

// SystemctlIdentity asks systemd for a systemd workload's effective account
// (drop-ins applied). A launcher workload's account is the registered user.
func SystemctlIdentity(w cageworkload.Workload) (UnitIdentity, error) {
	if w.Kind == cageworkload.KindLauncher {
		return UnitIdentity{User: w.User}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "show", "-p", "User", "-p", "UID", "-p", "DynamicUser", "--", w.Unit)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limitWriter{b: &out, max: 4096}, &errb
	if err := cmd.Run(); err != nil {
		return UnitIdentity{}, fmt.Errorf("systemctl show %s: %v", w.Unit, err)
	}
	return ParseSystemctlShow(out.String())
}

type limitWriter struct {
	b   *bytes.Buffer
	max int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}
