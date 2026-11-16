//go:build linux && !xhelix_launch_helper

// Package rolelauncher launches one independently approved static role image
// through a measured, pinned helper. It is not a deployment approval signer or
// a general application supervisor. Kernel/cgroup/launcher reviewers remain
// trusted; source interfaces and approval callbacks are internal dependencies.
package rolelauncher

import (
	"context"
	"crypto/ed25519"
	"os"
	"time"

	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// ApprovalRequest contains observations, never permission inferred from them.
// The independent authority must approve the exact birth and fresh session.
type ApprovalRequest struct {
	Floor        secretrelease.SignedConfinementRoleFloor
	Process      workloadidentity.ProcessRef
	StartTicks   uint64
	SessionNonce string
}
type Approval struct {
	Manifest workloadidentity.SignedManifest
	Binding  secretrelease.SignedConfinementBinding
}
type Config struct {
	Floor                                              secretrelease.SignedConfinementRoleFloor
	PolicyKeys, BindingKeys, LauncherKeys              map[string]ed25519.PublicKey
	WorkloadPolicy                                     workloadidentity.Policy
	HostNamespaces                                     secretrelease.HostNamespaces
	HelperPath, ExecutablePath, LauncherPrivateKeyPath string
	CgroupPath                                         string
	CgroupID                                           uint64
	// ExclusiveCgroup is explicit operator authority: this group was provisioned
	// solely for this launch and must contain no other controller's workloads.
	// Launch additionally requires an empty group and exclusive local flock.
	ExclusiveCgroup  bool
	ReceiptDirectory string
	Argv, Env        []string
	Timeout          time.Duration
	Probe            taskprobe.Source
	// Approve returns signatures only. Activate registers manifest then binding
	// with their independent authorities; it must fail if either is not accepted.
	// Both callbacks must honor ctx, remain bounded, and must not retain keys or
	// use an observed executable digest as a new approval floor.
	Approve               func(context.Context, ApprovalRequest) (Approval, error)
	Activate              func(context.Context, Approval) error
	Stdin, Stdout, Stderr *os.File
}
