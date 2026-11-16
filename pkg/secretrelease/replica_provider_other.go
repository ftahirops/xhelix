//go:build !linux

package secretrelease

import (
	"context"
	"fmt"

	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

func actualReplicaObserver(confinementKernel, taskprobe.Source) (*PeerObserver, error) {
	return nil, fmt.Errorf("V3 actual kernel observer requires qualified Linux AppArmor")
}

func withReplicaPhysicalPeer(context.Context, confinementKernel, *PinnedPeer, workloadidentity.ObservedReplicaProcess, ReplicaLaunchOriginV3, ConfinementRoleFloor, func(context.Context) error) error {
	return fmt.Errorf("V3 native physical verification requires qualified Linux AppArmor")
}

func checkReplicaPhysicalHealth(context.Context, confinementKernel) error {
	return fmt.Errorf("V3 shared kernel health requires qualified Linux AppArmor")
}
