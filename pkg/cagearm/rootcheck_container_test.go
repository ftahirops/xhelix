package cagearm

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// A container workload has no systemd unit, so the production identity source
// must answer from the registry's numeric uid:gid instead of running
// `systemctl show -p User -- ""` (which fails, and the root check then refuses
// every container workload: found on a real VM, E2E-B 2026-12-24).
func TestContainerWorkloadIdentityIsNotAskedFromSystemd(t *testing.T) {
	w := cageworkload.Workload{Name: "web", Kind: cageworkload.KindContainer, User: "10001:10001"}
	if v := CheckWorkloadRoot(w, SystemctlIdentity, nil); v.Refuse {
		t.Fatalf("a non-root container workload was refused: %s", v.Reason)
	}
	for _, user := range []string{"0:0", "0:10001", "10001:0", "root", "10001", ""} {
		w := cageworkload.Workload{Name: "web", Kind: cageworkload.KindContainer, User: user}
		if v := CheckWorkloadRoot(w, SystemctlIdentity, nil); !v.Refuse {
			t.Errorf("container user %q must be refused (root or unparseable), got allow", user)
		}
	}
}
