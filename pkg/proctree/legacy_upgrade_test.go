package proctree

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
)

const tick = uint64(10_000_000) // USER_HZ=100

// A bootstrap (pid-only) node is upgraded by a fork record only when the
// record's parent generation started when /proc said this node started. After
// a missed exit + PID reuse the new holder of the PID has a later start time,
// so it must NOT inherit the trusted daemon's Image/Comm/source.
func TestLegacyParentUpgradeRefusesReusedPIDGraft(t *testing.T) {
	const daemonStart = uint64(5_000_000_000) // 5s after boot, tick-truncated
	cases := map[string]struct {
		legacy      Node
		claimStart  uint64
		claimComm   string
		wantUpgrade bool
	}{
		"legit-within-tick": {
			legacy:     Node{BootstrapStartBootNS: daemonStart, BootstrapStartTickNS: tick},
			claimStart: daemonStart + 7_123_456, claimComm: "nginx", wantUpgrade: true,
		},
		"legit-no-comm-in-record": {
			legacy:     Node{BootstrapStartBootNS: daemonStart, BootstrapStartTickNS: tick},
			claimStart: daemonStart + 1, wantUpgrade: true,
		},
		"reused-pid-later-start": {
			legacy:     Node{BootstrapStartBootNS: daemonStart, BootstrapStartTickNS: tick},
			claimStart: daemonStart + 3_600_000_000_000, claimComm: "nginx",
		},
		"reused-pid-just-past-tick": {
			legacy:     Node{BootstrapStartBootNS: daemonStart, BootstrapStartTickNS: tick},
			claimStart: daemonStart + 2*tick, claimComm: "nginx",
		},
		"no-recorded-start-time": {
			legacy:     Node{},
			claimStart: daemonStart, claimComm: "nginx",
		},
		"comm-mismatch": {
			legacy:     Node{BootstrapStartBootNS: daemonStart, BootstrapStartTickNS: tick},
			claimStart: daemonStart + 1, claimComm: "xmrig",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			g := New(100)
			g.OnSpawn(Node{PID: 1, Comm: "systemd"})
			legacy := tc.legacy
			legacy.PID, legacy.PPID, legacy.Comm, legacy.Image = 100, 1, "nginx", "/usr/sbin/nginx"
			legacy.PrimarySource = lineage.LineageID(42) // trusted daemon's anchor
			g.OnSpawn(legacy)

			claimed := generation("b", 100, tc.claimStart, hostNS)
			child := generation("b", 101, tc.claimStart+1_000_000, hostNS)
			g.OnSpawn(Node{PID: 101, PPID: 100, Identity: child, CGroupID: 7, Comm: tc.claimComm,
				ClaimedParent: claimed, ClaimedParentCGroupID: 7, ClaimedParentComm: tc.claimComm})

			upgraded := g.Stats().IdentityUpgrades == 1
			if upgraded != tc.wantUpgrade {
				t.Fatalf("upgrade=%v want %v", upgraded, tc.wantUpgrade)
			}
			primary, _ := g.SourceOfProcess(child, 7)
			if inherited := primary == 42; inherited != tc.wantUpgrade {
				t.Fatalf("child inherited trusted source=%v want %v (primary=%d)", inherited, tc.wantUpgrade, primary)
			}
			if !tc.wantUpgrade {
				// The kernel generation must not resolve to the legacy node.
				if p, _ := g.SourceOfProcess(claimed, 7); p == 42 {
					t.Fatal("claimed generation resolves to the trusted legacy node")
				}
			}
		})
	}
}
