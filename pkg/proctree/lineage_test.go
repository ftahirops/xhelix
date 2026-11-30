package proctree

import (
	"testing"

	"github.com/xhelix/xhelix/pkg/lineage"
)

const hostNS = 4026531836

// With the PID namespace now captured, a kernel-identity child links to its
// kernel-identity parent and inherits the parent's source.
func TestKernelIdentityChildLinksWithMatchingNamespace(t *testing.T) {
	g := New(100)
	parent := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: parent, CGroupID: 7, PrimarySource: lineage.LineageID(5)})
	child := generation("b", 200, 2_000, hostNS)
	g.OnSpawn(Node{PID: 200, PPID: 100, Identity: child, CGroupID: 7, ClaimedParent: parent})

	primary, set := g.SourceOfProcess(child, 7)
	if primary != 5 || !set.Contains(5) {
		t.Fatalf("child did not inherit across a same-namespace kernel edge: primary=%d", primary)
	}
	if anc := g.Ancestors(200, 0); len(anc) != 2 || anc[1].PID != 100 {
		t.Fatalf("parent edge missing: %+v", anc)
	}
}

func TestKernelIdentityChildDoesNotLinkAcrossNamespacesOrReuse(t *testing.T) {
	cases := map[string]struct {
		childNS        uint64
		claimedStart   uint64
		claimedNS      uint64
		wantLinkedEdge bool
	}{
		"different-pid-namespace": {childNS: 4026532000, claimedStart: 1_000, claimedNS: hostNS},
		"unknown-child-namespace": {childNS: 0, claimedStart: 1_000, claimedNS: hostNS},
		"claimed-parent-reused":   {childNS: hostNS, claimedStart: 999, claimedNS: hostNS},
		"claimed-parent-other-ns": {childNS: hostNS, claimedStart: 1_000, claimedNS: 4026532000},
		"no-claim-still-links":    {childNS: hostNS, wantLinkedEdge: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			g := New(100)
			g.OnSpawn(Node{PID: 100, PPID: 1, Identity: generation("b", 100, 1_000, hostNS), CGroupID: 7, PrimarySource: 5})
			child := generation("b", 200, 2_000, tc.childNS)
			claim := ProcessIdentity{}
			if tc.claimedStart != 0 {
				claim = generation("b", 100, tc.claimedStart, tc.claimedNS)
			}
			g.OnSpawn(Node{PID: 200, PPID: 100, Identity: child, CGroupID: 7, ClaimedParent: claim})
			primary, _ := g.SourceOfProcess(child, 7)
			if linked := primary == 5; linked != tc.wantLinkedEdge {
				t.Fatalf("linked=%v want %v", linked, tc.wantLinkedEdge)
			}
		})
	}
}

// A fork-only child (no exec) is a node with the parent's source; the later
// exec of the same generation refreshes it without losing the inheritance.
func TestForkOnlyChildInheritsAndSurvivesExec(t *testing.T) {
	g := New(100)
	master := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, PPID: 1, Identity: master, CGroupID: 7, PrimarySource: 9})
	worker := generation("b", 101, 1_500, hostNS)
	g.OnSpawn(Node{PID: 101, PPID: 100, Identity: worker, CGroupID: 7, Comm: "php-fpm", ClaimedParent: master, ClaimedParentCGroupID: 7})
	if primary, _ := g.SourceOfProcess(worker, 7); primary != 9 {
		t.Fatalf("fork-only worker source = %d, want 9", primary)
	}
	g.OnSpawn(Node{PID: 101, PPID: 100, Identity: worker, CGroupID: 7, Comm: "sh", Image: "/bin/sh", ClaimedParent: master})
	if primary, _ := g.SourceOfProcess(worker, 7); primary != 9 {
		t.Fatalf("exec after fork lost inherited source: %d", primary)
	}
	if g.Count() != 2 {
		t.Fatalf("exec of a forked generation must refresh, not add: %d nodes", g.Count())
	}
}

// A daemon seeded by BootstrapFromProc has no kernel generation. A fork record
// (which carries the parent's own generation and cgroup) upgrades it in place,
// so its workers link instead of being permanently uncertain.
func TestForkUpgradesLegacyBootstrapParent(t *testing.T) {
	g := New(100)
	g.OnSpawn(Node{PID: 1, Comm: "systemd"})
	// bootstrap: pid-only, with the /proc start time (tick-granular).
	g.OnSpawn(Node{PID: 100, PPID: 1, Comm: "nginx", BootstrapStartBootNS: 1_000, BootstrapStartTickNS: 10_000_000})
	g.OnSpawn(Node{PID: 150, PPID: 100, Comm: "legacy-child"})
	master := generation("b", 100, 1_000, hostNS)
	worker := generation("b", 101, 2_000, hostNS)

	// Exec-shaped record without the parent cgroup cannot upgrade.
	g.OnSpawn(Node{PID: 101, PPID: 100, Identity: worker, CGroupID: 7, ClaimedParent: master})
	if st := g.Stats(); st.IdentityUpgrades != 0 {
		t.Fatal("upgrade without the parent's cgroup from the same record")
	}
	// Fork-shaped record carries the parent's cgroup: upgrade then link.
	g.OnSpawn(Node{PID: 101, PPID: 100, Identity: worker, CGroupID: 7, ClaimedParent: master, ClaimedParentCGroupID: 7})
	if st := g.Stats(); st.IdentityUpgrades != 1 {
		t.Fatalf("identity upgrades = %d, want 1", st.IdentityUpgrades)
	}
	if !g.AttributeSourceProcess(master, 7, lineage.LineageID(11)) {
		t.Fatal("upgraded parent not addressable by its kernel generation")
	}
	g.OnSpawn(Node{PID: 102, PPID: 100, Identity: generation("b", 102, 3_000, hostNS), CGroupID: 7, ClaimedParent: master, ClaimedParentCGroupID: 7})
	if primary, _ := g.SourceOfProcess(generation("b", 102, 3_000, hostNS), 7); primary != 11 {
		t.Fatalf("worker of upgraded parent did not inherit: %d", primary)
	}
	if anc := g.Ancestors(150, 0); len(anc) != 3 || anc[1].PID != 100 || anc[2].PID != 1 {
		t.Fatalf("re-keying broke existing edges: %+v", anc)
	}
	// An already-valid parent is never overwritten by a claim.
	g.OnSpawn(Node{PID: 103, PPID: 100, Identity: generation("b", 103, 4_000, hostNS), CGroupID: 7, ClaimedParent: generation("b", 100, 900, hostNS), ClaimedParentCGroupID: 7})
	if st := g.Stats(); st.IdentityUpgrades != 1 {
		t.Fatal("valid parent identity was replaced by a claim")
	}
	if primary, _ := g.SourceOfProcess(generation("b", 103, 4_000, hostNS), 7); primary != 0 {
		t.Fatal("child claiming a different parent generation linked anyway")
	}
}

// Producers that do not report a PID namespace (native launch admission,
// older objects) still resolve nodes keyed with one; conflicting non-zero
// namespaces never do.
func TestSameGenerationToleratesUnreportedNamespaceOnly(t *testing.T) {
	g := New(10)
	id := generation("b", 100, 1_000, hostNS)
	g.OnSpawn(Node{PID: 100, Identity: id, CGroupID: 7, PrimarySource: 3})
	if p, _ := g.SourceOfProcess(generation("b", 100, 1_000, 0), 7); p != 3 {
		t.Fatal("namespace-less query did not resolve")
	}
	if p, _ := g.SourceOfProcess(generation("b", 100, 1_000, 99), 7); p != 0 {
		t.Fatal("conflicting namespace resolved")
	}
	if p, _ := g.SourceOfProcess(generation("b", 100, 1_001, hostNS), 7); p != 0 {
		t.Fatal("different start time resolved")
	}
}
