package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/proctree"
)

// newProcTreeCmd: parent-edge accuracy of the live process tree (roadmap P2b-A).
func newProcTreeCmd() *cobra.Command {
	root := &cobra.Command{Use: "proctree", Short: "Process-tree lineage accuracy"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show parent-edge provenance counters and the attach ratio",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var st proctree.Stats
			if err := c.Call("proctree.stats", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(st)
			}
			l := st.Lineage
			fmt.Printf("nodes:%d/%d evictions:%d admission_drops:%d identity_upgrades:%d\n",
				st.NodeCount, st.Capacity, st.EvictionCount, st.AdmissionDrops, st.IdentityUpgrades)
			fmt.Printf("events: observed=%d repaired=%d legacy=%d unknown=%d  attach_ratio=%.4f (event ratio; live target >= 0.99)\n",
				l.EventsWithObservedParent, l.EventsWithRepairedParent, l.EventsParentLegacy, l.EventsParentUnknown, l.AttachRatio)
			fmt.Printf("census (live graph, all non-root nodes=%d incl. synthetic=%d / reconciler-created=%d):\n", l.CensusNonRootNodes, l.NodesSynthetic, l.ReconcilerCreatedNodes)
			fmt.Printf("  census_attach_ratio=%.4f  = nodes with observed|repaired edge / ALL live non-root nodes (adopter edges count)\n", l.CensusAttachRatio)
			fmt.Printf("  creator_only_ratio=%.4f   = same, excluding reparented/adopter or unproven-creator edges\n", l.CreatorOnlyRatio)
			fmt.Printf("  (attach_ratio above counts only spawn EVENTS that reached the graph; it cannot see the losses below)\n")
			fmt.Printf("loss (eBPF spawn path): ringbuf=%d consumer=%d decode=%d kernel=%d fork_rate=%d\n",
				st.Loss.RingbufDrops, st.Loss.ConsumerDrops, st.Loss.DecodeDrops, st.Loss.KernelDrops, st.Loss.ForkRateDrops)
			fmt.Printf("refused: wrong_parent=%d scope_boundary=%d  cgroup_moves_tolerated: parent_moved=%d child_moved=%d\n", l.WrongParentRejected, l.ScopeRejected, l.CGroupMovesParentMoved, l.CGroupMovesChildMoved)
			fmt.Printf("reconcile: runs=%d scanned=%d repairs=%d rejected=%d reaped_nodes=%d reap_aborted=%d reap_unknown=%d observed_replaced=%d\n",
				l.ReconcileRuns, l.ReconcileScanned, l.Repairs, l.ReconcileRejected, l.ReapedNodes, l.ReapAborted, l.ReapUnknown, l.ObservedEdgesReplaced)
			fmt.Printf("graph edges now: observed=%d repaired=%d (reparented=%d) legacy=%d unknown=%d\n",
				l.NodesObserved, l.NodesRepaired, l.NodesReparent, l.NodesLegacy, l.NodesUnknown)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)
	return root
}
