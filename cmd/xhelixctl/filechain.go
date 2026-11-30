package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/pipeline"
)

// newFilechainCmd: file chains (download -> write -> exec), roadmap P2b-G.
func newFilechainCmd() *cobra.Command {
	root := &cobra.Command{Use: "filechain", Short: "File chains (download -> write -> exec) coverage and the untainted-exec guard"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show file-chain counters, the exec_of_written_but_untainted guard and the loss counters beside it",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var st pipeline.FileChainStats
			if err := c.Call("filechain.stats", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(st)
			}
			printFilechainStats(os.Stdout, st)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)
	return root
}

func printFilechainStats(w io.Writer, st pipeline.FileChainStats) {
	if !st.Enabled {
		fmt.Fprintf(w, "file chains: disabled (%s)\n", st.Reason)
		return
	}
	fmt.Fprintf(w, "active: %v  max_age=%ds", st.Active, st.MaxAgeSeconds)
	if st.Reason != "" {
		fmt.Fprintf(w, "  (%s)", st.Reason)
	}
	fmt.Fprintln(w)
	if st.Degraded {
		fmt.Fprintf(w, "DEGRADED: %s\n", st.DegradedReason)
	}
	g := st.Guard
	fmt.Fprintf(w, "GUARD (proves no hit was lost for entries still held at exec time; NOT coverage)  execs_of_written_files=%d tainted=%d exec_of_written_but_untainted=%d", g.ExecsOfWritten, g.Tainted, g.ExecOfWrittenUntaint)
	if g.RatioDefined {
		fmt.Fprintf(w, " untainted_ratio=%.6f", g.UntaintedRatio)
	}
	fmt.Fprintf(w, "   loss_beside=%d (kernel reserve=%d ringbuf=%d consumer_full=%d decode=%d + in-kernel write-event/rate/map losses)\n",
		g.LossBeside, st.Loss.DropKernel, st.Loss.DropRingbuf, st.Loss.DropConsumerFull, st.Loss.DropDecode)
	cv := st.Coverage
	fmt.Fprintf(w, "COVERAGE  execs_of_exec_bit_files_not_in_map=%d", cv.ExecsOfExecBitFilesNotInMap)
	if cv.MissedRatioDefined {
		fmt.Fprintf(w, " missed_ratio=%.6f", cv.MissedRatio)
	}
	fmt.Fprintf(w, " plain_lru_evictions_estimate=%d inserts_dropped_writer_flood=%d protected_full=%d read_hits_prefiltered=%d benign_claimed_unverified=%d\n",
		cv.PlainLRUEvictionsEstimate, cv.InsertsDroppedWriterFlood, cv.ProtectedFull, cv.ReadHitsPrefiltered, cv.BenignClaimedUnverified)
	for _, gp := range cv.Gaps {
		fmt.Fprintln(w, "  gap: "+gp)
	}
	keys := make([]string, 0, len(st.Counters))
	for k := range st.Counters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintln(w, "userspace counters:")
	for _, k := range keys {
		fmt.Fprintf(w, "  %-34s %d\n", k, st.Counters[k])
	}
	fmt.Fprintf(w, "hits_by_hop=%v  writer_table=%d/%d  taint_table=%d/%d  writes_by_class=%v\n",
		st.HitsByHop, st.WriteTableEntries, st.WriteTableCap, st.TaintTableEntries, st.TaintTableCap, st.WritesByClass)
	if k := st.Kernel; k != nil {
		fmt.Fprintf(w, "kernel: armed=%v degraded=%v map_entries=%d/%d protected_entries=%d/%d class_dirs_armed=%d (mount roots %d) reader_prefilter=%v (%d exe inodes) refreshes=%d hooks=%v\n",
			k.Armed, k.Degraded, k.MapEntries, k.MapCapacity, k.ProtectedEntries, k.ProtectedCapacity, k.ClassDirs, k.MountClassDirs, k.ReaderFilter, k.ReaderExeInodes, k.Refreshes, k.Hooks)
		kk := make([]string, 0, len(k.Counters))
		for n := range k.Counters {
			kk = append(kk, n)
		}
		sort.Strings(kk)
		for _, n := range kk {
			fmt.Fprintf(w, "  kernel.%-32s %d\n", n, k.Counters[n])
		}
		fmt.Fprintf(w, "  plain_lru_evictions_estimate (new keys - promoted - live) = %d\n", k.PlainEvictionsEstimate)
		for _, c := range k.Classes {
			fmt.Fprintf(w, "  class[%d] %s dirs=%d writes=%d\n", c.Index, c.Pattern, len(c.Dirs), classWrites(k.ClassWrites, c.Index))
		}
		fmt.Fprintf(w, "  class_writes_other(exec-bit/chmod outside any class)=%d\n", k.ClassOther)
	} else {
		fmt.Fprintln(w, "kernel: no file-chain view (eBPF sensor not running or object lacks the hooks)")
	}
	for _, d := range st.Definitions {
		fmt.Fprintln(w, "  - "+d)
	}
}

func classWrites(l []uint64, i int) uint64 {
	if i >= 0 && i < len(l) {
		return l[i]
	}
	return 0
}
