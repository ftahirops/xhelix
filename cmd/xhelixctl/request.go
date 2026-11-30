package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/pipeline"
)

// newRequestCmd: per-request chain accuracy (roadmap P2b-E).
func newRequestCmd() *cobra.Command {
	root := &cobra.Command{Use: "request", Short: "Per-request chain (web request -> effects) attribution accuracy"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show per-request chain counters and the request-root ratio",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var st pipeline.RequestStats
			if err := c.Call("request.stats", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(st)
			}
			printRequestStats(os.Stdout, st)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)
	return root
}

func printRequestStats(w io.Writer, st pipeline.RequestStats) {
	if !st.Enabled {
		fmt.Fprintln(w, "request chains: disabled (no request tracker in this daemon)")
		return
	}
	if st.Active {
		fmt.Fprintf(w, "active: true   fastcgi tcp ports armed=%v (unix-socket php-fpm is captured when its socket matches sensors.fcgi.unix_paths; see `xhelixctl hop stats`)\n", st.Ports)
	} else {
		fmt.Fprintf(w, "active: false (%s)   fastcgi tcp ports armed=%v\n", st.Reason, st.Ports)
	}
	fmt.Fprintf(w, "workers tracked=%d (evicted=%d)   requests: seen=%d attached=%d replaced_prev_or_launcher_root=%d\n",
		st.WorkersTracked, st.WorkersEvicted, st.RequestsSeen, st.RequestsAttached, st.AttachReplaced)
	fmt.Fprintf(w, "attach failures: no_node=%d conflict=%d no_host=%d mint_failed=%d   (a failed attach leaves the worker UNROOTED for that request, never on the previous one)\n",
		st.AttachFailures.NoNode, st.AttachFailures.Conflict, st.AttachFailures.NoHost, st.AttachFailures.MintFailed)
	fmt.Fprintf(w, "fastcgi markers: begin=%d end=%d socket_close=%d   overlap_intervals=%d overlap_expired=%d ambiguous_requests=%d params_continuation=%d params_truncated=%d\n",
		st.Begins, st.Ends, st.Closes, st.Overlaps, st.OverlapExpired, st.AmbiguousRequests, st.ParamsContinuation, st.ParamsTruncated)
	fmt.Fprintf(w, "marker loss/integrity (userspace view): begin_without_end(END lost)=%d params_without_begin(BEGIN lost)=%d begin_without_params(PARAMS lost)=%d begin_suspect_overlap=%d end_suspect=%d non_serial_worker=%d worker_tainted=%d\n",
		st.BeginWithoutEnd, st.ParamsWithoutBegin, st.BeginWithoutParams, st.BeginSuspectOverlap, st.EndSuspect, st.NonSerialWorker, st.WorkerTainted)
	if k := st.Kernel; k != nil {
		fmt.Fprintf(w, "kernel framing: ports=%v content_skip=%d begin_lookalike_skipped=%d desync=%d desync_skipped_recvs=%d begin_refused=%d end_refused=%d params_truncated=%d frame_admit_failed=%d   (body bytes are never parsed as markers; every refusal is counted)\n",
			k.Ports, k.ContentSkip, k.BeginLookalike, k.Desync, k.DesyncSkip, k.BeginRefused, k.EndRefused, k.ParamsTrunc, k.FrameAdmit)
	}
	fmt.Fprintf(w, "effect events (exec/connect/file/dns of workers and proven descendants): total=%d with_request_root=%d request_tail=%d request_tail_descendant_old=%d ambiguous=%d unattributed_worker_events=%d unrooted_in_request_scope=%d (causal_set_ambiguous=%d)\n",
		st.WorkerEventsTotal, st.WithRequestRoot, st.RequestTail, st.RequestTailDescOld, st.AmbiguousEvents, st.UnattributedWorkerEvents, st.UnrootedInRequestScope, st.CausalSetAmbiguous)
	if st.RequestRootRatioActiveDef {
		fmt.Fprintf(w, "request_root_ratio_active=%.4f   = with_request_root / (worker_events - unattributed pre-request): effects while the request was ACTIVE (live target >= 0.90)   request_tail_share=%.4f (post-response effects, reported separately, not success)\n",
			st.RequestRootRatioActive, st.RequestTailShare)
	} else {
		fmt.Fprintln(w, "request_root_ratio_active=n/a (no attributed worker effect event counted yet)")
	}
	if st.RequestRootRatioDef {
		fmt.Fprintf(w, "request_root_ratio=%.4f   = (with_request_root + recent request_tail) / worker_events_total (old-tail descendants never count; includes pre-request events)\n", st.RequestRootRatio)
	}
	if st.RequestRootRatioExclPreDef {
		fmt.Fprintf(w, "request_root_ratio_excl_pre_request=%.4f   = (with_request_root + request_tail) / (worker_events - unattributed pre-request)\n", st.RequestRootRatioExclPre)
	}
	fmt.Fprintf(w, "safety: wrong_request_rejected=%d (attach conflicts + spawn-snapshot corrections that removed a root)  spawn_fixups=%d spawn_root_removed=%d\n",
		st.WrongRequestRejected, st.SpawnFixups, st.SpawnRootRemoved)
	fmt.Fprintf(w, "nginx-tier unique request ids stamped=%d   roots evicted=%d (evicted while still in use=%d)\n", st.NginxIDsStamped, st.RootsEvicted, st.RootsEvictedInUse)
	fmt.Fprintf(w, "telemetry loss (eBPF spawn path): ringbuf=%d consumer=%d decode=%d kernel=%d fork_rate=%d\n",
		st.Loss.RingbufDrops, st.Loss.ConsumerDrops, st.Loss.DecodeDrops, st.Loss.KernelDrops, st.Loss.ForkRateDrops)
	fmt.Fprintln(w, "  (ratios cover records that reached the pipeline; a lost BEGIN/END/PARAMS/spawn record is invisible to them. Events before a worker's first request, request_tail events and loss are NOT request-root events.)")
}
