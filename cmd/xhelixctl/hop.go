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

// newHopCmd: cross-process hop joins (nginx -> php-fpm over a unix socket, and
// the DB hop), roadmap P2b-F.
func newHopCmd() *cobra.Command {
	root := &cobra.Command{Use: "hop", Short: "Cross-process hops: php-fpm request -> nginx connection, DB session -> client request"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show hop-join counters, refusals and the joined ratios",
		Long: `Show the cross-process hop counters.

joined_ratio_of_all_requests is the headline: joined requests over EVERY php
request (unix and tcp, joinable or not). joined_ratio_of_joinable is conditional
on a web-server-side capture having existed and excludes no_client_capture and
pair_mismatch; it is shown for diagnosis only.

no_remote_tuple: REMOTE_ADDR/REMOTE_PORT sit after QUERY_STRING/REQUEST_URI in
fastcgi.conf, so a long client-controlled query can push them past the captured
prefix and the request loses its ingress (never guessed). Put them first with
fastcgi_param before including fastcgi.conf. See docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md section 8.9.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var st pipeline.HopStats
			if err := c.Call("hop.stats", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(st)
			}
			printHopStats(os.Stdout, st)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)
	return root
}

func printHopStats(w io.Writer, st pipeline.HopStats) {
	if !st.Enabled {
		fmt.Fprintf(w, "hop join: disabled (%s)\n", st.Reason)
		return
	}
	if st.Active {
		fmt.Fprintln(w, "active: true")
	} else {
		fmt.Fprintf(w, "active: false (%s)\n", st.Reason)
	}
	for _, u := range st.UnixCapture {
		fmt.Fprintf(w, "unix capture: pattern=%q path=%q ino=%d bound=%v seen_traffic=%v (server params=%d, client captures=%d)\n",
			u.Pattern, u.Path, u.Ino, u.Bound, u.SeenTraffic, u.ServerSeen, u.ClientSeen)
	}
	if k := st.Kernel; k != nil {
		fmt.Fprintf(w, "kernel: unix_probes=%s unix_server_recvs=%d unix_client_captures=%d unix_client_refused(not BEGIN+PARAMS framed)=%d map_errors=%d refreshes=%d refresh_triggers=%d (rate-limited %d)\n",
			k.UnixProbes, k.UnixServerRecv, k.UnixClientCapture, k.UnixClientRefused, k.UnixMapErrors, k.UnixRefreshes, k.UnixRefreshTriggers, k.UnixRefreshTriggersSuppressed)
	}
	fmt.Fprintf(w, "php requests: total=%d unix=%d tcp(never joined)=%d   client captures=%d\n", st.PHPRequestsTotal, st.PHPRequestsUnix, st.PHPRequestsTCP, st.ClientCaptures)
	// HEADLINE: every php request is in the denominator.
	if st.JoinedRatioOfAllDef {
		fmt.Fprintf(w, "joined_ratio_of_all_requests=%.4f   (HEADLINE: joined / ALL php requests, unix + tcp, joinable or not)\n", st.JoinedRatioOfAll)
	} else {
		fmt.Fprintln(w, "joined_ratio_of_all_requests=n/a (no php request yet)")
	}
	if st.JoinedRatioOfUnixDef {
		fmt.Fprintf(w, "joined_ratio_of_unix_requests=%.4f   (joined / unix requests; includes requests that never came through an observed web server)\n", st.JoinedRatioOfUnix)
	}
	if st.TCPShareDef {
		fmt.Fprintf(w, "tcp_share=%.4f   (tcp FastCGI requests / all; the edge join does not cover TCP at all)\n", st.TCPShare)
	}
	if st.UnixNoClientCaptureRateDef {
		fmt.Fprintf(w, "unix_no_client_capture_rate=%.4f   (unix requests whose web-server-side capture was never seen)\n", st.UnixNoClientCaptureRate)
	}
	fmt.Fprintf(w, "joinable (a web-server-side capture existed on the socket pair; EXCLUDES no_client_capture/pair_mismatch)=%d   joined_to_edge_conn=%d\n", st.Joinable, st.JoinedToEdge)
	if st.JoinedRatioOfJoinableDef {
		fmt.Fprintf(w, "joined_ratio_of_joinable=%.4f   (CONDITIONAL on a capture existing; this is NOT the headline and flatters the join -- read joined_ratio_of_all_requests)\n", st.JoinedRatioOfJoinable)
	} else {
		fmt.Fprintln(w, "joined_ratio_of_joinable=n/a (no joinable request yet)")
	}
	fmt.Fprintf(w, "join_proofs_held=%d   (a join needs ALL proofs: socket pair + payload hash + web-server writer exe + kernel-observed accept by that same process)\n", st.JoinProofsHeld)
	r := st.Refused
	fmt.Fprintf(w, "refused: no_client_capture=%d pair_mismatch=%d hash_mismatch=%d expired=%d writer_not_web_server=%d writer_exe_unknown=%d no_remote_tuple=%d no_accept=%d forged_remote=%d server_port_mismatch=%d ambiguous=%d   (a refused join leaves the request WITHOUT ingress, never a guess)\n",
		r.NoClientCapture, r.PairMismatch, r.HashMismatch, r.Expired, r.WriterNotWebServer, r.WriterExeUnknown, r.NoRemoteTuple, r.NoAccept, r.ForgedRemote, r.ServerPortMismatch, r.Ambiguous)
	if r.NoRemoteTuple > 0 {
		fmt.Fprintf(w, "ATTENTION no_remote_tuple=%d: REMOTE_ADDR/REMOTE_PORT were not inside the captured PARAMS prefix (2048 bytes). In fastcgi.conf they come AFTER QUERY_STRING/REQUEST_URI/DOCUMENT_URI, so a long query string (client-controlled) pushes them out of the capture and the request loses its ingress. Fix on the web server: emit them first, e.g. in nginx put\n    fastcgi_param REMOTE_ADDR $remote_addr;\n    fastcgi_param REMOTE_PORT $remote_port;\n    fastcgi_param SERVER_PORT $server_port;\nBEFORE `include fastcgi.conf` (the first definition of a name wins its position).\n", r.NoRemoteTuple)
	}
	if r.WriterNotWebServer > 0 || r.WriterExeUnknown > 0 {
		fmt.Fprintln(w, "note: writer_not_web_server/writer_exe_unknown mean the process that wrote the FastCGI request is not an exe listed in sensors.fcgi.client_exes (or its kernel exec record is unknown: a process that predates xhelix with no matching /proc start time). Add your web server's CANONICAL path (exact, not a basename) if it is legitimate.")
	}
	t := st.Tables
	fmt.Fprintf(w, "tables: accepts_live=%d seen=%d closed=%d evicted=%d(open=%d) pending=%d (noise=%d) evicted=%d per_pair_evicted=%d expired=%d client_capture_noise=%d ingress_anchors=%d evicted=%d\n",
		t.AcceptsLive, t.AcceptsSeen, t.AcceptsClosed, t.AcceptsEvicted, t.AcceptsEvictedOpen, t.PendingNow, t.PendingNoiseNow, t.PendingEvicted, t.PendingPairEvicted, t.PendingExpired, t.ClientCaptureNoise, t.IngressAnchorsMinted, t.IngressEvicted)
	d := st.DB
	fmt.Fprintf(w, "db: queries_total=%d joined_to_client_request=%d   server events=%d joined=%d\n", d.QueriesTotal, d.JoinedToClientReq, d.ServerEventsTotal, d.ServerJoined)
	fmt.Fprintf(w, "db refused: client_query_without_request=%d no_connect_row=%d row_closed=%d row_newer_than_event=%d row_time_unknown=%d addr_mismatch=%d client_not_worker=%d no_request=%d client_unproven=%d ambiguous_client=%d\n",
		d.Refused.ClientNoRequest, d.Refused.NoConnectRow, d.Refused.RowClosed, d.Refused.RowNewer, d.Refused.RowTimeUnknown, d.Refused.AddrMismatch, d.Refused.ClientNotWorker, d.Refused.NoRequest, d.Refused.ClientUnproven, d.Refused.Ambiguous)
	fmt.Fprintf(w, "telemetry loss (eBPF spawn path): ringbuf=%d consumer=%d decode=%d kernel=%d\n",
		st.Loss.RingbufDrops, st.Loss.ConsumerDrops, st.Loss.DecodeDrops, st.Loss.KernelDrops)
	fmt.Fprintln(w, "  (a lost client capture/accept/PARAMS record is invisible to the ratios; persistent DB connections are attributed per query only for TCP DB sessions whose client is a tracked FastCGI worker; unix-socket DB sessions are not covered.)")
}
