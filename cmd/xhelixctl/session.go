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

// newSessionCmd: ssh login -> sudo -> commands chain accuracy (roadmap P2b-D).
func newSessionCmd() *cobra.Command {
	root := &cobra.Command{Use: "session", Short: "Login-session chain (ssh root) attribution accuracy"}
	var sock string
	var asJSON bool
	stats := &cobra.Command{
		Use:   "stats",
		Short: "Show session-chain counters and the ssh-root ratio",
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := localapi.Dial(sock)
			if err != nil {
				return fmt.Errorf("dial daemon socket: %w", err)
			}
			defer c.Close()
			var st pipeline.SessionStats
			if err := c.Call("session.stats", nil, &st); err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(st)
			}
			printSessionStats(os.Stdout, st)
			return nil
		},
	}
	stats.Flags().StringVar(&sock, "sock", "/run/xhelix/xhelix.sock", "daemon LocalAPI socket")
	stats.Flags().BoolVar(&asJSON, "json", false, "print machine-readable stats")
	root.AddCommand(stats)
	return root
}

func printSessionStats(w io.Writer, st pipeline.SessionStats) {
	if !st.Enabled {
		fmt.Fprintln(w, "session chains: disabled (no session binder in this daemon)")
		return
	}
	fmt.Fprintf(w, "logins (sshd Accepted): total=%d bound=%d unmatched_expired=%d uid_unresolved=%d\n",
		st.LoginsTotal, st.LoginsBound, st.LoginsUnmatched, st.LoginsUIDUnresolved)
	fmt.Fprintf(w, "audit sessions seen=%d: bound=%d ambiguous=%d conflict=%d refused_no_ancestry=%d no_login=%d pending=%d evicted=%d\n",
		st.SessionsSeen, st.SessionsBound, st.SessionsAmbiguous, st.SessionsConflict, st.SessionsNoAncestry, st.SessionsNoLogin, st.SessionsPending, st.SessionsEvicted)
	fmt.Fprintf(w, "commands (exec events with a valid audit session): total=%d with_ssh_root=%d rooted_late=%d unbound=%d pending=%d ssh_origin_unbound=%d\n",
		st.CommandsTotal, st.CommandsWithSSHRoot, st.CommandsRootedLate, st.CommandsUnbound, st.CommandsPending, st.CommandsSSHOriginUnbound)
	if st.RatioDefined {
		fmt.Fprintf(w, "ssh_root_ratio=%.4f   = with_ssh_root / (with_ssh_root + rooted_late + ssh_origin_unbound): of commands that belong to an ssh login xhelix saw, the share whose exec event was stamped with the correct ssh root (live target >= 0.95; rooted_late = head-of-login race: process attached afterwards, exec event already stamped rootless)\n", st.SSHRootRatio)
	} else {
		fmt.Fprintln(w, "ssh_root_ratio=n/a (no command of an observed ssh login counted yet)")
	}
	fmt.Fprintf(w, "bound_share_of_all_session_commands=%.4f   (context: console/cron/su sessions are in this denominator)\n", st.BoundShareOfAll)
	if st.LoginRatioDef {
		fmt.Fprintf(w, "login_bind_ratio=%.4f   = logins that found their session / (+ expired unmatched, refused, unresolved)\n", st.LoginBindRatio)
	}
	fmt.Fprintf(w, "refusals: wrong_root_rejected=%d (ambiguous+conflict+no_ancestry+attach_conflicts=%d)  launcher_root_replaced=%d   (a refused join leaves the session UNKNOWN, never guessed)\n",
		st.WrongRootRejected, st.AttachConflicts, st.AttachReplaced)
	fmt.Fprintf(w, "login line verification: refused_not_sshd=%d refused_unknown_pid=%d ambiguous_forgery_suspected=%d bindings_revoked=%d   (the log source does not authenticate its writer; an unverifiable line mints and binds nothing)\n",
		st.LoginsRefusedNotSSHD, st.LoginsRefusedUnknownPID, st.LoginsAmbiguousForgerySuspected, st.SessionsRevoked)
	fmt.Fprintf(w, "late logins: sessions_late_bound=%d commands_late_login_missed=%d   login_lines_dropped=%d   sudo_anchor_unparented=%d   events_old_session=%d\n",
		st.SessionsLateBound, st.CommandsLateLoginMissed, st.LoginLinesDropped, st.SudoAnchorUnparented, st.EventsOldSession)
	if st.RatioCaveat != "" {
		fmt.Fprintf(w, "RATIO CAVEAT: %s\n", st.RatioCaveat)
	}
	fmt.Fprintf(w, "cgroup moves tolerated (PAM/logind, edge kept): parent_moved=%d child_moved=%d   scope_rejected=%d (spawns whose parent cgroup differs at fork stay unlinked)\n",
		st.CGroupMovesParentMoved, st.CGroupMovesChildMoved, st.ScopeRejected)
	fmt.Fprintf(w, "telemetry loss (eBPF spawn path): ringbuf=%d consumer=%d decode=%d kernel=%d fork_rate=%d\n",
		st.Loss.RingbufDrops, st.Loss.ConsumerDrops, st.Loss.DecodeDrops, st.Loss.KernelDrops, st.Loss.ForkRateDrops)
	fmt.Fprintln(w, "  (ratios cover commands whose exec/fork records reached the pipeline; a session whose records were lost is invisible to them)")
}
