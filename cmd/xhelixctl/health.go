package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagedeny"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// `xhelixctl health` is the liveness check a timer runs every minute. It
// exists because on vps1 the daemon was stopped for 4 days and its local API
// never started for 18, and nothing noticed. It exits non-zero, printing one
// line per failed check, so a failed systemd unit (and OnFailure=) is the
// alert.

type healthFinding struct {
	Name string
	OK   bool
	// Warn marks a finding that is reported but does not fail the check
	// (OK stays true): something to look at, not a dead daemon.
	Warn   bool
	Detail string
}

type healthOpts struct {
	RunDir          string
	StateDir        string
	MaxHeartbeatAge time.Duration
	// StartGrace: the first heartbeat is written ~30 s after the daemon starts
	// (measured on a fresh install), so a missing or old heartbeat is only a
	// failure once the pid file, which is written at start, is older than this.
	StartGrace      time.Duration
	MinFreeBytes    uint64
	MaxHotBytes     int64
	MaxArchiveBytes int64

	Now      func() time.Time
	FreeOf   func(path string) (uint64, error)
	CageList func() ([]cagearm.Status, error) // also the API liveness probe
	// LoadedWorkloads is what the running daemon loaded at start; DiskWorkloads
	// is the registry directory now. Either nil skips the check.
	LoadedWorkloads func() ([]string, error)
	DiskWorkloads   func() ([]string, error)
	// ChainDir/MaxChainBytes: the tamper-evident chain must stay within its cap.
	// It is pruned oldest-first, but a failed checkpoint write stops pruning by
	// design, so a growing directory is the visible sign of that failure.
	ChainDir      string
	MaxChainBytes int64
	// ArchiveError is the event archive's most recent write failure (empty
	// message = none). nil skips the check.
	ArchiveError func() (msg string, at time.Time, err error)
	// ArchiveErrorWindow: a failure older than this no longer fails health.
	ArchiveErrorWindow time.Duration
	// RootScan lists uid-0 processes in a workload's cage slice (health_root.go).
	// nil skips the check.
	RootScan func(workload string) ([]cagearm.RootProc, error)
	// Denials is the cage deny ledger's state (pkg/cagedeny). nil skips the
	// check. A workload with sustained denials is a WARNING, never a failure:
	// the cage did its job, but the operator should know it is being probed.
	Denials func() (cagedeny.Status, error)
	// DenialWindow: a workload counts as "sustained" when its last denial is
	// newer than this and it has at least cagedeny.ProbingDenied of them.
	DenialWindow time.Duration
}

func dirBytes(root string) int64 {
	var n int64
	_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			n += info.Size()
		}
		return nil
	})
	return n
}

func runHealthChecks(o healthOpts) []healthFinding {
	var out []healthFinding
	add := func(name string, ok bool, format string, a ...any) {
		out = append(out, healthFinding{Name: name, OK: ok, Detail: fmt.Sprintf(format, a...)})
	}

	// 1. The daemon rewrites its heartbeat every 15 s and removes its pid file
	// on a clean stop, so a missing or old heartbeat means it is not running.
	hb := filepath.Join(o.RunDir, "xhelix.heartbeat")
	starting := false // pid file written within StartGrace: a start, not a hang
	if info, err := os.Stat(filepath.Join(o.RunDir, "xhelix.pid")); err == nil && o.Now().Sub(info.ModTime()) < o.StartGrace {
		starting = true
	}
	if info, err := os.Stat(hb); err != nil {
		if starting {
			add("heartbeat", true, "no heartbeat yet: the daemon started less than %s ago", o.StartGrace)
		} else {
			add("heartbeat", false, "%s: %v (the daemon is not running)", hb, err)
		}
	} else if age := o.Now().Sub(info.ModTime()); age > o.MaxHeartbeatAge && !starting {
		add("heartbeat", false, "last heartbeat %s ago (limit %s): the daemon is hung or stopped", age.Round(time.Second), o.MaxHeartbeatAge)
	} else {
		add("heartbeat", true, "%s ago", age.Round(time.Second))
	}

	// 2. The local API answers. Also gives the cage state for check 5.
	var cages []cagearm.Status
	cages, err := o.CageList()
	if err != nil {
		add("api", false, "the local API does not answer: %v", err)
	} else {
		add("api", true, "answers")
	}

	// 3. Free space on the state directory's filesystem.
	if free, err := o.FreeOf(o.StateDir); err != nil {
		add("disk_free", false, "cannot read free space of %s: %v", o.StateDir, err)
	} else {
		add("disk_free", free >= o.MinFreeBytes, "%.1f GiB free (floor %.1f GiB)", float64(free)/(1<<30), float64(o.MinFreeBytes)/(1<<30))
	}

	// 4. The stores stay within their caps. This is the check that would have
	// caught the 52 GB cold.db on the day it started growing.
	if info, err := os.Stat(filepath.Join(o.StateDir, "hot.db")); err == nil {
		add("hot_store_size", info.Size() <= o.MaxHotBytes, "%.2f GiB (limit %.2f GiB)", float64(info.Size())/(1<<30), float64(o.MaxHotBytes)/(1<<30))
	}
	if n := dirBytes(filepath.Join(o.StateDir, "cold")); n > 0 || dirExistsAt(filepath.Join(o.StateDir, "cold")) {
		add("archive_size", n <= o.MaxArchiveBytes, "%.2f GiB (limit %.2f GiB)", float64(n)/(1<<30), float64(o.MaxArchiveBytes)/(1<<30))
	}
	if info, err := os.Lstat(filepath.Join(o.StateDir, "cold.db")); err == nil && info.Size() > 0 {
		add("legacy_cold_db", false, "an old SQLite cold.db of %.1f GiB is still on disk and unused; delete it", float64(info.Size())/(1<<30))
	}

	// 5. A caged workload whose cage is not armed must not be running.
	if err == nil {
		bad := 0
		for _, st := range cages {
			if st.State != cagearm.StateUnarmed && st.State != cagearm.StateArmed {
				bad++
				add("cage_"+st.Workload, false, "%s: %s", st.State, st.Reason)
			}
		}
		if bad == 0 {
			add("cages", true, "%d workload(s) checked, none unverified", len(cages))
		}
	}
	// 5b. No process of a caged workload's slice may hold uid 0.
	if err == nil && o.RootScan != nil {
		out = append(out, rootProcFindings(cages, o.RootScan)...)
	}
	// 5c. Sustained cage denials: warn, do not fail.
	if err == nil && o.Denials != nil {
		out = append(out, denialFindings(o)...)
	}
	// 5b. The chain directory is within its byte cap (cap + one batch of slack).
	if o.ChainDir != "" && dirExistsAt(o.ChainDir) {
		n := dirBytes(o.ChainDir)
		add("chain_size", n <= o.MaxChainBytes, "%.2f GiB (limit %.2f GiB): if this is over, pruning is failing (see the daemon log: \"chain pruning failed\")", float64(n)/(1<<30), float64(o.MaxChainBytes)/(1<<30))
	}

	// 6a. The event archive is not dropping events. On vps1 it dropped 100% of
	// bursts for 3 days (52 loss alarms) and nothing recorded why.
	if err == nil && o.ArchiveError != nil {
		msg, at, aerr := o.ArchiveError()
		switch {
		case aerr != nil:
			add("archive_write", false, "cannot read the archive's state: %v", aerr)
		case msg != "" && o.Now().Sub(at) <= o.ArchiveErrorWindow:
			add("archive_write", false, "events were dropped %s ago: %s", o.Now().Sub(at).Round(time.Second), msg)
		default:
			add("archive_write", true, "no recent write failure")
		}
	}

	// 6. The daemon reads the workload registry once, at start. A workload
	// enrolled (or removed) afterwards is not collected, learned or caged by the
	// running daemon; found on the test VM, where a new app showed "0 slices in
	// scope" with no message at all.
	if err == nil && o.LoadedWorkloads != nil && o.DiskWorkloads != nil {
		loaded, e1 := o.LoadedWorkloads()
		disk, e2 := o.DiskWorkloads()
		switch {
		case e1 != nil || e2 != nil:
			add("registry", false, "cannot compare the workload registry: daemon=%v disk=%v", e1, e2)
		default:
			if only := setDiff(disk, loaded); len(only) > 0 {
				add("registry", false, "registered on disk but not loaded by the running daemon: %s (restart xhelix to load them)", strings.Join(only, ", "))
			} else if only := setDiff(loaded, disk); len(only) > 0 {
				add("registry", false, "loaded by the running daemon but no longer registered: %s (restart xhelix)", strings.Join(only, ", "))
			} else {
				add("registry", true, "%d workload(s) loaded, in sync with the directory", len(loaded))
			}
		}
	}
	return out
}

func denialFindings(o healthOpts) []healthFinding {
	st, err := o.Denials()
	if err != nil {
		return []healthFinding{{Name: "cage_denials", OK: true, Warn: true, Detail: "cannot read the cage denial counters: " + err.Error()}}
	}
	var out []healthFinding
	names := make([]string, 0, len(st.Workloads))
	for n := range st.Workloads {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w := st.Workloads[n]
		if w.Denied >= cagedeny.ProbingDenied && !w.LastDenial.IsZero() && o.Now().Sub(w.LastDenial) <= o.DenialWindow {
			out = append(out, healthFinding{Name: "cage_denials_" + n, OK: true, Warn: true,
				Detail: fmt.Sprintf("%d connection attempts refused by the cage (%d destinations), last %s ago; the workload is probing or its policy is incomplete (see `xhelixctl cage status`)", w.Denied, w.Tuples, o.Now().Sub(w.LastDenial).Round(time.Second))})
		}
	}
	if len(out) == 0 {
		out = append(out, healthFinding{Name: "cage_denials", OK: true, Detail: "no sustained denials"})
	}
	return out
}

// setDiff returns the sorted members of a that are not in b.
func setDiff(a, b []string) []string {
	in := map[string]bool{}
	for _, s := range b {
		in[s] = true
	}
	var out []string
	for _, s := range a {
		if !in[s] {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func dirExistsAt(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func newHealthCmd() *cobra.Command {
	var sock, runDir, stateDir string
	o := healthOpts{StartGrace: 90 * time.Second, MaxHeartbeatAge: 60 * time.Second, MinFreeBytes: 2 << 30, MaxHotBytes: 3 << 30, MaxArchiveBytes: 1280 << 20}
	cmd := &cobra.Command{Use: "health", SilenceUsage: true, SilenceErrors: true,
		Short: "Liveness check: heartbeat, API, disk floor, store caps, cage state (exit 1 on any failure)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o.RunDir, o.StateDir, o.Now, o.FreeOf = runDir, stateDir, time.Now, freeBytesOf
			o.CageList = func() ([]cagearm.Status, error) {
				var list []cagearm.Status
				return list, cageCall(sock, "cage.status", nil, &list)
			}
			o.RootScan = func(w string) ([]cagearm.RootProc, error) { return scanSliceForRoot("/sys/fs/cgroup", "/proc", w) }
			o.DenialWindow = 10 * time.Minute
			o.Denials = func() (cagedeny.Status, error) {
				var st cagedeny.Status
				return st, cageCall(sock, "cage.denied", nil, &st)
			}
			o.ArchiveErrorWindow = 10 * time.Minute
			o.ArchiveError = func() (string, time.Time, error) {
				var st struct {
					LastError   string    `json:"last_error"`
					LastErrorAt time.Time `json:"last_error_at"`
				}
				err := cageCall(sock, "coldstore.stats", nil, &st)
				return st.LastError, st.LastErrorAt, err
			}
			o.LoadedWorkloads = func() ([]string, error) {
				var names []string
				return names, cageCall(sock, "cage.workloads", nil, &names)
			}
			o.DiskWorkloads = func() ([]string, error) {
				reg, err := cageworkload.Load(cageworkload.DefaultDir)
				if err != nil {
					return nil, err
				}
				var names []string
				for _, w := range reg.All() {
					names = append(names, w.Name)
				}
				return names, nil
			}
			var failed []string
			for _, f := range runHealthChecks(o) {
				state := "OK  "
				if f.Warn {
					state = "WARN"
				}
				if !f.OK {
					state = "FAIL"
					failed = append(failed, f.Name)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s: %s\n", state, san(f.Name), san(f.Detail))
			}
			if len(failed) > 0 {
				return fmt.Errorf("xhelix is unhealthy: %s", strings.Join(failed, ", "))
			}
			return nil
		}}
	cmd.Flags().StringVar(&sock, "sock", defaultSock, "daemon LocalAPI socket")
	cmd.Flags().StringVar(&runDir, "run-dir", "/run/xhelix", "daemon runtime directory (heartbeat file)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "/var/lib/xhelix", "daemon state directory")
	cmd.Flags().DurationVar(&o.MaxHeartbeatAge, "max-heartbeat-age", o.MaxHeartbeatAge, "fail if the heartbeat is older than this")
	cmd.Flags().Uint64Var(&o.MinFreeBytes, "min-free-bytes", o.MinFreeBytes, "fail if the state filesystem has less free space")
	cmd.Flags().Int64Var(&o.MaxHotBytes, "max-hot-bytes", o.MaxHotBytes, "fail if hot.db is larger")
	cmd.Flags().StringVar(&o.ChainDir, "chain-dir", "/var/lib/xhelix/chain", "tamper-evident chain directory (empty: skip the size check)")
	cmd.Flags().Int64Var(&o.MaxChainBytes, "max-chain-bytes", 1<<30+256<<20, "fail if the chain directory is larger (default: the 1 GiB cap plus slack)")
	cmd.Flags().Int64Var(&o.MaxArchiveBytes, "max-archive-bytes", o.MaxArchiveBytes, "fail if the event archive is larger")
	return cmd
}
