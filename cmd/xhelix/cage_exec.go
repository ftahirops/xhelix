package main

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageexec"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/model"
)

// cageExecSensor tags exec-allow-list violations of a caged workload.
const cageExecSensor = "cage.exec"

// startCageExec enforces the exec_allow list of every ARMED workload whose
// ACTIVE policy verifies (cage.exec_mode: off | detect | enforce, default
// off). The allow-lists are re-read every 5s, so a policy update takes effect
// without a restart; a workload that is no longer armed is no longer judged.
// See pkg/cageexec for the failure modes (daemon death = fail open).
func startCageExec(ctx context.Context, mode string, a *cagearm.Armer, policies cagearm.PolicySource, events chan<- model.Event, host string, log *slog.Logger) {
	var m cageexec.Mode
	switch mode {
	case "", "off":
		return
	case "detect":
		m = cageexec.Detect
	case "enforce":
		m = cageexec.Enforce
	default:
		log.Error("cage.exec_mode must be off, detect or enforce: exec allow-list NOT enforced", "value", mode)
		return
	}
	if a == nil {
		return
	}
	eng := cageexec.New(m)
	run := &cageexec.Runner{Engine: eng, OnEvent: func(e cageexec.Event) {
		log.Warn("cage exec violation", "workload", e.Workload, "path", e.Path, "reason", e.Reason, "denied", e.Denied, "pid", e.PID)
		ev := model.NewEvent(cageExecSensor, model.SeverityWarn)
		ev.Host, ev.Comm = host, e.Workload
		t := ev.Tags
		t["kind"], t["src_workload"], t["cage_workload"] = "cage_exec_violation", e.Workload, e.Workload
		t["exec_path"], t["exec_sha256"], t["reason"] = e.Path, e.SHA256, e.Reason
		t["denied"], t["pid"] = strconv.FormatBool(e.Denied), strconv.Itoa(int(e.PID))
		select {
		case events <- ev:
		default: // never block the kernel permission loop on the pipeline
		}
	}}
	// Load the allow-lists BEFORE the first permission event is served.
	cageExecRefresh(eng, a, policies, log)
	if err := run.Start(ctx); err != nil {
		log.Error("cage exec allow-list NOT enforced: fanotify could not start", "err", err)
		return
	}
	if n := run.UnmarkedFilesystems(); n > 0 {
		log.Warn("cage exec allow-list: some filesystems could not be marked; execs from them are not guarded", "filesystems", n)
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				cageExecRefresh(eng, a, policies, log)
			}
		}
	}()
	log.Info("cage exec allow-list active", "mode", mode)
}

func cageExecRefresh(eng *cageexec.Engine, a *cagearm.Armer, policies cagearm.PolicySource, log *slog.Logger) {
	for _, st := range a.StatusAll() {
		if st.State != cagearm.StateArmed || st.Record == nil {
			eng.Clear(st.Workload)
			continue
		}
		pol, err := policies.ActivePolicy(st.Record.Key, st.Record.SHA256)
		if err != nil || pol.Hash != st.Record.PolicyHash {
			// An unverifiable policy must not widen the list; replacing it by an
			// empty one would stop the whole workload. Keep the last good list.
			log.Warn("cage exec: armed policy could not be verified; keeping the previous allow-list", "workload", st.Workload, "err", err)
			continue
		}
		entries := make([]cageexec.Entry, 0, len(pol.Exec))
		for _, x := range pol.Exec {
			entries = append(entries, cageexec.Entry{Path: x.Path, SHA256: x.SHA256})
		}
		eng.Set(st.Workload, cageworkload.SlicePath(st.Workload), entries)
	}
}
