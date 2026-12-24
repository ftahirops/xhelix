//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf/link"
)

// hookOutcome is the final state of one optional hook.
type hookOutcome struct {
	State   string // "attached", "skipped" or "not_loaded"
	Reason  string
	Skipped bool // counts as a skipped program (coverage incomplete)
}

// planCgroupMoveHooks decides the two hooks that report a workload process
// moving a task to another cgroup.
//
// The kprobe on cgroup_attach_task is the PRIMARY: it runs before the move, so
// the mover's cage slice is still readable even when the mover is moving ITSELF
// out of it (a root workload process leaving its slice: the case that matters).
// But cgroup_attach_task is a static function: it can be inlined or carry a
// .isra/.constprop suffix, and then the kprobe cannot attach.
//
// The stable tracepoint cgroup:cgroup_attach_task is the FALLBACK, attached
// only when the kprobe could not be (never as well: both would report every
// move twice). It fires AFTER the move, so a process that moves itself out of
// its slice is already outside it when the hook looks and is NOT reported; moves
// of other tasks, of threads, and moves inside the slice still are. That is
// degraded coverage, so the kprobe is then counted as a skipped program (the
// sensor reports partial coverage) and the reason says what is lost.
//
// In scoped mode a failure of BOTH is a skipped program too. In host mode the
// hooks emit nothing, so no coverage is lost either way.
func planCgroupMoveHooks(scoped bool, attachKprobe, attachTracepoint func() error) (kp, tp hookOutcome) {
	kpErr := attachKprobe()
	if kpErr == nil {
		return hookOutcome{State: "attached"},
			hookOutcome{State: "not_loaded", Reason: "fallback only: the kprobe is attached (it sees the mover's slice before the move)"}
	}
	tpErr := attachTracepoint()
	if tpErr == nil {
		if !scoped {
			return hookOutcome{State: "not_loaded", Reason: "scoped-mode hook; kprobe unavailable: " + kpErr.Error()},
				hookOutcome{State: "attached", Reason: "fallback tracepoint"}
		}
		return hookOutcome{State: "skipped", Skipped: true,
				Reason: "kprobe unavailable (" + kpErr.Error() + "); the tracepoint fallback fires after the move, so a process moving ITSELF out of its slice is NOT reported"},
			hookOutcome{State: "attached", Reason: "degraded fallback: reports moves of other tasks, threads and moves inside the slice, not a process leaving its slice by itself"}
	}
	if !scoped {
		return hookOutcome{State: "not_loaded", Reason: "scoped-mode hook; kprobe unavailable: " + kpErr.Error()},
			hookOutcome{State: "not_loaded", Reason: "scoped-mode hook; tracepoint unavailable: " + tpErr.Error()}
	}
	return hookOutcome{State: "skipped", Skipped: true,
			Reason: "kprobe unavailable (" + kpErr.Error() + ") and so is the tracepoint (" + tpErr.Error() + "): workload cgroup moves are NOT reported"},
		hookOutcome{State: "skipped", Reason: "tracepoint unavailable: " + tpErr.Error()}
}

// attachCgroupMoveHooks attaches the cgroup-move hooks collected by the load
// loop (see planCgroupMoveHooks). Called once, after the loop.
func (b *linuxBackend) attachCgroupMoveHooks(hooks []deferredProg) {
	var tp, kp *deferredProg
	for i := range hooks {
		switch hooks[i].sec {
		case "tp/cgroup/cgroup_attach_task":
			tp = &hooks[i]
		case "kprobe/cgroup_attach_task":
			kp = &hooks[i]
		}
	}
	if tp == nil && kp == nil {
		return
	}
	attachKprobe := func() error {
		if kp == nil {
			return errors.New("program missing from the object")
		}
		if b.cfg.NoCgroupMoveKprobe {
			return errors.New("disabled by configuration")
		}
		l, err := link.Kprobe("cgroup_attach_task", kp.prog, nil)
		if err != nil {
			return err
		}
		b.links = append(b.links, l)
		return nil
	}
	attachTracepoint := func() error {
		if tp == nil {
			return errors.New("program missing from the object")
		}
		l, err := link.Tracepoint("cgroup", "cgroup_attach_task", tp.prog, nil)
		if err != nil {
			return err
		}
		b.links = append(b.links, l)
		return nil
	}
	kpOut, tpOut := planCgroupMoveHooks(b.cfg.ScopeSlices != nil, attachKprobe, attachTracepoint)
	record := func(d *deferredProg, o hookOutcome) {
		if d == nil {
			return
		}
		if o.State == "attached" {
			b.status.AttachedPrograms++
		}
		if o.Skipped {
			b.status.SkippedPrograms++
			fmt.Fprintf(os.Stderr, "ebpf: skip %s (%s): %s\n", d.name, d.sec, o.Reason)
		}
		b.recordProgramHealth(d.name, d.sec, o.State, o.Reason)
	}
	record(kp, kpOut)
	record(tp, tpOut)
}
