package main

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/coldstore"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
)

// Per-workload resource bounds (fair admission, per-workload archive budget,
// store-only novelty filter). All three need to know which workload an event
// belongs to; workloadKeyer is that one answer.

// workloadKeyer maps an event to its registered workload by the process's
// cgroup path. Results are cached per cgroup id (bounded). An event that
// cannot be attributed (no pid/cgroup, process already gone, not in a cage
// slice) maps to "".
type workloadKeyer struct {
	classifier *cgroupclass.Classifier
	resolve    func(cgroupPath string) (string, bool)

	mu    sync.Mutex
	cache map[uint64]string // cgroup id -> workload ("" = not a workload)
}

const workloadKeyerCacheCap = 8192

func (k *workloadKeyer) key(ev model.Event) string {
	if ev.CGroupID == 0 || ev.PID == 0 || k.classifier == nil {
		return ""
	}
	k.mu.Lock()
	name, ok := k.cache[ev.CGroupID]
	k.mu.Unlock()
	if ok {
		return name
	}
	info := k.classifier.ClassifyCgroup(ev.PID, ev.CGroupID)
	if info.RawPath == "" {
		return "" // process gone before its cgroup could be read: not cached
	}
	name, _ = k.resolve(info.RawPath)
	k.mu.Lock()
	if k.cache == nil || len(k.cache) >= workloadKeyerCacheCap {
		k.cache = make(map[uint64]string, 256)
	}
	k.cache[ev.CGroupID] = name
	k.mu.Unlock()
	return name
}

// workloadKeyFn is installed once the cgroup classifier exists; until then (and
// outside scoped mode) every event is unowned.
var workloadKeyFn atomic.Pointer[func(model.Event) string]

func currentWorkloadKey(ev model.Event) string {
	if f := workloadKeyFn.Load(); f != nil {
		return (*f)(ev)
	}
	return ""
}

// coldArchiveOwner is the coldstore.Options.Owner used in scoped mode.
func coldArchiveOwner(e *model.Event) string { return currentWorkloadKey(*e) }

// Daemon-wide handles read by the telemetry handler and the pipeline wiring.
var (
	fairQueueState   atomic.Pointer[pipeline.FairQueue]
	noveltyState     atomic.Pointer[pipeline.NoveltyFilter]
	pipelineStoreSkp pipeline.StoreFilter // set once before dispatch builds the pipeline
)

// installWorkloadKeyer wires the keyer to the classifier and the registry.
func installWorkloadKeyer(classifier *cgroupclass.Classifier, log *slog.Logger) {
	reg := cageWorkloadRegistry(log)
	k := &workloadKeyer{classifier: classifier, resolve: func(p string) (string, bool) {
		w, ok := reg.ResolveCgroup(p)
		return w.Name, ok
	}}
	fn := k.key
	workloadKeyFn.Store(&fn)
}

// startFairAdmission puts a FairQueue between the sensors' channel and
// dispatch and returns the channel dispatch must read. The caller runs
// run(ctx). Back-pressure is unchanged: nothing is dropped here.
func startFairAdmission() (dispatchIn <-chan model.Event, run func(ctx context.Context, in <-chan model.Event)) {
	fq := pipeline.NewFairQueue(pipeline.FairQueueConfig{Key: func(ev model.Event) string { return currentWorkloadKey(ev) }})
	out := make(chan model.Event, fq.OutCap())
	fairQueueState.Store(fq)
	return out, func(ctx context.Context, in <-chan model.Event) { fq.Run(ctx, in, out) }
}

// noveltyRefresh keeps the filter's allowed sets equal to the armed cages: a
// workload whose cage is armed and whose active policy verifies is loaded; any
// other workload is cleared (all its events stored).
func noveltyRefresh(ctx context.Context, f *pipeline.NoveltyFilter, a *cagearm.Armer, policies cagearm.PolicySource, log *slog.Logger) {
	step := func() {
		if a == nil {
			return
		}
		seen := map[string]bool{}
		for _, st := range a.StatusAll() {
			seen[st.Workload] = true
			if st.State != cagearm.StateArmed || st.Record == nil {
				f.Clear(st.Workload)
				continue
			}
			if f.Loaded(st.Workload) == st.Record.PolicyHash {
				continue
			}
			pol, err := policies.ActivePolicy(st.Record.Key, st.Record.SHA256)
			if err != nil || pol.Hash != st.Record.PolicyHash {
				f.Clear(st.Workload)
				if log != nil {
					log.Warn("novelty filter: armed policy could not be verified; storing every event of this workload", "workload", st.Workload, "err", err)
				}
				continue
			}
			if err := f.SetPolicy(st.Workload, pol); err != nil && log != nil {
				log.Warn("novelty filter: policy refused", "workload", st.Workload, "err", err)
			}
		}
	}
	step()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			step()
		}
	}
}

// addWorkloadAdmissionHealth adds the per-workload resource view to the
// telemetry.health reply.
func addWorkloadAdmissionHealth(out map[string]any, cold *coldstore.Store) {
	if fq := fairQueueState.Load(); fq != nil {
		out["workload_admission"] = fq.Stats()
	}
	if f := noveltyState.Load(); f != nil {
		out["novelty_filter"] = f.Stats()
	}
	if cold != nil {
		if owners := cold.Stats().Owners; len(owners) > 0 {
			out["archive_owners"] = owners
		}
	}
}
