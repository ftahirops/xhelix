package recorder

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Chain is one accumulated workflow instance: all deduped edges seen for a
// single (app_id, chain_id, authenticated scope), with timing.
type Chain struct {
	ScopeJSON string
	AppID     string
	ChainID   string
	RootType  string
	Phase     string
	Edges     []Edge
	FirstSeen time.Time
	LastSeen  time.Time
}

type chainState struct {
	c        Chain
	runtime  bool
	complete bool
	bytes    int
	keys     map[string]struct{} // edgeID set, for dedup within the chain
}

// Accumulator folds learnable events into per-(app_id,chain_id,scope) chains and
// flushes legacy chains after an idle gap. Runtime chains require an explicit
// authenticated begin and clean end; idle expiry discards incomplete evidence. Safe for concurrent Observe/Flush (the
// pipeline hook calls Observe on the dispatch goroutine; a ticker calls
// FlushIdle on another).
type Accumulator struct {
	idle    time.Duration
	bytes   int
	dropped uint64
	mu      sync.Mutex
	m       map[string]*chainState // app/chain plus a digest of authenticated scope
}

func NewAccumulator(idle time.Duration) *Accumulator {
	return &Accumulator{idle: idle, m: make(map[string]*chainState)}
}

// Discard retracts earlier edges when a workflow is later excluded. The
// authenticated runtime receiver keeps the exclusion sticky until execution end.
func (a *Accumulator) Discard(app, chain string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, st := range a.m {
		if st.c.AppID == app && st.c.ChainID == chain {
			a.remove(key)
		}
	}
}

func (a *Accumulator) Observe(e model.Event) {
	chainID := e.Tags["chain_id"]
	if chainID == "" {
		return
	}
	edge, ok := EdgeFromEvent(e)
	runtime := e.Execution != nil && e.Execution.Authenticated && e.Workload != nil && e.Workload.Authenticated
	if !ok && !runtime {
		return
	}
	app := recordingApp(e)
	if app == "" {
		return
	}
	scope := scopeFromEvent(e)
	key := app + "\x00" + chainID
	if scope != "" {
		sum := sha256.Sum256([]byte(scope))
		key += "\x00scope:" + hex.EncodeToString(sum[:])
	}
	id := edgeID(edge)

	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.m[key]
	if runtime {
		// Only an independently received begin opens an execution. An idle
		// eviction, exclusion or capacity loss cannot be repaired by a later
		// operation/end, even if it carries a valid execution key.
		switch e.Execution.Stage {
		case "begin":
			if st != nil {
				a.remove(key)
				return
			}
		case "operation", "end":
			if st == nil || !st.runtime || st.complete {
				return
			}
		default:
			return
		}
	} else if st != nil && st.runtime {
		return
	}
	if st == nil {
		cost := len(scope) + len(key) + len(app) + len(chainID) + len(e.Tags["root_type"]) + len(e.Tags["phase"]) + 512
		if len(a.m) >= 4096 || a.bytes+cost > 16<<20 {
			a.dropped++
			return
		}
		rootType, phase := e.Tags["root_type"], e.Tags["phase"]
		if assessment := model.AssessAttribution(e); assessment.Learnable && assessment.Confidence == "process_bound" {
			rootType, phase = "process", ""
		}
		st = &chainState{
			c: Chain{
				ScopeJSON: scope,
				AppID:     app, ChainID: chainID,
				RootType: rootType, Phase: phase,
				FirstSeen: e.Time, LastSeen: e.Time,
			},
			bytes:   cost,
			runtime: runtime,
			keys:    make(map[string]struct{}),
		}
		a.m[key] = st
		a.bytes += cost
	}
	if runtime && e.Execution.Stage == "end" {
		st.complete = true
	}
	if ok {
		if _, dup := st.keys[id]; !dup {
			// Bound both cardinality and retained variable-length edge detail.
			cost := len(id) + len(edge.Key) + len(edge.Raw) + 128
			if len(st.keys) >= 256 || len(edge.Key)+len(edge.Raw) > 8192 || a.bytes+cost > 16<<20 {
				a.dropped++
				a.remove(key)
				return
			}
			st.bytes += cost
			a.bytes += cost
			st.keys[id] = struct{}{}
			st.c.Edges = append(st.c.Edges, edge)
		}
	}
	if e.Time.After(st.c.LastSeen) {
		st.c.LastSeen = e.Time
	}
}

func (a *Accumulator) FlushIdle(now time.Time) []Chain {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Chain
	for k, st := range a.m {
		if st.runtime {
			if st.complete {
				if len(st.c.Edges) > 0 {
					out = append(out, st.c)
				}
				a.remove(k)
			} else if now.Sub(st.c.LastSeen) >= 10*time.Minute {
				a.dropped++
				// Missing completion is loss, never clean evidence. Later
				// operations cannot recreate this execution without a begin.
				a.remove(k)
			}
			continue
		}
		if now.Sub(st.c.LastSeen) >= a.idle {
			out = append(out, st.c)
			a.remove(k)
		}
	}
	return out
}

func (a *Accumulator) FlushAll() []Chain {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Chain, 0, len(a.m))
	for k, st := range a.m {
		if st.runtime && !st.complete {
			a.dropped++
		}
		if !st.runtime || st.complete {
			if len(st.c.Edges) > 0 {
				out = append(out, st.c)
			}
		}
		a.remove(k)
	}
	return out
}

// Stats reports bounded retention and known discarded/incomplete evidence.
// Bytes estimates retained payload and bookkeeping, not Go heap overhead.
type AccumulatorStats struct {
	Active  int    `json:"active"`
	Bytes   int    `json:"estimated_bytes"`
	Dropped uint64 `json:"dropped"`
}

func (a *Accumulator) Stats() AccumulatorStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return AccumulatorStats{Active: len(a.m), Bytes: a.bytes, Dropped: a.dropped}
}

// remove requires a.mu.
func (a *Accumulator) remove(key string) {
	if st := a.m[key]; st != nil {
		a.bytes -= st.bytes
		delete(a.m, key)
	}
}
