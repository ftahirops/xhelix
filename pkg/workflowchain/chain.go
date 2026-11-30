// Package workflowchain stamps every observed event with a unified
// workflow-chain identity so downstream consumers (Recorder, Synthesizer,
// BRP) can group events by which workflow produced them and decide whether
// that workflow may become "normal." It is pure computation: no I/O, no
// goroutines, no enforcement. SP-2, build-order item 3.
package workflowchain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"strconv"

	"github.com/xhelix/xhelix/pkg/lineage"
)

// Inputs carries everything Compute needs, gathered by the caller from data
// already on the event at the stamp point. Keeping this a plain struct makes
// the engine fully unit-testable without a live pipeline.
type Inputs struct {
	RuntimeKey             string
	CausalChainID          string
	RuntimeKind            string
	RuntimeLearningAllowed bool
	RequestVerified        bool              // independently verified request binding, not mere ID presence
	Ambiguous              bool              // multiple possible causal roots; never learn
	AppID                  string            // ev.Tags["app_id"]; "" when unattributed
	RootID                 lineage.LineageID // proctree.SourceOf(pid); 0 when no root
	RootType               lineage.RootType  // lineage.Store.Get(RootID).Type
	RequestID              string            // ev.Tags["request_id"]; "" server-side until L7 emitter
	JobID                  string            // ev.Tags["job_id"]; "" unless a queue/cron root stamped it
	AdminShell             bool              // interactive ssh/sudo/pam root → admin noise, never learnable
	RedZone                bool              // event hit a red-zone signal
	RequestTail            bool              // the request this root was minted for has ended (response sent / next request opened): phase=request_tail
	RecordWindowOpen       bool              // operator-asserted clean record window (NOT self-certified)
	// RequestChain: the root is a per-request root (P2b-E): the request is
	// attacker-controlled input, so its effects are NOT learnable unless
	// LearnRequestChains is set (workflow_chain.learn_request_chains, default
	// false; unsafe until the owner-review phase).
	RequestChain       bool
	LearnRequestChains bool
	// ChainSuspect: the event itself is warn-or-higher (checked only when
	// LearnRequestChains is true; per event, not retroactive over the chain).
	ChainSuspect bool
}

// Result is the stamp. Apply writes it onto an event's Tags.
type Result struct {
	ChainID   string
	RootID    string
	RootType  string
	RequestID string
	JobID     string
	Phase     string
	Learnable bool
	Fidelity  string
}

// Compute derives the chain stamp. Deterministic for identical inputs.
func Compute(in Inputs) Result {

	if in.RuntimeKey != "" && (in.RuntimeKind == "request" || in.RuntimeKind == "job") {
		h := sha256.Sum256(append([]byte("xhelix.workflow.runtime.v1\x00"), []byte(in.RuntimeKey)...))
		chain := hex.EncodeToString(h[:])
		if in.CausalChainID != "" {
			chain = in.CausalChainID
		}
		phase := "request"
		if in.RuntimeKind == "job" {
			phase = "job"
		}
		return Result{ChainID: chain, RootID: "runtime:" + in.RuntimeKey, RootType: "runtime_" + in.RuntimeKind, RequestID: in.RequestID, JobID: in.JobID, Phase: phase, Fidelity: "adapter_reported", Learnable: in.AppID != "" && in.RuntimeLearningAllowed && in.RecordWindowOpen && !in.RedZone && !in.AdminShell && !in.Ambiguous}
	}
	if in.RequestTail && in.RootID != 0 && in.RequestID != "" {
		return Result{
			ChainID:   chainID(in.RootID, in.RequestID),
			RootID:    strconv.FormatUint(uint64(in.RootID), 10),
			RootType:  in.RootType.String(),
			RequestID: in.RequestID,
			Phase:     "request_tail",
			Learnable: false, // post-response activity is never a normal request workflow
			Fidelity:  fidelity(in.RequestID, in.RequestVerified),
		}
	}
	reqOrJob := in.RequestID
	if reqOrJob == "" {
		reqOrJob = in.JobID
	}
	learnable := in.AppID != "" && in.RootID != 0 && !in.RedZone && !in.AdminShell && !in.Ambiguous && in.RecordWindowOpen
	if in.RequestChain && !(in.LearnRequestChains && !in.ChainSuspect) {
		// Request-root effects are attacker-influenced: never learnable by default.
		learnable = false
	}
	return Result{
		ChainID:   chainID(in.RootID, reqOrJob),
		RootID:    strconv.FormatUint(uint64(in.RootID), 10),
		RootType:  in.RootType.String(),
		RequestID: in.RequestID,
		JobID:     in.JobID,
		Phase:     phase(in.RootType, in.RequestID != "", in.JobID != ""),
		Learnable: learnable,
		Fidelity:  fidelity(in.RequestID, in.RequestVerified),
	}
}

// chainID (Decision A2): hash(root_id [+ "|" + reqOrJob]). With a request/job
// id it separates per-request workflows within one worker; without one it
// degrades to lineage granularity (one chain per root). FNV-64a is stable,
// fast, and dependency-free — this is an identity tag, not a security hash.
//
// Root 0 ("no causal root") yields "" — NO chain. Hashing it would give every
// unrooted event on the host one shared constant chain, and with only a
// request id it would group colliding ids (e.g. nginx's per-worker counter)
// across unrelated workers. Unrooted events are left ungrouped on purpose.
func chainID(rootID lineage.LineageID, reqOrJob string) string {
	if rootID == 0 {
		return ""
	}
	h := fnv.New64a()
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(rootID))
	_, _ = h.Write(b[:])
	if reqOrJob != "" {
		_, _ = h.Write([]byte{'|'})
		_, _ = h.Write([]byte(reqOrJob))
	}
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], h.Sum64())
	return hex.EncodeToString(out[:])
}

// phase maps a root type (plus presence of request/job ids) to a workflow phase.
func phase(rt lineage.RootType, hasReq, hasJob bool) string {
	switch rt {
	case lineage.RootWeb:
		return "request"
	case lineage.RootCron:
		return "job"
	case lineage.RootSystemd, lineage.RootContainer:
		return "startup"
	case lineage.RootSSH, lineage.RootSudo, lineage.RootPAM:
		return "admin"
	}
	if hasReq {
		return "request"
	}
	if hasJob {
		return "job"
	}
	return "background"
}

// fidelity is "precise" only when an L7 request id backs the event; otherwise
// "coarse." Never claims precision the kernel cannot supply (scope-lock §6).
func fidelity(requestID string, verified bool) string {
	if requestID != "" && verified {
		return "precise"
	}
	return "coarse"
}

// Apply writes the stamp onto tags. No-op when tags is nil — the caller owns
// map initialization (the pipeline always inits ev.Tags before stamping).
// Never writes app_id: AppIdent is the sole owner of that tag.
func (r Result) Apply(tags map[string]string) {
	if tags == nil {
		return
	}
	if r.ChainID != "" {
		tags["chain_id"] = r.ChainID
	} else {
		delete(tags, "chain_id") // unrooted: never group, never inherit a stale value
	}
	tags["root_id"] = r.RootID
	tags["root_type"] = r.RootType
	tags["phase"] = r.Phase
	tags["fidelity"] = r.Fidelity
	if r.Learnable {
		tags["learnable"] = "true"
	} else {
		tags["learnable"] = "false"
	}
	if r.RequestID != "" {
		tags["request_id"] = r.RequestID
	}
	if r.JobID != "" {
		tags["job_id"] = r.JobID
	}
}
