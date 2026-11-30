// Package chainkey derives the INCIDENT KEY an event is scored under (roadmap
// P2b-H). It is pure: it reads an already-stamped model.Event and decides which
// causal chain (if any) the event belongs to, so that scoring consumers
// (lineagescore, incidentgraph, takeover, correlator) stop bucketing by
// pid/cgroup/anchor.
//
// EVIDENCE ONLY. Nothing here blocks, kills or responds.
//
// # Precedence (first match wins)
//
//  1. DROPPED LINK. The event belongs to a generation that EXEC'd or
//     MMAP-EXEC'd a file the kernel saw a tracked process write (P2b-G).
//     Key = the WRITER's chain (hop >= 2: the ORIGIN dropper's chain when the
//     pipeline names it). Requires dropped_resolution=full (the kernel-reported
//     writer generation matched the userspace snapshot), a non-empty
//     dropped_by_chain_id, dropped_op in {exec_open, mmap_exec} and a writer
//     that is not a verified benign package manager/compiler. A READ-open
//     taint (an interpreter/worker that merely read a tracked file),
//     generation_only / chmod_only hits and benign writers are TAGS ONLY: they
//     never link (a wrong link is worse than a missing one). Further bounds:
//     - a registered request WORKER (dropped_worker) is never re-keyed: it
//     serves many requests/users and a read-hit must not capture them all;
//     - an event that has a PRECISE own chain (request/session/job) keeps it;
//     the writer chain rides as LinkedFrom (a side reference, key kind
//     unchanged). The one exception is the EXEC/HIT EVENT ITSELF
//     (dropped_link_event), which is the link;
//     - descendants that inherited the taint (dropped_inherited) are re-keyed
//     only when their own key would be unrooted or root_coarse, and are
//     labelled dropped_inherited.
//     RESIDUAL RISK (by design): a victim that execs an attacker-planted file
//     is attributed, at the exec event and for its unrooted descendants, to the
//     PLANTER's chain; the victim's own later effects stay under its own
//     precise chain when it has one.
//  2. OWN CHAIN. chain_id stamped by the workflow-chain stage (it is a hash of
//     the causal root and the request/job id; root 0 yields NO chain_id). The
//     chain is graded: request (a per-request root, incl. request_tail:
//     post-response effects stay with their request), job, session
//     (ssh/sudo/pam), or root_coarse (a unit / container / local root with no
//     request, job or session granularity: every process of that root shares
//     it, so it is labelled coarse and never presented as a precise chain).
//  3. FALLBACKS (incl. fallback_sensor for identity-less alerts), never merged into a chain (distinct key namespaces) and never
//     merged across generations/cgroups: fallback_tree (caller-supplied
//     topmost-ancestor generation hint, only lineagescore uses it, to keep
//     scoring a process tree that has no root), fallback_pid (kernel-observed
//     process generation: pid + start time + pid namespace + boot), fallback_cgroup
//     (cgroup id; events with no usable process identity), then none.
//
// # Safety rules
//
//   - Key material is ONLY the stamped chain_id (a hash), the process
//     generation or the cgroup id. Route, host, XFF, comm, path and every other
//     attacker-influenced string are never part of a key.
//   - ingress_ip NEVER merges two chains into one key (shared NAT / CDN edge).
//     It is only a CAMPAIGN key (see Campaign), a separate and stricter level.
//   - phase does not change the key: request_tail has the request's chain_id.
//   - Dropped tags are scrubbed from raw events at the top of the pipeline and
//     re-stamped from engine state, so they cannot be forged by a sensor.
package chainkey

import (
	"strconv"
	"strings"

	"github.com/xhelix/xhelix/pkg/model"
)

// Kind labels how an event was keyed.
type Kind string

const (
	KindDroppedChain       Kind = "dropped_chain"        // linked to the writer's request/session/job chain
	KindDroppedChainCoarse Kind = "dropped_chain_coarse" // linked to the writer's chain, which is only a unit-level root
	KindDroppedInherited   Kind = "dropped_inherited"    // a DESCENDANT of the executor, unrooted, linked through the inherited taint
	KindRequest            Kind = "request"
	KindJob                Kind = "job"
	KindSession            Kind = "session"
	KindRootCoarse         Kind = "root_coarse"
	KindFallbackTree       Kind = "fallback_tree"
	KindFallbackPID        Kind = "fallback_pid"
	KindFallbackCgroup     Kind = "fallback_cgroup"
	KindFallbackSensor     Kind = "fallback_sensor" // no process/cgroup identity: bounded per-sensor bucket
	KindNone               Kind = "none"
)

// Rooted reports whether the kind is a causal-chain kind (not a fallback).
func (k Kind) Rooted() bool {
	switch k {
	case KindDroppedChain, KindDroppedChainCoarse, KindDroppedInherited, KindRequest, KindJob, KindSession, KindRootCoarse:
		return true
	}
	return false
}

// Precise reports a chain kind that separates requests/sessions/jobs (not a
// unit-wide root).
func (k Kind) Precise() bool {
	switch k {
	case KindDroppedChain, KindDroppedInherited, KindRequest, KindJob, KindSession:
		return true
	}
	return false
}

// Result is the key decision for one event.
type Result struct {
	Key  string // "" only when Kind == KindNone
	Kind Kind
	// ChainID is the chain the key names ("" for fallbacks).
	ChainID string
	// OwnChainID is the chain_id the event itself carried.
	OwnChainID string
	// Linked is true when the key came from a dropped-file link.
	Linked bool
	// Merged is true when the dropped link put the event in a DIFFERENT chain
	// than its own (the link actually joined two chains).
	Merged bool
	// Inherited is true when the link came through an inherited taint.
	Inherited bool
	// LinkedFrom is the WRITER's chain when a dropped fact connects this event
	// to another chain but the event kept its own (precise) key. Read-only
	// side reference; never a key.
	LinkedFrom string
}

// Tag names read (all stamped by the pipeline from kernel-derived state).
const (
	tagChainID      = "chain_id"
	tagRootType     = "root_type"
	tagPhase        = "phase"
	tagRequestID    = "request_id"
	tagJobID        = "job_id"
	tagDropBy       = "dropped_by_chain_id"
	tagDropOrigin   = "dropped_origin_chain_id"
	tagDropRes      = "dropped_resolution"
	tagDropBenign   = "dropped_benign_writer"
	tagDropHop      = "dropped_hop"
	tagDropReq      = "dropped_by_request_id"
	tagDropOrigReq  = "dropped_origin_request_id"
	tagDropRootType = "dropped_by_root_type"
	tagDropOp       = "dropped_op"
	tagDropInherit  = "dropped_inherited"
	tagDropWorker   = "dropped_worker"
	tagDropLinkEv   = "dropped_link_event"
)

// Rooted returns the chain key for ev, or ok=false when the event has no
// causal chain (consumers then apply their own labelled fallback).
func Rooted(ev *model.Event) (Result, bool) {
	r := rooted(ev.Tags)
	return r, r.Kind != KindNone
}

func rooted(tags map[string]string) Result {
	var res Result
	if tags == nil {
		res.Kind = KindNone
		return res
	}
	own := tags[tagChainID]
	res.OwnChainID = own

	ownKind := KindNone
	if validChain(own) {
		ownKind = gradeOwn(tags)
	}

	// 1. dropped link (candidate)
	if tags[tagDropRes] == "full" && tags[tagDropBenign] != "true" {
		chain, req, rt := tags[tagDropBy], tags[tagDropReq], tags[tagDropRootType]
		if hop, _ := strconv.Atoi(tags[tagDropHop]); hop >= 2 && tags[tagDropOrigin] != "" {
			chain, req, rt = tags[tagDropOrigin], tags[tagDropOrigReq], ""
		}
		if validChain(chain) {
			precise := req != "" || rt == "ssh" || rt == "sudo" || rt == "pam" || rt == "cron"
			inherited := tags[tagDropInherit] == "true"
			linkEvent := tags[tagDropLinkEv] == "true" && !inherited
			switch {
			case !linkingOp(tags[tagDropOp]):
				// a read-open / unknown op never re-keys
			case tags[tagDropWorker] == "true":
				// a request worker is never re-keyed: side reference only
			case ownKind.Precise() && !linkEvent && chain != own:
				// a precise own chain WINS; the writer chain is a side reference
				// (when the link names the SAME chain the key is identical, so the
				// link is kept and labelled as before)
			default:
				res.Key = "c:" + chain
				res.ChainID = chain
				res.Linked = true
				res.Merged = own != chain
				res.Inherited = inherited
				switch {
				case inherited && precise:
					res.Kind = KindDroppedInherited
				case precise:
					res.Kind = KindDroppedChain
				default:
					res.Kind = KindDroppedChainCoarse
				}
				return res
			}
			if chain != own {
				res.LinkedFrom = chain
			}
		}
	}

	// 2. own chain
	if ownKind != KindNone {
		res.Key = "c:" + own
		res.ChainID = own
		res.Kind = ownKind
		return res
	}
	res.Kind = KindNone
	return res
}

// linkingOp: only an exec / mmap-exec of the written file links. A read-open is
// the interpreter or worker merely reading a file and never re-keys it.
func linkingOp(op string) bool { return op == "exec_open" || op == "mmap_exec" }

func gradeOwn(tags map[string]string) Kind {
	rt := tags[tagRootType]
	switch rt {
	case "ssh", "sudo", "pam":
		return KindSession
	}
	phase := tags[tagPhase]
	if tags[tagRequestID] != "" && (phase == "request" || phase == "request_tail" || rt == "runtime_request") {
		return KindRequest
	}
	// A job needs a real job id: a cron/unit root without one hashes root_id
	// only, so all its jobs would share one chain (labelled coarse, honestly).
	if tags[tagJobID] != "" {
		return KindJob
	}
	return KindRootCoarse
}

// validChain: a chain id is a short lowercase-hex hash; anything else (empty,
// overlong, odd characters) is refused rather than used as key material.
func validChain(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Opts carries optional caller hints.
type Opts struct {
	// Tree is a generation-qualified identity of the topmost known ancestor
	// ("pid.startns"), supplied only by consumers that already walk the process
	// tree for unrooted events. Empty = unavailable.
	Tree string
}

// Of returns the full incident key: the rooted key when one exists, else a
// LABELLED fallback key. A fallback key is in a different namespace from every
// chain key, so a fallback event can never join a rooted incident.
func Of(ev *model.Event, o Opts) Result {
	if r, ok := Rooted(ev); ok {
		return r
	}
	res := Result{Kind: KindNone, OwnChainID: ""}
	if o.Tree != "" && ev.CGroupID != 0 {
		res.Key = "t:" + strconv.FormatUint(ev.CGroupID, 10) + ":" + o.Tree
		res.Kind = KindFallbackTree
		return res
	}
	if g := PIDGeneration(ev); g != "" {
		res.Key = "g:" + g
		res.Kind = KindFallbackPID
		return res
	}
	if ev.CGroupID != 0 {
		res.Key = "cg:" + strconv.FormatUint(ev.CGroupID, 10)
		res.Kind = KindFallbackCgroup
		return res
	}
	// No process, no cgroup (FIM, netids, log-based sensors, tamper, decoy):
	// one bounded PER-SENSOR bucket. The sensor name is stamped by the daemon's
	// own sensor code, then filtered to a short token; never a chain key.
	if sn := SensorToken(ev.Sensor); sn != "" {
		res.Key = "s:" + sn
		res.Kind = KindFallbackSensor
	}
	return res
}

// SensorToken reduces a sensor name to a short [a-z0-9._-] token ("" if none).
func SensorToken(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b = append(b, c+32)
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			b = append(b, c)
		}
	}
	return string(b)
}

// PIDGeneration returns a pid-reuse-safe process generation string from the
// kernel-observed identity, or "" when it is not trustworthy.
func PIDGeneration(ev *model.Event) string {
	k := ev.KernelIdentity
	if ev.PID == 0 || k == nil || !k.Observed || k.BootID == "" || len(k.BootID) > 64 ||
		strings.ContainsRune(k.BootID, '\x00') || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS {
		return ""
	}
	return strconv.FormatUint(uint64(ev.PID), 10) + "." + strconv.FormatUint(k.StartBootNS, 10) +
		"." + strconv.FormatUint(k.PIDNamespaceID, 10) + "." + k.BootID
}

// Campaign returns the CAMPAIGN key for an event: a coarser, separate level
// built only from facts the pipeline derived from kernel records. Attacker
// controlled headers (XFF, Host) are never used. ok=false when there is none.
// A campaign key NEVER becomes an incident key. At most one key is returned,
// the MOST SPECIFIC available (a wrong merge is worse than a split):
//
//   - "orig:<chain>": the executor of a file written by a tracked chain
//     (dropped_op exec/mmap-exec, dropped_resolution=full, writer not benign):
//     all executors of one writer (hop 1) / one ORIGIN dropper (hop >= 2) form
//     a campaign with NO IP. Kernel-verified writer snapshot, no NAT risk.
//   - "ses:<ip>:<loginuid>.<sessionid>": an ssh/sudo/pam session: the origin
//     IP minted by the root emitter paired with the kernel audit login session,
//     so two logins (even from one IP) are never merged.
//   - "ip:<ip>": the INGRESS IP of the request connection (the P2b-F join:
//     kernel accept + FastCGI payload hash + socket pair + web-server writer;
//     ingress_conn_level must be "true"), or the writer's ingress IP for a
//     dropped-file link. IP campaigns carry NAT/office/CDN false-merge risk, so
//     the scorer requires a heavier member signal for them.
func Campaign(ev *model.Event) (key string, ok bool) {
	t := ev.Tags
	if t == nil {
		return "", false
	}
	full := t[tagDropRes] == "full" && t[tagDropBenign] != "true"
	if full && linkingOp(t[tagDropOp]) && tags2workerOK(t) {
		chain := t[tagDropBy]
		if hop, _ := strconv.Atoi(t[tagDropHop]); hop >= 2 && t[tagDropOrigin] != "" {
			chain = t[tagDropOrigin]
		}
		if validChain(chain) {
			return "orig:" + chain, true
		}
	}
	switch t[tagRootType] {
	case "ssh", "sudo", "pam":
		if ip := cleanIP(t["session_origin_ip"]); ip != "" {
			if id := cleanToken(t["session_audit_id"], 24); id != "" {
				return "ses:" + ip + ":" + id, true
			}
		}
	}
	if t["ingress_conn_level"] == "true" {
		if ip := cleanIP(t["ingress_ip"]); ip != "" {
			return "ip:" + ip, true
		}
	}
	if full && linkingOp(t[tagDropOp]) && tags2workerOK(t) {
		if ip := cleanIP(t["dropped_by_ingress_ip"]); ip != "" {
			return "ip:" + ip, true
		}
	}
	return "", false
}

// tags2workerOK: a registered request worker's read/exec taint never forms an
// orig campaign (it serves many requests).
func tags2workerOK(t map[string]string) bool { return t[tagDropWorker] != "true" }

func cleanToken(s string, max int) string {
	if s == "" || len(s) > max {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '_' || c == '-') {
			return ""
		}
	}
	return s
}

func cleanIP(s string) string {
	if s == "" || len(s) > 45 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':') {
			return ""
		}
	}
	return s
}
