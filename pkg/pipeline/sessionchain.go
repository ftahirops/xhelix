package pipeline

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/hotgraph"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/sessionchain"
	"github.com/xhelix/xhelix/pkg/source"
)

// Session chains (roadmap P2b-D). See pkg/sessionchain for the join rules.

// observeAuditSession feeds one exec/fork record that carries a valid kernel
// audit session to the binder and attaches the bound ssh root to the process.
// It must run after ProcTree.OnSpawn for this event so the node exists.
func (p *Pipeline) observeAuditSession(ev *model.Event) {
	if p.SessionBinder == nil || p.ProcTree == nil || ev.Tags["process_tree_admission"] == "rejected" {
		return
	}
	login, sid, ok := ev.KernelIdentity.AuditSession()
	if !ok {
		return
	}
	id, idOK := processIdentity(*ev)
	if !idOK || ev.CGroupID == 0 {
		return
	}
	var ancestors []uint32
	for _, a := range p.ProcTree.ProvenAncestors(id, ev.CGroupID, 16) {
		ancestors = append(ancestors, a.PID)
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	isExec := ev.Sensor != "ebpf.fork"
	v := p.SessionBinder.ObserveProcess(sessionchain.Key{LoginUID: login, SessionID: sid},
		sessionchain.Proc{Identity: id, CGroupID: ev.CGroupID}, ancestors, isExec)
	ev.Tags["audit_loginuid"] = strconv.FormatUint(uint64(login), 10)
	ev.Tags["audit_sessionid"] = strconv.FormatUint(uint64(sid), 10)
	if v.ForgerySuspected {
		p.emitLoginForgery(*ev, "two distinct sshd Accepted lines claim one audit session")
	}
	switch v.State {
	case sessionchain.StateBound:
		ev.Tags["session_state"] = "bound"
		// Time since the binder first saw this login session. A re-attached
		// tmux/screen keeps the ORIGINAL login's root: the age is the operator's
		// cue that the root is old (see the threat model, section 8.5).
		ev.Tags["session_age_s"] = strconv.FormatInt(int64(v.Age/time.Second), 10)
		p.attachSessionRoot(id, ev.CGroupID, v.Root)
		for _, r := range v.Retro {
			if r.Identity != id {
				p.attachSessionRoot(r.Identity, 0, v.Root) // generation-checked; cgroup may have moved
			}
		}
	case sessionchain.StatePending:
		ev.Tags["session_state"] = "pending"
	case sessionchain.StateRefused:
		ev.Tags["session_state"] = "refused:" + string(v.Reason)
	default:
		ev.Tags["session_state"] = "unbound"
	}
}

func (p *Pipeline) attachSessionRoot(id proctree.ProcessIdentity, cgroupID uint64, root lineage.LineageID) {
	res := p.ProcTree.AttachSessionRoot(id, cgroupID, root, p.launcherRootReplaceable)
	switch res {
	case proctree.SessionAttachConflict:
		p.SessionBinder.NoteAttach(true, false)
	case proctree.SessionAttachReplaced:
		p.SessionBinder.NoteAttach(false, true)
	}
	switch res {
	case proctree.SessionAttachSet, proctree.SessionAttachAlready, proctree.SessionAttachReplaced:
		p.stampHotLineage(id.PID, root)
	}
}

// stampHotLineage gives the hot causal graph node of pid the session root.
// populateHotGraph runs BEFORE the session is bound (the binder needs the
// proctree node that OnSpawn creates), and a retro-attached process was graphed
// before its login line arrived, so without this the hot node keeps lineage 0
// and ByLineage / ByOriginIP never find the session. Only a node that already
// exists in the hot graph is touched (best effort; a process that exited or was
// never graphed is skipped). Hot-store rows ALREADY WRITTEN for earlier events
// of the session are not restamped: they keep the lineage they were stored with.
func (p *Pipeline) stampHotLineage(pid uint32, root lineage.LineageID) {
	if p.HotGraph == nil || p.ProcKeys == nil || pid == 0 || root == 0 {
		return
	}
	pk, err := p.ProcKeys.Resolve(pid)
	if err != nil {
		return
	}
	if _, ok := p.HotGraph.Get(pk); !ok {
		return
	}
	p.HotGraph.Insert(hotgraph.ProcessNode{Key: pk, LineageID: root})
}

// launcherRootReplaceable reports whether an already-held root is only the
// root a login inherited from the sshd SERVICE that launched it (a systemd
// root for ssh.service / sshd.service / ssh@... ), which the session's own ssh
// root may replace. Any other existing root (web, container, cron, another
// session) is a conflict and is left untouched.
func (p *Pipeline) launcherRootReplaceable(cur lineage.LineageID) bool {
	if p.Origins == nil {
		return false
	}
	o, ok := p.Origins.Get(cur)
	if !ok || o.Type != lineage.RootSystemd {
		return false
	}
	u := strings.TrimSuffix(o.SystemdUnit, ".service")
	return u == "ssh" || u == "sshd" || strings.HasPrefix(u, "ssh@") || strings.HasPrefix(u, "sshd@")
}

// isSSHAccepted reports whether ev is a parsed sshd "Accepted" identity line.
func isSSHAccepted(ev model.Event) bool {
	return ev.Sensor == "identity.sshd" && ev.Tags["service"] == "sshd" && ev.Tags["outcome"] == "success"
}

type loginVerdict uint8

const (
	loginVerified loginVerdict = iota
	loginUnknownPID
	loginNotSSHD
)

func sshdImage(img string) bool {
	switch path.Base(img) {
	case "sshd", "sshd-session":
		return true
	}
	return false
}

// verifySSHLogin decides whether an "Accepted" line may mint an anchor or bind
// a session. The log source does not authenticate its writer: any local user
// can write a well-formed `sshd[<pid>]: Accepted ...` line to syslog. The line
// is therefore trusted only if the pid it names is, in the KERNEL-observed
// process graph, an sshd / sshd-session (image basename) running as uid 0 that
// was already running when the line was read. A pid unknown to the graph, a
// bootstrap/synthetic node, any other program, a non-root process or a process
// that started after the line was read is refused: it mints nothing and binds
// nothing. It does not prove the line is genuine for a REAL sshd pid (a forger
// can name a live monitor); that residue is handled by the binder (two claims
// -> refusal/revocation and an alert).
func (p *Pipeline) verifySSHLogin(ev model.Event) loginVerdict {
	if p.ProcTree == nil || ev.PID == 0 {
		return loginUnknownPID
	}
	info := p.ProcTree.InfoOfPID(ev.PID)
	if !info.Found || !info.KernelObserved {
		return loginUnknownPID
	}
	if !sshdImage(info.Image) || info.UID != 0 || (!ev.Time.IsZero() && info.FirstSeen.After(ev.Time)) {
		return loginNotSSHD
	}
	return loginVerified
}

// admitSSHLogin runs verifySSHLogin for the mint gate and counts a refusal. It
// returns false when the line must not mint an anchor.
func (p *Pipeline) admitSSHLogin(ev *model.Event) bool {
	if p.ProcTree == nil && p.SessionBinder == nil {
		return true // no session-chain machinery wired: legacy behaviour
	}
	switch p.verifySSHLogin(*ev) {
	case loginVerified:
		return true
	case loginUnknownPID:
		if p.SessionBinder != nil {
			p.SessionBinder.NoteLoginRefusedUnknownPID()
		}
		ev.Tags["login_unverified"] = "unknown_pid"
	default:
		if p.SessionBinder != nil {
			p.SessionBinder.NoteLoginRefusedNotSSHD()
		}
		ev.Tags["login_unverified"] = "not_sshd"
	}
	return false
}

// emitLoginForgery raises the weak-signal alert for an injection attempt that
// the binder detected (two Accepted claims for one login / session).
func (p *Pipeline) emitLoginForgery(ev model.Event, why string) {
	if p.Emit == nil {
		return
	}
	p.Emit(model.Alert{
		Event:  ev,
		RuleID: "identity.ssh_login_forgery_suspected",
		Reason: fmt.Sprintf("%s (user=%s pid=%d src_ip=%s): a real sshd login may have been refused; no root was bound to a guessed login", why, ev.Tags["user"], ev.PID, ev.Tags["src_ip"]),
		Mode:   model.ModeDetect,
	})
}

// onSSHLogin registers a freshly minted ssh anchor with the binder and
// attaches the root to any already-seen session it completes. It re-verifies
// the line (defence in depth: the mint gate already did); an unverifiable
// line binds nothing.
func (p *Pipeline) onSSHLogin(ev model.Event, anchor lineage.LineageID) {
	if p.SessionBinder == nil || !isSSHAccepted(ev) || anchor == 0 {
		return
	}
	if p.verifySSHLogin(ev) != loginVerified {
		return
	}
	_, v, ok := p.SessionBinder.ObserveLogin(sessionchain.Login{Anchor: anchor, User: ev.Tags["user"], PID: ev.PID, At: ev.Time})
	if p.ProcTree != nil {
		for _, a := range v.Revoke {
			p.ProcTree.DetachSessionRoot(a)
		}
	}
	if v.ForgerySuspected {
		p.emitLoginForgery(ev, "two distinct sshd Accepted lines claim one login")
	}
	if !ok || p.ProcTree == nil {
		return
	}
	for _, r := range v.Retro {
		p.attachSessionRoot(r.Identity, 0, v.Root)
	}
}

// sudoParentHint names the parent anchor of a sudo/su anchor from the process
// the log line names, instead of guessing "the user's most recent anchor".
// A process with an unambiguous root hands that root to the sudo anchor (sudo
// keeps the audit session, so for a login shell this is the ssh anchor). A
// process whose kernel audit session is known but has no root is a session xhelix
// could not bind: the sudo anchor gets NO parent rather than a name-based
// guess; a pid the graph never saw is likewise minted as a root
// (sudo_anchor_unparented). Only a sensor that supplied NO pid, or a known
// process on a kernel without audit, falls back to the legacy by-name lookup.
func (p *Pipeline) sudoParentHint(ctx context.Context, ev model.Event) source.ParentHint {
	if p.SourceMinter == nil || p.ProcTree == nil || ev.PID == 0 || (ev.Sensor != "identity.sudo" && ev.Sensor != "identity.su") {
		return source.ParentHint{}
	}
	info := p.ProcTree.InfoOfPID(ev.PID)
	if !info.Found {
		// The sensor named a pid but the graph never saw that process (a fast
		// `sudo true` that exited before its log line was read). Do NOT guess
		// the user's most recent anchor by name: with two concurrent logins of
		// one user that picks the wrong session. Mint a root and count it.
		p.noteSudoUnparented()
		return source.ParentHint{Set: true}
	}
	if info.Primary != 0 && !info.Uncertain && !info.Ambiguous {
		return source.ParentHint{ID: p.SourceMinter.RootOf(ctx, info.Primary), Set: true}
	}
	if info.AuditKnown {
		p.noteSudoUnparented()
		return source.ParentHint{Set: true}
	}
	return source.ParentHint{}
}

func (p *Pipeline) noteSudoUnparented() {
	if p.SessionBinder != nil {
		p.SessionBinder.NoteSudoUnparented()
	}
}

// sessionRootFallback supplies a chain root for events whose process carries
// no attributed root of its own: identity events (ssh/sudo/su) stamped with
// the anchor the pipeline itself just minted (climbed to the session root so
// a sudo anchor joins the ssh chain), and exec/fork records of a process whose
// audit session is bound. It never overrides a root the process already has.
func (p *Pipeline) sessionRootFallback(ev *model.Event) lineage.LineageID {
	if strings.HasPrefix(ev.Sensor, "identity.") && p.SourceMinter != nil {
		if id := sourceAnchorIDFromEvent(*ev); id != 0 {
			return p.SourceMinter.RootOf(context.Background(), lineage.LineageID(id))
		}
		return 0
	}
	if p.SessionBinder == nil {
		return 0
	}
	if l, sid, ok := ev.KernelIdentity.AuditSession(); ok {
		if r, ok := p.SessionBinder.RootFor(sessionchain.Key{LoginUID: l, SessionID: sid}); ok {
			return r
		}
	}
	return 0
}

// SessionStats is the session-chain report served as "session.stats".
type SessionStats struct {
	sessionchain.Stats
	Enabled bool `json:"enabled"`
	// CGroupMoves* mirror proctree's tolerated-move counters (P2b-D).
	CGroupMovesParentMoved uint64 `json:"cgroup_moves_parent_moved"`
	CGroupMovesChildMoved  uint64 `json:"cgroup_moves_child_moved"`
	ScopeRejected          uint64 `json:"cgroup_scope_rejected"`
	// Loss is the telemetry loss beside the ratios (spawn records that never
	// reached the graph cannot be counted).
	Loss proctree.LossCounters `json:"loss"`
}

// SessionStats returns the session-chain counters.
func (p *Pipeline) SessionStats() SessionStats {
	out := SessionStats{}
	if p.SessionBinder != nil {
		out.Enabled = true
		out.Stats = p.SessionBinder.Stats()
	}
	if p.ProcTree != nil {
		st := p.ProcTree.Stats()
		out.CGroupMovesParentMoved = st.Lineage.CGroupMovesParentMoved
		out.CGroupMovesChildMoved = st.Lineage.CGroupMovesChildMoved
		out.ScopeRejected = st.Lineage.ScopeRejected
		out.Loss = st.Loss
	}
	return out
}
