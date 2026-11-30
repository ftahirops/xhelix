// Package sessionchain binds interactive login sessions to their ssh root
// anchor using the kernel AUDIT SESSION identity (roadmap P2b-D).
//
// Why audit identity: sshd's privsep child is moved by PAM/logind into
// session-N.scope before it execs the user's shell, so cgroup- and pid-based
// parent linking breaks exactly at the login boundary. The kernel's
// task->loginuid (set once by pam_loginuid, immutable without
// CAP_AUDIT_CONTROL once set) and task->sessionid (a fresh kernel-assigned
// counter value per login) are inherited across fork/exec/sudo/su and survive
// every cgroup move, so they identify "which login did this process come
// from" without trusting a pid, a cgroup or a log line.
//
// The binder joins ONE (loginuid, sessionid) pair to ONE sshd "Accepted"
// anchor, conservatively:
//
//	a login (user->uid, sshd pid, time) and a session (loginuid, first
//	process seen, its proven ancestor pids, time) are joined only if
//	  1. loginuid == uid of the logged-in user,
//	  2. the sshd pid from the log line is a PROVEN ancestor (kernel-observed
//	     creator chain) of the first process seen carrying the session,
//	  3. both were seen within Config.Window of each other,
//	  4. the match is unique in both directions (one login <-> one session).
//
// Everything else is refused and the session stays unbound ("unknown"): no
// candidate login (pre-existing session, console, cron), several candidate
// logins or sessions (ambiguous), a login that already belongs to another
// session (conflict), a matching uid whose process does not descend from the
// sshd process (e.g. a service process that forged its own loginuid, which an
// unset-loginuid task may do once without privilege), an unresolvable user
// name, or any audit value that is unset. After binding, membership is by the
// kernel (loginuid, sessionid) pair alone: the kernel assigns sessionid, a
// process cannot choose it, so it cannot join an existing session.
package sessionchain

import (
	"sort"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/proctree"
)

// Key is the kernel audit session identity.
type Key struct{ LoginUID, SessionID uint32 }

// Proc names one process generation (for retroactive attachment).
type Proc struct {
	Identity proctree.ProcessIdentity
	CGroupID uint64
}

// Login is one sshd "Accepted" login whose anchor has been minted.
type Login struct {
	Anchor lineage.LineageID
	User   string
	PID    uint32 // sshd process that logged the line
	At     time.Time
}

// Config bounds and wires the binder. Zero values pick safe defaults.
type Config struct {
	// Window is the maximum distance between the login line and the first
	// process seen in its session (default 15s).
	Window time.Duration
	// MaxSessions / MaxLogins bound memory (defaults 65536 / 2048).
	MaxSessions, MaxLogins int
	// MaxProcs bounds the retroactive-attach list per pending session.
	MaxProcs int
	// ResolveUID maps a login name to its uid. Required for any join: a login
	// whose name cannot be resolved is never joined.
	ResolveUID func(user string) (uint32, bool)
	// LateWindow is how long a session that expired with no login stays
	// eligible for a LATE join (default 60s). The same strict proof rules apply.
	LateWindow time.Duration
	// MaxLate bounds the late-eligible set (default 4096).
	MaxLate int
	// OldSession is the session age beyond which events are counted as
	// session_events_old_session (default 12h).
	OldSession time.Duration
	// Now is the clock (tests).
	Now func() time.Time
}

// sweepEvery throttles the expiry sweep on the per-event path.
const sweepEvery = time.Second

// State is the binding state of one audit session.
type State uint8

const (
	StatePending State = iota // waiting (<= Window) for a login line
	StateBound                // joined to an ssh anchor
	StateUnbound              // final: no login evidence (not an ssh session we saw)
	StateRefused              // final: candidate login existed but the join was refused
)

// Reason says why a session is refused/unbound (stats and logs).
type Reason string

const (
	ReasonNone        Reason = ""
	ReasonNoLogin     Reason = "no_login"
	ReasonAmbiguous   Reason = "ambiguous"
	ReasonLoginUsed   Reason = "login_already_bound"
	ReasonNoAncestry  Reason = "no_ancestry"
	ReasonSecondLogin Reason = "second_login_for_session"
)

// Verdict is the result of observing one process of a session.
type Verdict struct {
	State  State
	Reason Reason
	Root   lineage.LineageID
	// Age is how long ago the binder first saw this session.
	Age time.Duration
	// ForgerySuspected is set once, on the call that refused a session because
	// two distinct "Accepted" lines both claimed it (or one pid logged twice).
	ForgerySuspected bool
	// Revoke lists anchors whose binding was revoked by this call (a second,
	// conflicting login line claimed the session): the caller must detach them
	// from live processes.
	Revoke []lineage.LineageID
	// Retro are earlier processes of the session that must now be attached
	// (set only when this call completed a binding by a login arriving after
	// the session's first processes).
	Retro []Proc
}

type session struct {
	key        Key
	firstSeen  time.Time
	state      State
	reason     Reason
	root       lineage.LineageID
	loginIdx   int // index into logins when bound/refused-by-login, else -1
	ancestors  []uint32
	procs      []Proc
	pendingCmd uint64 // exec events counted while pending
	// Late-join support: a session that expired with no login keeps its procs
	// and ancestry for Config.LateWindow so a login line that arrives late can
	// still bind it under the same proof rules.
	inLate     bool
	unboundAt  time.Time
	unboundCmd uint64 // commands counted as unbound (no login) so far
	lateMissed bool   // a same-uid login arrived late and could not join
	forgery    bool   // refused because two distinct logins claimed it
	oldCounted bool
	sshOrigin  bool // a uid-matching login existed in the window (denominator)
	counted    bool
}

type loginRec struct {
	Login
	uid      uint32
	consumed bool
	bound    Key
	added    time.Time
}

// Stats are the measurable counters (all cumulative since start).
type Stats struct {
	LoginsTotal         uint64 `json:"logins_total"`
	LoginsUIDUnresolved uint64 `json:"logins_uid_unresolved"`
	LoginsBound         uint64 `json:"logins_bound"`
	LoginsUnmatched     uint64 `json:"logins_unmatched_expired"`

	SessionsSeen       uint64 `json:"sessions_seen"`
	SessionsBound      uint64 `json:"sessions_bound"`
	SessionsAmbiguous  uint64 `json:"sessions_ambiguous"`
	SessionsConflict   uint64 `json:"sessions_conflict"`
	SessionsNoAncestry uint64 `json:"sessions_refused_no_ancestry"`
	SessionsNoLogin    uint64 `json:"sessions_no_login"`
	SessionsPending    uint64 `json:"sessions_pending"`
	SessionsEvicted    uint64 `json:"sessions_evicted"`

	// CommandsTotal: exec events of processes carrying a valid audit session.
	CommandsTotal uint64 `json:"session_commands_total"`
	// CommandsWithSSHRoot: those whose session is bound to an ssh anchor.
	CommandsWithSSHRoot uint64 `json:"session_commands_with_ssh_root"`
	// CommandsRootedLate: commands whose exec event was handled BEFORE the
	// sshd login line (or its ancestry evidence) arrived. The process was
	// attached retroactively, so its later events carry the root, but the exec
	// event itself was already stamped without one: NOT counted as carrying the
	// root. These are the head-of-login race, reported separately.
	CommandsRootedLate uint64 `json:"session_commands_rooted_late"`
	// CommandsUnbound: CommandsTotal - WithSSHRoot - RootedLate - Pending.
	CommandsUnbound uint64 `json:"session_commands_unbound"`
	// CommandsPending: still inside the join window.
	CommandsPending uint64 `json:"session_commands_pending"`
	// CommandsSSHOriginUnbound: unbound commands of sessions for which an ssh
	// login of the same uid was observed in the window but the join was
	// refused. These are the misses the ratio is computed against.
	CommandsSSHOriginUnbound uint64 `json:"session_commands_ssh_origin_unbound"`
	// Forgery / verification counters (identity lines are not authenticated by
	// the log source; the pipeline verifies the logged pid against the kernel
	// graph before a line may mint or bind anything).
	LoginsRefusedNotSSHD            uint64 `json:"logins_refused_not_sshd"`
	LoginsRefusedUnknownPID         uint64 `json:"logins_refused_unknown_pid"`
	LoginsAmbiguousForgerySuspected uint64 `json:"logins_ambiguous_forgery_suspected"`
	// SudoAnchorUnparented: sudo/su anchors minted as roots because the
	// process they name could not supply a session root (never guessed by name).
	SudoAnchorUnparented uint64 `json:"sudo_anchor_unparented"`
	// SessionsRevoked: bound sessions whose binding was withdrawn because a
	// second conflicting login line claimed them.
	SessionsRevoked uint64 `json:"sessions_binding_revoked"`
	// SessionsLateBound: sessions that expired with no login and were joined
	// by a late login line (counted in SessionsNoLogin as well).
	SessionsLateBound uint64 `json:"sessions_late_bound"`
	// CommandsLateLoginMissed: commands of a no-login session when an
	// unmatched same-uid login arrived late and could not be joined.
	CommandsLateLoginMissed uint64 `json:"session_commands_late_login_missed"`
	// EventsOldSession: exec/fork records of a bound session older than
	// Config.OldSession (tmux/screen style long-lived sessions).
	EventsOldSession uint64 `json:"session_events_old_session"`
	// LoginLinesDropped: "Accepted" lines the identity tailer lost to a full
	// channel (a session whose login the binder never saw).
	LoginLinesDropped uint64 `json:"login_lines_dropped"`
	// RatioCaveat is non-empty when the ratio is known to undercount.
	RatioCaveat string `json:"ratio_caveat,omitempty"`

	// WrongRootRejected: candidate joins refused on conflicting or missing
	// ancestry evidence (ambiguous + login_already_bound + no_ancestry) plus
	// attach conflicts reported by the pipeline.
	WrongRootRejected uint64 `json:"session_wrong_root_rejected"`
	AttachConflicts   uint64 `json:"session_attach_conflicts"`
	AttachReplaced    uint64 `json:"session_attach_replaced_launcher_root"`

	// SSHRootRatio = CommandsWithSSHRoot / (CommandsWithSSHRoot +
	// CommandsRootedLate + CommandsSSHOriginUnbound): of the commands that
	// belong to an ssh login xhelix observed, the share whose exec event was
	// stamped with the correct ssh root. Only defined
	// (RatioDefined) once at least one such command was counted. It cannot see
	// commands of a login whose processes were never observed (ringbuf loss)
	// -- see LoginsUnmatched and the telemetry-loss counters.
	SSHRootRatio float64 `json:"ssh_root_ratio"`
	RatioDefined bool    `json:"ratio_defined"`
	// BoundShareOfAll = CommandsWithSSHRoot / CommandsTotal, context only
	// (console/cron/su sessions are in the denominator).
	BoundShareOfAll float64 `json:"bound_share_of_all_session_commands"`
	// LoginBindRatio = LoginsBound / (LoginsBound + LoginsUnmatched +
	// ambiguous/refused logins): share of expired-or-joined logins that found
	// their session. Includes ssh logins that never ran a command.
	LoginBindRatio float64 `json:"login_bind_ratio"`
	LoginRatioDef  bool    `json:"login_ratio_defined"`
}

// Binder is safe for concurrent use.
type Binder struct {
	cfg Config
	mu  sync.Mutex

	sessions map[Key]*session
	pending  map[Key]*session // StatePending subset: bounded by the join window
	order    []Key            // FIFO of creation, for bounded eviction
	head     int
	logins   []*loginRec

	pendQ     []*session // FIFO of pending sessions by firstSeen (lazy removal)
	pendHead  int
	late      map[Key]*session // StateUnbound/no_login sessions still joinable
	lateQ     []*session
	lateHead  int
	lastSweep time.Time
	lossSrc   func() uint64
	// test-visible work counters
	sweeps, sweepVisited uint64

	st           Stats
	loginRefused uint64
}

// New returns a Binder.
func New(cfg Config) *Binder {
	if cfg.Window <= 0 {
		cfg.Window = 15 * time.Second
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 65536
	}
	if cfg.MaxLogins <= 0 {
		cfg.MaxLogins = 2048
	}
	if cfg.MaxProcs <= 0 {
		cfg.MaxProcs = 64
	}
	if cfg.LateWindow <= 0 {
		cfg.LateWindow = 60 * time.Second
	}
	if cfg.MaxLate <= 0 {
		cfg.MaxLate = 4096
	}
	if cfg.OldSession <= 0 {
		cfg.OldSession = 12 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Binder{cfg: cfg, sessions: map[Key]*session{}, pending: map[Key]*session{}, late: map[Key]*session{}}
}

// SetLossSource wires the identity tailer's count of dropped "Accepted" lines.
func (b *Binder) SetLossSource(f func() uint64) {
	b.mu.Lock()
	b.lossSrc = f
	b.mu.Unlock()
}

// NoteLoginRefusedNotSSHD / NoteLoginRefusedUnknownPID count "Accepted" lines
// the pipeline refused because the logged pid is not a kernel-observed sshd
// (or not in the graph at all). Such a line mints and binds nothing.
func (b *Binder) NoteLoginRefusedNotSSHD() {
	b.mu.Lock()
	b.st.LoginsRefusedNotSSHD++
	b.mu.Unlock()
}
func (b *Binder) NoteLoginRefusedUnknownPID() {
	b.mu.Lock()
	b.st.LoginsRefusedUnknownPID++
	b.mu.Unlock()
}

// NoteSudoUnparented counts a sudo/su anchor minted as a root.
func (b *Binder) NoteSudoUnparented() {
	b.mu.Lock()
	b.st.SudoAnchorUnparented++
	b.mu.Unlock()
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func hasPID(list []uint32, pid uint32) bool {
	for _, p := range list {
		if p == pid {
			return true
		}
	}
	return false
}

// ObserveLogin records an sshd login and joins it to an already-seen session
// (pending, or expired with no login within LateWindow) when the conservative
// rules hold. It returns the (key, root, retro-procs) of a completed binding,
// if any. The caller must already have verified that l.PID is a kernel-observed
// sshd process (identity lines are not authenticated by their source).
func (b *Binder) ObserveLogin(l Login) (Key, Verdict, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.cfg.Now()
	b.sweepLocked(now)
	b.st.LoginsTotal++
	if l.Anchor == 0 || l.PID == 0 || l.User == "" || b.cfg.ResolveUID == nil {
		b.st.LoginsUIDUnresolved++
		return Key{}, Verdict{}, false
	}
	uid, ok := b.cfg.ResolveUID(l.User)
	if !ok {
		b.st.LoginsUIDUnresolved++
		return Key{}, Verdict{}, false
	}
	rec := &loginRec{Login: l, uid: uid, added: now}
	if rec.At.IsZero() {
		rec.At = now
	}
	// One sshd process logs ONE "Accepted" line per connection. A second line
	// naming the same pid inside the window is a forged or duplicated line: it
	// is not guessable which one is real, so BOTH lose the right to bind and a
	// binding they already produced is REVOKED (the real session ends up
	// refused, never bound to a possibly forged anchor -- a DoS, not a wrong
	// root). Likewise two lines with different pids that are both proven
	// ancestors of ONE already-bound session (a forged line naming the listener
	// or a monitor): the binding is revoked.
	var revoke []lineage.LineageID
	suspected := false
	for _, o := range b.logins {
		if o.uid != uid || o.Anchor == rec.Anchor || abs(o.At.Sub(rec.At)) > 2*b.cfg.Window {
			continue
		}
		switch {
		case o.PID == rec.PID:
			suspected = true
			if !o.consumed {
				o.consumed, o.bound = true, Key{}
			}
		case o.consumed && o.bound != (Key{}):
			if bs := b.sessions[o.bound]; bs != nil && bs.state == StateBound && bs.root == o.Anchor && hasPID(bs.ancestors, l.PID) {
				suspected = true
			}
		}
		if o.consumed && o.bound != (Key{}) {
			if bs := b.sessions[o.bound]; bs != nil && bs.state == StateBound && bs.root == o.Anchor && (o.PID == rec.PID || hasPID(bs.ancestors, l.PID)) {
				revoke = append(revoke, b.revokeBoundLocked(bs))
			}
		}
	}
	if suspected {
		rec.consumed = true
		b.addLoginLocked(rec)
		b.loginRefused++
		b.st.LoginsAmbiguousForgerySuspected++
		return Key{}, Verdict{ForgerySuspected: true, Revoke: revoke}, false
	}
	var cands []*session
	collect := func(s *session, limit time.Duration) {
		if s.key.LoginUID != uid || abs(s.firstSeen.Sub(rec.At)) > limit {
			return
		}
		if s.state == StatePending {
			s.sshOrigin = true // a same-uid login is in the window: a miss counts against the ratio
		}
		if !hasPID(s.ancestors, l.PID) {
			if s.state == StateUnbound && !s.lateMissed {
				// An unmatched same-uid login arrived after this session's
				// window: its commands belong to the ratio's misses.
				s.lateMissed = true
				b.st.CommandsLateLoginMissed += s.unboundCmd
			}
			return
		}
		cands = append(cands, s)
	}
	for _, s := range b.pending {
		if s.state == StatePending {
			collect(s, b.cfg.Window+sweepEvery)
		}
	}
	for _, s := range b.late {
		if s.state == StateUnbound && now.Sub(s.unboundAt) <= b.cfg.LateWindow {
			collect(s, b.cfg.Window+b.cfg.LateWindow)
		}
	}
	switch len(cands) {
	case 0:
		b.addLoginLocked(rec)
		return Key{}, Verdict{}, false
	case 1:
		s := cands[0]
		// Unique both ways (symmetric with tryBind): another unconsumed,
		// in-window login whose pid is ALSO a proven ancestor of this session
		// makes the join ambiguous. (A forged line naming a real ancestor,
		// e.g. the listener, arrived first; the genuine one arrives late.)
		for _, o := range b.logins {
			if o.uid == uid && !o.consumed && o.PID != l.PID && hasPID(s.ancestors, o.PID) && abs(now.Sub(o.At)) <= b.cfg.Window {
				rec.consumed = true
				b.addLoginLocked(rec)
				b.loginRefused++
				b.st.LoginsAmbiguousForgerySuspected++
				b.refuseLocked(s, ReasonAmbiguous, true)
				return Key{}, Verdict{ForgerySuspected: true}, false
			}
		}
		b.addLoginLocked(rec)
		idx := len(b.logins) - 1
		late := s.state == StateUnbound
		b.bindLocked(s, rec, idx)
		if late {
			b.st.SessionsLateBound++
		}
		return s.key, Verdict{State: StateBound, Root: s.root, Retro: append([]Proc(nil), s.procs...)}, true
	default:
		// Several sessions descend from this one login within the window:
		// no unique join. Refuse all, consume the login so it cannot bind later.
		rec.consumed = true
		b.addLoginLocked(rec)
		b.loginRefused++
		sort.Slice(cands, func(i, j int) bool { return cands[i].firstSeen.Before(cands[j].firstSeen) })
		for _, s := range cands {
			b.refuseLocked(s, ReasonAmbiguous, true)
		}
		return Key{}, Verdict{}, false
	}
}

// revokeBoundLocked turns a bound session into a refused one and returns the
// anchor that must be detached from its processes.
func (b *Binder) revokeBoundLocked(s *session) lineage.LineageID {
	anchor := s.root
	s.state, s.reason, s.root = StateRefused, ReasonAmbiguous, 0
	b.st.SessionsRevoked++
	b.st.SessionsAmbiguous++
	b.st.WrongRootRejected++
	return anchor
}

func (b *Binder) addLoginLocked(rec *loginRec) {
	if len(b.logins) >= b.cfg.MaxLogins {
		drop := len(b.logins) - b.cfg.MaxLogins + 1
		for i := 0; i < drop; i++ {
			if !b.logins[i].consumed {
				b.st.LoginsUnmatched++
			}
		}
		b.logins = b.logins[drop:]
		// indices stored in sessions shift; sessions never use loginIdx after
		// binding, so only the slice contents matter.
	}
	b.logins = append(b.logins, rec)
}

func (b *Binder) bindLocked(s *session, rec *loginRec, idx int) {
	rec.consumed = true
	rec.bound = s.key
	delete(b.pending, s.key)
	delete(b.late, s.key)
	s.inLate = false
	s.state, s.root, s.reason, s.loginIdx = StateBound, rec.Anchor, ReasonNone, idx
	s.sshOrigin = true
	b.st.SessionsBound++
	b.st.LoginsBound++
	// Commands handled before the login arrived (pending, or counted as
	// no-login unbound) were stamped without the root: head-of-login race.
	b.st.CommandsRootedLate += s.pendingCmd + s.unboundCmd
	s.pendingCmd, s.unboundCmd = 0, 0
}

func (b *Binder) refuseLocked(s *session, why Reason, ssh bool) {
	s.state, s.reason = StateRefused, why
	delete(b.pending, s.key)
	delete(b.late, s.key)
	s.inLate = false
	s.sshOrigin = ssh
	switch why {
	case ReasonAmbiguous:
		b.st.SessionsAmbiguous++
		b.st.WrongRootRejected++
	case ReasonLoginUsed, ReasonSecondLogin:
		b.st.SessionsConflict++
		b.st.WrongRootRejected++
	case ReasonNoAncestry:
		b.st.SessionsNoAncestry++
		b.st.WrongRootRejected++
	}
	b.st.CommandsSSHOriginUnbound += s.pendingCmd + s.unboundCmd
	s.pendingCmd, s.unboundCmd = 0, 0
	s.procs = nil
}

// ObserveProcess records one process (exec or fork record) that carries a
// valid audit session. ancestors are the PIDs of its PROVEN creator chain
// (proctree.ProvenAncestors), parent first. isExec marks exec events, which
// are the "commands" the counters measure.
func (b *Binder) ObserveProcess(key Key, self Proc, ancestors []uint32, isExec bool) Verdict {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.cfg.Now()
	if b.lastSweep.IsZero() || now.Before(b.lastSweep) || now.Sub(b.lastSweep) >= sweepEvery {
		b.sweepLocked(now)
	}
	s := b.sessions[key]
	if s == nil {
		s = &session{key: key, firstSeen: now, loginIdx: -1}
		b.sessions[key] = s
		b.pending[key] = s
		b.pendQ = append(b.pendQ, s)
		b.order = append(b.order, key)
		b.st.SessionsSeen++
		b.evictLocked()
	}
	wasPending := s.state == StatePending
	if wasPending || s.inLate {
		if len(s.procs) < b.cfg.MaxProcs {
			s.procs = append(s.procs, self)
		}
		// Later processes of a pending session extend the ancestry evidence.
		for _, a := range ancestors {
			if !hasPID(s.ancestors, a) && len(s.ancestors) < 64 {
				s.ancestors = append(s.ancestors, a)
			}
		}
	}
	if wasPending {
		b.tryBindLocked(s, now)
	}
	if isExec {
		b.st.CommandsTotal++
		switch s.state {
		case StateBound:
			b.st.CommandsWithSSHRoot++
		case StatePending:
			s.pendingCmd++
		default:
			if s.sshOrigin {
				b.st.CommandsSSHOriginUnbound++
			} else if s.state == StateUnbound {
				if s.lateMissed {
					b.st.CommandsLateLoginMissed++
				}
				if s.inLate {
					s.unboundCmd++
				}
			}
		}
	}
	v := Verdict{State: s.state, Reason: s.reason, Root: s.root, Age: now.Sub(s.firstSeen)}
	if s.state == StateBound && v.Age > b.cfg.OldSession {
		b.st.EventsOldSession++
	}
	if wasPending && s.state == StateBound {
		v.Retro = append([]Proc(nil), s.procs...)
	}
	if wasPending && s.state == StateRefused && s.forgery {
		v.ForgerySuspected = true
	}
	return v
}

// tryBindLocked joins a pending session with a login that was seen before it
// (or before its latest ancestry evidence). Outcomes: bound; refused (final:
// several candidates, or the sshd process already owns another session); or
// still pending, with sshOrigin set when a login for the same uid is in the
// window but the ancestry does not (yet) prove descent from it.
func (b *Binder) tryBindLocked(s *session, now time.Time) {
	var cands []int
	usedLogin := false
	for i, l := range b.logins {
		if l.uid != s.key.LoginUID {
			continue
		}
		if !l.consumed && abs(now.Sub(l.At)) <= b.cfg.Window {
			s.sshOrigin = true
		}
		if !hasPID(s.ancestors, l.PID) {
			continue
		}
		if l.consumed {
			if l.bound != s.key {
				usedLogin = true
			}
			continue
		}
		if abs(now.Sub(l.At)) <= b.cfg.Window {
			cands = append(cands, i)
		}
	}
	switch {
	case len(cands) == 1 && !usedLogin:
		b.bindLocked(s, b.logins[cands[0]], cands[0])
	case len(cands) > 1 || (len(cands) == 1 && usedLogin):
		if len(cands) > 1 {
			// two distinct "Accepted" lines claim one session
			s.forgery = true
			b.st.LoginsAmbiguousForgerySuspected++
		}
		b.refuseLocked(s, ReasonAmbiguous, true)
	case usedLogin:
		// The sshd process that owns an already-joined login also created this
		// second, different audit session: refuse rather than guess.
		b.refuseLocked(s, ReasonLoginUsed, true)
	}
}

// RootFor returns the bound root of a session, if any.
func (b *Binder) RootFor(key Key) (lineage.LineageID, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.sessions[key]; s != nil && s.state == StateBound {
		return s.root, true
	}
	return 0, false
}

// NoteAttach records the outcome of attaching a root to a process.
func (b *Binder) NoteAttach(conflict, replaced bool) {
	b.mu.Lock()
	if conflict {
		b.st.AttachConflicts++
		b.st.WrongRootRejected++
	}
	if replaced {
		b.st.AttachReplaced++
	}
	b.mu.Unlock()
}

func (b *Binder) evictLocked() {
	for len(b.sessions) > b.cfg.MaxSessions && b.head < len(b.order) {
		k := b.order[b.head]
		b.head++
		if s := b.sessions[k]; s != nil {
			b.finalizeLocked(s)
			delete(b.pending, k)
			delete(b.late, k)
			s.inLate, s.procs = false, nil
			delete(b.sessions, k)
			b.st.SessionsEvicted++
		}
	}
	if b.head > 4096 && b.head*2 > len(b.order) {
		b.order = append([]Key(nil), b.order[b.head:]...)
		b.head = 0
	}
}

// finalizeLocked moves a pending session's deferred command count into the
// final buckets. A session with no login evidence stays joinable for
// Config.LateWindow (bounded by MaxLate) so a login line that arrives late can
// still bind it under the same proof rules.
func (b *Binder) finalizeLocked(s *session) {
	if s.state != StatePending {
		return
	}
	if s.sshOrigin {
		// A same-uid login was in the window but no proven descent from its
		// sshd process ever appeared: refused, never guessed.
		b.refuseLocked(s, ReasonNoAncestry, true)
		return
	}
	now := b.cfg.Now()
	s.state, s.reason = StateUnbound, ReasonNoLogin
	delete(b.pending, s.key)
	b.st.SessionsNoLogin++
	s.unboundCmd, s.pendingCmd = s.pendingCmd, 0
	if len(b.late) >= b.cfg.MaxLate {
		b.expireLateOldestLocked()
	}
	s.inLate, s.unboundAt = true, now
	b.late[s.key] = s
	b.lateQ = append(b.lateQ, s)
}

func (b *Binder) expireLateOldestLocked() {
	for b.lateHead < len(b.lateQ) {
		s := b.lateQ[b.lateHead]
		b.lateQ[b.lateHead] = nil
		b.lateHead++
		if s.inLate {
			b.dropLateLocked(s)
			return
		}
	}
}

func (b *Binder) dropLateLocked(s *session) {
	s.inLate, s.procs, s.unboundCmd = false, nil, 0
	delete(b.late, s.key)
}

// sweepLocked finalizes pending sessions older than Window, expires late-join
// eligibility and unmatched logins. Pending and late sessions are kept in
// FIFO order, so the cost is proportional to what expires, not to what is
// pending; the (bounded) login list is rewritten here only.
func (b *Binder) sweepLocked(now time.Time) {
	b.lastSweep = now
	b.sweeps++
	for b.pendHead < len(b.pendQ) {
		s := b.pendQ[b.pendHead]
		if s.state == StatePending && now.Sub(s.firstSeen) <= b.cfg.Window {
			break
		}
		b.sweepVisited++
		b.pendQ[b.pendHead] = nil
		b.pendHead++
		if s.state == StatePending {
			b.finalizeLocked(s) // commands counted while pending are unbound, non-ssh-origin
		}
	}
	if b.pendHead > 4096 && b.pendHead*2 > len(b.pendQ) {
		b.pendQ = append([]*session(nil), b.pendQ[b.pendHead:]...)
		b.pendHead = 0
	}
	for b.lateHead < len(b.lateQ) {
		s := b.lateQ[b.lateHead]
		if s.inLate && now.Sub(s.unboundAt) <= b.cfg.LateWindow {
			break
		}
		b.sweepVisited++
		b.lateQ[b.lateHead] = nil
		b.lateHead++
		if s.inLate {
			b.dropLateLocked(s)
		}
	}
	if b.lateHead > 4096 && b.lateHead*2 > len(b.lateQ) {
		b.lateQ = append([]*session(nil), b.lateQ[b.lateHead:]...)
		b.lateHead = 0
	}
	keep := b.logins[:0]
	for _, l := range b.logins {
		if !l.consumed && now.Sub(l.added) > 2*b.cfg.Window {
			b.st.LoginsUnmatched++
			l.consumed = true
			l.bound = Key{}
			// A login that never found a session must not bind later (too
			// old): drop it.
			continue
		}
		keep = append(keep, l)
	}
	b.logins = keep
}

// Stats returns a consistent snapshot with ratios.
func (b *Binder) Stats() Stats {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(b.cfg.Now())
	st := b.st
	if b.lossSrc != nil {
		st.LoginLinesDropped = b.lossSrc()
	}
	if st.LoginLinesDropped > 0 {
		st.RatioCaveat = "identity tailer dropped Accepted lines: sessions whose login was lost are unbound and undercounted"
	}
	if st.CommandsLateLoginMissed > 0 {
		if st.RatioCaveat != "" {
			st.RatioCaveat += "; "
		}
		st.RatioCaveat += "commands of sessions whose login line arrived after the join window are reported in session_commands_late_login_missed, not in the ratio"
	}
	var pendingSessions, pendingCmds uint64
	for _, s := range b.pending {
		if s.state == StatePending {
			pendingSessions++
			pendingCmds += s.pendingCmd
		}
	}
	st.SessionsPending = pendingSessions
	st.CommandsPending = pendingCmds
	// Total minus with-root minus pending; pending commands are counted in
	// CommandsTotal only.
	if st.CommandsTotal >= st.CommandsWithSSHRoot+st.CommandsRootedLate+pendingCmds {
		st.CommandsUnbound = st.CommandsTotal - st.CommandsWithSSHRoot - st.CommandsRootedLate - pendingCmds
	}
	if d := st.CommandsWithSSHRoot + st.CommandsRootedLate + st.CommandsSSHOriginUnbound; d > 0 {
		st.SSHRootRatio = float64(st.CommandsWithSSHRoot) / float64(d)
		st.RatioDefined = true
	}
	if st.CommandsTotal > 0 {
		st.BoundShareOfAll = float64(st.CommandsWithSSHRoot) / float64(st.CommandsTotal)
	}
	if d := st.LoginsBound + st.LoginsUnmatched + b.loginRefused + st.LoginsUIDUnresolved; d > 0 {
		st.LoginBindRatio = float64(st.LoginsBound) / float64(d)
		st.LoginRatioDef = true
	}
	return st
}
