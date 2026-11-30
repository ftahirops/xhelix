package sessionchain

import (
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/proctree"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

var users = map[string]uint32{"alice": 1001, "bob": 1002}

func newBinder(c *clock) *Binder {
	return New(Config{Window: 15 * time.Second, Now: c.now, ResolveUID: func(n string) (uint32, bool) { u, ok := users[n]; return u, ok }})
}

func proc(pid uint32) Proc {
	return Proc{Identity: proctree.ProcessIdentity{BootID: "b", PID: pid, StartBootNS: uint64(pid) * 1000}, CGroupID: 1}
}

func login(c *clock, anchor uint64, user string, pid uint32) Login {
	return Login{Anchor: lineage.LineageID(anchor), User: user, PID: pid, At: c.t}
}

func TestLoginFirstThenSessionBinds(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	c.advance(50 * time.Millisecond)
	v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500, 1}, true)
	if v.State != StateBound || v.Root != 7 {
		t.Fatalf("not bound: %+v", v)
	}
	// later members of the session are bound by (loginuid,sessionid) alone,
	// even with no ancestry evidence at all (reparented, edge lost)
	v = b.ObserveProcess(Key{1001, 11}, proc(611), nil, true)
	if v.State != StateBound || v.Root != 7 {
		t.Fatalf("member not bound: %+v", v)
	}
	st := b.Stats()
	if st.CommandsTotal != 2 || st.CommandsWithSSHRoot != 2 || st.SessionsBound != 1 || st.LoginsBound != 1 || !st.RatioDefined || st.SSHRootRatio != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestSessionFirstThenLoginBindsAndReturnsRetroProcs(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	if v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true); v.State != StatePending {
		t.Fatalf("want pending: %+v", v)
	}
	b.ObserveProcess(Key{1001, 11}, proc(611), []uint32{610, 600, 500}, true)
	c.advance(100 * time.Millisecond)
	key, v, ok := b.ObserveLogin(login(c, 7, "alice", 500))
	if !ok || key != (Key{1001, 11}) || v.Root != 7 || len(v.Retro) != 2 {
		t.Fatalf("late login did not bind: ok=%v %+v %+v", ok, key, v)
	}
	st := b.Stats()
	// the two commands seen while pending were stamped without a root: late, not rooted
	if st.CommandsRootedLate != 2 || st.CommandsWithSSHRoot != 0 || st.CommandsPending != 0 || st.CommandsTotal != 2 || st.SSHRootRatio != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestUIDMismatchIsNotJoined(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	v := b.ObserveProcess(Key{1002, 12}, proc(610), []uint32{500}, true) // bob's loginuid under alice's sshd pid
	if v.State == StateBound {
		t.Fatalf("bound across users: %+v", v)
	}
}

func TestForgedSessionWithoutAncestryIsRefusedAndRealOneStillBinds(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	// a service process forged loginuid=1001 (allowed once from unset): fresh
	// sessionid 99, but it does not descend from sshd pid 500.
	f := b.ObserveProcess(Key{1001, 99}, proc(700), []uint32{650, 1}, true)
	if f.State == StateBound {
		t.Fatalf("forger bound: %+v", f)
	}
	real := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true)
	if real.State != StateBound || real.Root != 7 {
		t.Fatalf("real session lost the login to the forger: %+v", real)
	}
	c.advance(time.Minute)
	st := b.Stats()
	if st.SessionsNoAncestry != 1 || st.WrongRootRejected < 1 {
		t.Fatalf("forgery not counted as a refused join: %+v", st)
	}
	if _, ok := b.RootFor(Key{1001, 99}); ok {
		t.Fatal("forged session has a root")
	}
}

func TestForgerCannotStealALoginThatArrivesAfterIt(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveProcess(Key{1001, 99}, proc(700), []uint32{650, 1}, true) // forger first
	b.ObserveLogin(login(c, 7, "alice", 500))
	if r, ok := b.RootFor(Key{1001, 99}); ok {
		t.Fatalf("forger got root %d", r)
	}
	v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true)
	if v.State != StateBound {
		t.Fatalf("real session not bound: %+v", v)
	}
}

func TestConcurrentSameUserSessionsAreSeparatedByAncestry(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	b.ObserveLogin(login(c, 8, "alice", 800))
	v1 := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true)
	v2 := b.ObserveProcess(Key{1001, 12}, proc(810), []uint32{800}, true)
	if v1.Root != 7 || v2.Root != 8 || v1.State != StateBound || v2.State != StateBound {
		t.Fatalf("mixed: %+v %+v", v1, v2)
	}
}

func TestAmbiguousSessionTwoCandidateLoginsIsRefused(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	b.ObserveLogin(login(c, 8, "alice", 600))
	v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true) // descends from both
	if v.State != StateRefused || v.Reason != ReasonAmbiguous {
		t.Fatalf("ambiguous join accepted: %+v", v)
	}
	if b.Stats().SessionsAmbiguous != 1 {
		t.Fatalf("not counted")
	}
}

func TestAmbiguousLoginTwoPendingSessionsIsRefusedForBoth(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	b.ObserveProcess(Key{1001, 12}, proc(620), []uint32{500}, true)
	if _, _, ok := b.ObserveLogin(login(c, 7, "alice", 500)); ok {
		t.Fatal("bound with two candidate sessions")
	}
	for _, k := range []Key{{1001, 11}, {1001, 12}} {
		if _, ok := b.RootFor(k); ok {
			t.Fatalf("%v got a root", k)
		}
	}
	// the consumed login cannot be claimed later by a third session
	v := b.ObserveProcess(Key{1001, 13}, proc(630), []uint32{500}, true)
	if v.State == StateBound {
		t.Fatalf("consumed ambiguous login bound later: %+v", v)
	}
	if b.Stats().SessionsAmbiguous != 2 {
		t.Fatalf("stats %+v", b.Stats())
	}
}

func TestLoginAlreadyBoundToAnotherSessionIsAConflict(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	v := b.ObserveProcess(Key{1001, 12}, proc(620), []uint32{500}, true) // second session from the same sshd
	if v.State != StateRefused || v.Reason != ReasonLoginUsed {
		t.Fatalf("second session from one login accepted: %+v", v)
	}
	if r, _ := b.RootFor(Key{1001, 11}); r != 7 {
		t.Fatalf("original binding disturbed")
	}
	if st := b.Stats(); st.SessionsConflict != 1 || st.WrongRootRejected != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestOutsideWindowIsNotJoined(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	c.advance(time.Minute)
	v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	if v.State == StateBound {
		t.Fatalf("stale login joined: %+v", v)
	}
}

func TestUnresolvableUserNeverJoins(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "ghost", 500))
	v := b.ObserveProcess(Key{0, 11}, proc(610), []uint32{500}, true)
	if v.State == StateBound {
		t.Fatal("joined an unresolved login")
	}
	if st := b.Stats(); st.LoginsUIDUnresolved != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestSessionWithNoLoginExpiresUnboundAndIsNotInTheRatio(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600}, true) // console / cron session
	c.advance(time.Minute)
	st := b.Stats()
	if st.SessionsNoLogin != 1 || st.CommandsUnbound != 1 || st.CommandsSSHOriginUnbound != 0 || st.RatioDefined {
		t.Fatalf("stats %+v", st)
	}
}

func TestMissedJoinCountsAgainstTheRatio(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	b.ObserveLogin(login(c, 8, "bob", 900))
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)            // joined
	b.ObserveProcess(Key{1002, 12}, proc(910), []uint32{901} /*broken*/, true) // bob's chain is broken
	c.advance(time.Minute)
	st := b.Stats()
	if st.CommandsWithSSHRoot != 1 || st.CommandsSSHOriginUnbound != 1 || st.SSHRootRatio != 0.5 {
		t.Fatalf("stats %+v", st)
	}
}

func TestEvictionIsBoundedAndNeverBindsWrong(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := New(Config{MaxSessions: 4, Now: c.now, ResolveUID: func(string) (uint32, bool) { return 1001, true }})
	for i := uint32(1); i <= 10; i++ {
		b.ObserveProcess(Key{1001, i}, proc(600+i), nil, true)
	}
	if len(b.sessions) > 4 {
		t.Fatalf("unbounded: %d", len(b.sessions))
	}
	if b.Stats().SessionsEvicted != 6 {
		t.Fatalf("evicted %d", b.Stats().SessionsEvicted)
	}
}

func TestAttachNoteCounters(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.NoteAttach(true, false)
	b.NoteAttach(false, true)
	if st := b.Stats(); st.AttachConflicts != 1 || st.AttachReplaced != 1 || st.WrongRootRejected != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// ---- review fixes -------------------------------------------------------

// Fix 1(d): a forged line naming the REAL monitor pid next to the genuine line
// must never mis-bind: both lose the right to bind, it is counted, and the
// pipeline is told (ForgerySuspected) so it can alert.
func TestForgedLineNamingRealMonitorPIDRefusesBothNeverMisbinds(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	if _, _, ok := b.ObserveLogin(login(c, 99, "alice", 500)); ok { // forged, pre-auth
		t.Fatal("bound with no session")
	}
	c.advance(time.Second)
	_, v, ok := b.ObserveLogin(login(c, 7, "alice", 500)) // the genuine line, same monitor pid
	if ok || !v.ForgerySuspected {
		t.Fatalf("duplicate pid not flagged: ok=%v %+v", ok, v)
	}
	c.advance(time.Second)
	sv := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true)
	if sv.State == StateBound {
		t.Fatalf("victim session bound to %d after forgery", sv.Root)
	}
	st := b.Stats()
	if st.LoginsAmbiguousForgerySuspected != 1 || st.SessionsBound != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// The forged line wins the race (it was written pre-auth, the real line is
// delayed past the session start): the session binds to the forged anchor
// because only ONE line exists at that moment. When the real line (or any
// second claim) arrives the binding is REVOKED and reported, never kept.
func TestSecondClaimRevokesAnExistingBinding(t *testing.T) {
	for name, pid := range map[string]uint32{"same monitor pid": 500, "other proven ancestor": 400} {
		c := &clock{time.Unix(1000, 0)}
		b := newBinder(c)
		b.ObserveLogin(login(c, 99, "alice", 500)) // forged
		v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500, 400}, true)
		if v.State != StateBound || v.Root != 99 {
			t.Fatalf("%s: setup, forged login should bind (only claim): %+v", name, v)
		}
		c.advance(time.Second)
		_, rv, ok := b.ObserveLogin(login(c, 7, "alice", pid)) // the other line
		if ok || !rv.ForgerySuspected || len(rv.Revoke) != 1 || rv.Revoke[0] != 99 {
			t.Fatalf("%s: not revoked: ok=%v %+v", name, ok, rv)
		}
		if r, ok := b.RootFor(Key{1001, 11}); ok {
			t.Fatalf("%s: root %d still served after revoke", name, r)
		}
		if v := b.ObserveProcess(Key{1001, 11}, proc(611), nil, true); v.State == StateBound || v.Root != 0 {
			t.Fatalf("%s: later member bound: %+v", name, v)
		}
		if st := b.Stats(); st.SessionsRevoked != 1 || st.LoginsAmbiguousForgerySuspected != 1 {
			t.Fatalf("%s: stats %+v", name, st)
		}
	}
}

// Fix 2: forged-first (names a real proven ancestor, e.g. the listener) and
// genuine-late: ObserveLogin's single-candidate branch must refuse as ambiguous
// exactly as tryBind does for the opposite order.
func TestForgedFirstGenuineLateIsAmbiguous(t *testing.T) {
	// tryBind side (both logins known before the session's evidence completes)
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 66, "alice", 400)) // forged, names the listener
	b.ObserveLogin(login(c, 7, "alice", 500))  // genuine
	v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500, 400}, true)
	if v.State == StateBound {
		t.Fatalf("tryBind bound %d", v.Root)
	}
	// ObserveLogin side: forged login recorded first, its pid becomes a proven
	// ancestor only after the session's evidence extended (no tryBind hit yet),
	// then the genuine line arrives and finds ONE pending candidate session.
	c = &clock{time.Unix(1000, 0)}
	b = newBinder(c)
	b.ObserveLogin(login(c, 66, "alice", 401))
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true)
	b.sessions[Key{1001, 11}].ancestors = append(b.sessions[Key{1001, 11}].ancestors, 401)
	key, _, ok := b.ObserveLogin(login(c, 7, "alice", 500))
	if ok {
		t.Fatalf("genuine-late login bound %v although a forged in-window login also proves descent", key)
	}
	if st := b.Stats(); st.SessionsAmbiguous != 1 || st.SessionsBound != 0 || st.LoginsAmbiguousForgerySuspected != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// Fix 3: the per-event path must not scan all pending sessions nor rewrite the
// login list on every event.
func TestSweepIsThrottledAndCostIsBoundedWithManyPending(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := New(Config{Window: 15 * time.Second, Now: c.now, ResolveUID: func(string) (uint32, bool) { return 1001, true }})
	const N = 65536
	for i := uint32(1); i <= N; i++ {
		b.ObserveProcess(Key{1001, i}, proc(1000+i), nil, true)
	}
	if len(b.pending) != N {
		t.Fatalf("pending %d", len(b.pending))
	}
	sweeps0, visited0 := b.sweeps, b.sweepVisited
	// 20000 more events inside one second: no sweep at all, no visits.
	for i := 0; i < 20000; i++ {
		b.ObserveProcess(Key{1001, uint32(1 + i%N)}, proc(1000+uint32(i%N)+1), nil, true)
	}
	if b.sweeps != sweeps0 || b.sweepVisited != visited0 {
		t.Fatalf("per-event sweep: sweeps %d->%d visited %d->%d", sweeps0, b.sweeps, visited0, b.sweepVisited)
	}
	// Time passes: sweeps are at most one per second and visit only what expires.
	for i := 0; i < 5000; i++ {
		c.advance(time.Millisecond) // 5s total
		b.ObserveProcess(Key{1001, uint32(1 + i%N)}, proc(1000+uint32(i%N)+1), nil, true)
	}
	if got := b.sweeps - sweeps0; got > 6 {
		t.Fatalf("%d sweeps in 5s of events", got)
	}
	if b.sweepVisited != visited0 {
		t.Fatalf("sweeps visited %d live pending sessions", b.sweepVisited-visited0)
	}
	// Expiry still works (and the FIFO visits each expired session once).
	c.advance(20 * time.Second)
	b.ObserveProcess(Key{1001, N + 1}, proc(1), nil, true)
	if len(b.pending) != 1 || b.st.SessionsNoLogin != N {
		t.Fatalf("expiry: pending=%d no_login=%d", len(b.pending), b.st.SessionsNoLogin)
	}
}

func BenchmarkObserveProcessWith65536Pending(bm *testing.B) {
	c := &clock{time.Unix(1000, 0)}
	b := New(Config{Window: 15 * time.Second, Now: c.now, ResolveUID: func(string) (uint32, bool) { return 1001, true }})
	const N = 65536
	for i := uint32(1); i <= N; i++ {
		b.ObserveProcess(Key{1001, i}, proc(1000+i), nil, true)
	}
	bm.ResetTimer()
	for i := 0; i < bm.N; i++ {
		b.ObserveProcess(Key{1001, uint32(1 + i%N)}, proc(1), nil, true)
	}
}

// Fix 4: a login line arriving after the join window (the session was already
// finalised no_login) still binds, strictly, for LateWindow; never later.
func TestLateLoginBindsRecentlyUnboundSessionWithRetroProcs(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 500}, true)
	b.ObserveProcess(Key{1001, 11}, proc(611), []uint32{610, 600, 500}, true)
	c.advance(25 * time.Second) // past Window(15s): finalised no_login
	if st := b.Stats(); st.SessionsNoLogin != 1 || st.CommandsUnbound != 2 || st.RatioDefined {
		t.Fatalf("before: %+v", st)
	}
	key, v, ok := b.ObserveLogin(login(c, 7, "alice", 500))
	if !ok || key != (Key{1001, 11}) || v.Root != 7 || len(v.Retro) != 2 {
		t.Fatalf("late login did not bind: ok=%v key=%+v %+v", ok, key, v)
	}
	st := b.Stats()
	if st.SessionsLateBound != 1 || st.CommandsRootedLate != 2 || st.CommandsUnbound != 0 || !st.RatioDefined || st.SSHRootRatio != 0 {
		t.Fatalf("after: %+v", st)
	}
	// subsequent members are rooted
	if v := b.ObserveProcess(Key{1001, 11}, proc(612), nil, true); v.State != StateBound || v.Root != 7 {
		t.Fatalf("member: %+v", v)
	}
}

func TestLateLoginStrictRulesStillApply(t *testing.T) {
	// beyond LateWindow: never binds
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	c.advance(15*time.Second + 61*time.Second)
	if _, _, ok := b.ObserveLogin(login(c, 7, "alice", 500)); ok {
		t.Fatal("bound after LateWindow")
	}
	// wrong ancestry: not bound, and its commands are counted as missed
	c = &clock{time.Unix(1000, 0)}
	b = newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{600, 777}, true)
	b.ObserveProcess(Key{1001, 11}, proc(611), []uint32{610}, true)
	c.advance(25 * time.Second)
	if _, _, ok := b.ObserveLogin(login(c, 7, "alice", 500)); ok {
		t.Fatal("bound without ancestry")
	}
	b.ObserveProcess(Key{1001, 11}, proc(612), nil, true) // a further command after the missed login
	st := b.Stats()
	if st.CommandsLateLoginMissed != 3 || st.SessionsBound != 0 || st.RatioCaveat == "" {
		t.Fatalf("stats %+v", st)
	}
	// different uid: never
	c = &clock{time.Unix(1000, 0)}
	b = newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	c.advance(25 * time.Second)
	if _, _, ok := b.ObserveLogin(login(c, 8, "bob", 500)); ok {
		t.Fatal("uid mismatch bound")
	}
	// two late candidates sharing the sshd pid: ambiguous, refused, no bind
	c = &clock{time.Unix(1000, 0)}
	b = newBinder(c)
	b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	b.ObserveProcess(Key{1001, 12}, proc(620), []uint32{500}, true)
	c.advance(25 * time.Second)
	if _, _, ok := b.ObserveLogin(login(c, 7, "alice", 500)); ok {
		t.Fatal("ambiguous late bind")
	}
	if st := b.Stats(); st.SessionsAmbiguous != 2 || st.SessionsBound != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestLateSetIsBounded(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := New(Config{Window: 15 * time.Second, MaxLate: 8, Now: c.now, ResolveUID: func(string) (uint32, bool) { return 1001, true }})
	for i := uint32(1); i <= 50; i++ {
		b.ObserveProcess(Key{1001, i}, proc(600+i), []uint32{500}, true)
	}
	c.advance(20 * time.Second)
	b.Stats()
	if len(b.late) > 8 {
		t.Fatalf("late set unbounded: %d", len(b.late))
	}
}

func TestLoginLossMarksRatioCaveat(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	var dropped uint64
	b.SetLossSource(func() uint64 { return dropped })
	if st := b.Stats(); st.RatioCaveat != "" || st.LoginLinesDropped != 0 {
		t.Fatalf("%+v", st)
	}
	dropped = 3
	if st := b.Stats(); st.LoginLinesDropped != 3 || st.RatioCaveat == "" {
		t.Fatalf("%+v", st)
	}
}

// Fix 7: long-lived sessions are tagged/counted, nothing else changes.
func TestOldSessionAgeAndCounter(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	b := newBinder(c)
	b.ObserveLogin(login(c, 7, "alice", 500))
	v := b.ObserveProcess(Key{1001, 11}, proc(610), []uint32{500}, true)
	if v.State != StateBound || v.Age != 0 || b.Stats().EventsOldSession != 0 {
		t.Fatalf("%+v", v)
	}
	c.advance(13 * time.Hour)
	v = b.ObserveProcess(Key{1001, 11}, proc(611), nil, true)
	if v.State != StateBound || v.Root != 7 || v.Age < 13*time.Hour || b.Stats().EventsOldSession != 1 {
		t.Fatalf("old session: %+v stats=%+v", v, b.Stats())
	}
}
