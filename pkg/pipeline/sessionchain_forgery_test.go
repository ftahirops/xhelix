package pipeline

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/canonical"
	"github.com/xhelix/xhelix/pkg/hotgraph"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/sensors/identity"
)

func (e *scEnv) alerts() *[]model.Alert {
	var mu sync.Mutex
	got := &[]model.Alert{}
	e.p.Emit = func(a model.Alert) { mu.Lock(); *got = append(*got, a); mu.Unlock() }
	return got
}

func forgedLine(pid uint32, tag, user, ip string) string {
	return "Nov 29 10:00:00 h " + tag + "[" + strconv.Itoa(int(pid)) + "]: Accepted publickey for " + user + " from " + ip + " port 22 ssh2"
}

func anchorsOfKind(t *testing.T, s *source.Store, k source.Kind) int {
	n := 0
	for _, a := range mustList(t, s) {
		if a.Kind == k {
			n++
		}
	}
	return n
}

// Fix 1: a local user writes `sshd[<their pid>]: Accepted ...` to syslog
// (`logger --id=<pid> -t sshd ...`). The tag is well-formed, so the parser
// accepts it; the pipeline must refuse it because the pid is not a
// kernel-observed root sshd. No anchor, no bind, counted.
func TestForgedAcceptedLineFromNonSSHDPIDMintsAndBindsNothing(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	// attacker: uid 1001, a binary named like sshd in /tmp, and a root process of another image
	e.procAs(800, 1, 300, "sshd", "/tmp/sshd", 1001)
	e.procAs(801, 1, 301, "bash", "/bin/bash", 0)
	// the victim session exists already (pending): the forgery must not take it
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	shell := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	if shell.Tags["session_state"] != "pending" {
		t.Fatalf("setup: %v", shell.Tags)
	}
	before := anchorsOfKind(t, e.store, source.KindSSH)
	for name, pid := range map[string]uint32{"attacker pid": 800, "root non-sshd": 801, "unknown pid": 4242, "no pid": 0} {
		ev := e.identity(forgedLine(pid, "sshd", "alice", "10.0.0.5"))
		if ev.Tags["source_anchor_id"] != "" || ev.Tags["login_unverified"] == "" {
			t.Errorf("%s: anchor minted or not flagged: %v", name, ev.Tags)
		}
	}
	if n := anchorsOfKind(t, e.store, source.KindSSH); n != before {
		t.Fatalf("forged lines minted %d ssh anchors", n-before)
	}
	st := e.p.SessionStats()
	if st.LoginsRefusedNotSSHD != 2 || st.LoginsRefusedUnknownPID != 2 || st.LoginsTotal != 0 || st.SessionsBound != 0 {
		t.Fatalf("counters: %+v", st.Stats)
	}
	// the victim shell later still gets nothing from the forgery
	later := e.proc(true, 520, 510, scCGS1, 0, "id", 1001, 42)
	if later.Tags["root_type"] == "ssh" || later.Tags["session_state"] == "bound" {
		t.Fatalf("forged line bound the victim session: %v", later.Tags)
	}
	// and a REAL sshd pid line still binds (the genuine path is unaffected)
	real := e.identity(forgedLine(500, "sshd", "alice", "203.0.113.7"))
	if real.Tags["source_anchor_id"] == "" {
		t.Fatal("genuine sshd line did not mint")
	}
	if ev := e.proc(true, 530, 510, scCGS1, 0, "ls", 1001, 42); ev.Tags["root_id"] != real.Tags["source_anchor_id"] {
		t.Fatalf("genuine login did not bind: %v", ev.Tags)
	}
}

// OpenSSH >= 9.8: the process that logs "Accepted" is sshd-session.
func TestSSHDSessionTagAndImageBind(t *testing.T) {
	e := newSCEnv(t)
	e.procAs(400, 1, scCGSshd, "sshd", "/usr/sbin/sshd", 0)
	e.procAs(500, 400, scCGSshd, "sshd-session", "/usr/lib/openssh/sshd-session", 0)
	login := e.identity(forgedLine(500, "sshd-session", "alice", "203.0.113.7"))
	if login.Tags["source_anchor_id"] == "" || login.Tags["login_unverified"] != "" {
		t.Fatalf("sshd-session login refused: %v", login.Tags)
	}
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	sh := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	if sh.Tags["root_id"] != login.Tags["source_anchor_id"] {
		t.Fatalf("not bound: %v", sh.Tags)
	}
	if sh.Tags["session_age_s"] == "" {
		t.Errorf("session_age_s tag missing on a session-rooted event: %v", sh.Tags)
	}
}

// A process that started AFTER the log line was read cannot be the process
// that logged it.
func TestLoginLineNamingProcessStartedAfterLineIsRefused(t *testing.T) {
	e := newSCEnv(t)
	e.procAs(400, 1, scCGSshd, "sshd", "/usr/sbin/sshd", 0)
	ev, _ := identity.ParseSSHDLine(forgedLine(400, "sshd", "alice", "10.0.0.5"), "h")
	ev.Time = time.Now().Add(-time.Hour)
	e.p.Handle(e.ctx, ev)
	if ev.Tags["source_anchor_id"] != "" || e.p.SessionStats().LoginsRefusedNotSSHD != 1 {
		t.Fatalf("minted for a line older than the process: %+v", e.p.SessionStats().Stats)
	}
}

// Fix 1(d): the attacker names a REAL monitor pid that is visible in ps. Two
// claims for one login: the genuine session is refused (DoS), never mis-bound,
// counted, and a weak-signal alert fires.
func TestForgedLineNamingRealMonitorPIDIsAmbiguousCountedAndAlerted(t *testing.T) {
	e := newSCEnv(t)
	alerts := e.alerts()
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	// forged, pre-auth: names the live monitor 500 (alice is the victim account)
	forged := e.identity(forgedLine(500, "sshd", "alice", "198.51.100.66"))
	if forged.Tags["source_anchor_id"] == "" {
		t.Fatal("a line naming a real sshd pid passes verification (expected)")
	}
	// the genuine line follows for the same pid
	real := e.identity(forgedLine(500, "sshd", "alice", "203.0.113.7"))
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	shell := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	for _, a := range []string{forged.Tags["source_anchor_id"], real.Tags["source_anchor_id"]} {
		if shell.Tags["root_id"] == a || e.rootOfSession(shell) == a {
			t.Fatalf("victim shell bound to %s (forged=%s real=%s): %v", a, forged.Tags["source_anchor_id"], real.Tags["source_anchor_id"], shell.Tags)
		}
	}
	st := e.p.SessionStats()
	if st.LoginsAmbiguousForgerySuspected != 1 || st.SessionsBound != 0 {
		t.Fatalf("counters: %+v", st.Stats)
	}
	var fa int
	for _, a := range *alerts {
		if a.RuleID == "identity.ssh_login_forgery_suspected" {
			fa++
		}
	}
	if fa != 1 {
		t.Fatalf("forgery alerts=%d", fa)
	}
}

func (e *scEnv) rootOfSession(ev model.Event) string {
	id, _ := proctree.IdentityFromEvent(ev)
	src, _ := e.tree.SourceOfProcess(id, ev.CGroupID)
	if src == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(src), 10)
}

// The forged line wins the race (pre-auth, the genuine line is delayed past the
// session start) so the shell is bound to the forged anchor; the genuine line
// then arrives: the binding is revoked, the live nodes lose the forged root.
func TestSecondClaimRevokesForgedBindingFromLiveNodes(t *testing.T) {
	e := newSCEnv(t)
	alerts := e.alerts()
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	forged := e.identity(forgedLine(500, "sshd", "alice", "198.51.100.66"))
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	shell := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	if e.rootOfSession(shell) != forged.Tags["source_anchor_id"] {
		t.Fatalf("setup: forged line should bind the only claim: %v", shell.Tags)
	}
	e.identity(forgedLine(500, "sshd", "alice", "203.0.113.7")) // the genuine line, late
	if r := e.rootOfSession(shell); r != "" {
		t.Fatalf("forged root %s still on the live shell after the second claim", r)
	}
	later := e.proc(true, 520, 510, scCGS1, 0, "id", 1001, 42)
	if later.Tags["root_type"] == "ssh" {
		t.Fatalf("later command still rooted: %v", later.Tags)
	}
	if st := e.p.SessionStats(); st.SessionsRevoked != 1 || st.LoginsAmbiguousForgerySuspected != 1 {
		t.Fatalf("%+v", st.Stats)
	}
	if len(*alerts) != 1 {
		t.Fatalf("alerts=%d", len(*alerts))
	}
}

// Fix 6: a sudo whose process the graph never saw must not borrow an anchor by
// name. Two concurrent logins of one user make the by-name guess wrong.
func TestSudoOfUnknownProcessIsMintedAsRootNotGuessedByName(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(false, 600, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	a := e.identity(forgedLine(500, "sshd", "alice", "203.0.113.7"))
	b := e.identity(forgedLine(600, "sshd", "alice", "203.0.113.8"))
	if a.Tags["source_anchor_id"] == "" || b.Tags["source_anchor_id"] == "" {
		t.Fatal("setup")
	}
	// `sudo true` by one of alice's sessions, exited before the log line was read
	log := e.identity("Nov 29 10:00:05 h sudo[7777]:   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true")
	for _, an := range mustList(t, e.store) {
		if an.Kind == source.KindSudo && an.ParentAnchorID != 0 {
			t.Fatalf("sudo anchor parented by name to %d (guess between two live logins)", an.ParentAnchorID)
		}
	}
	if log.Tags["root_type"] == "ssh" {
		t.Fatalf("sudo rooted at an ssh anchor by guess: %v", log.Tags)
	}
	if st := e.p.SessionStats(); st.SudoAnchorUnparented != 1 {
		t.Fatalf("sudo_anchor_unparented=%d", st.SudoAnchorUnparented)
	}
}

// Fix 5: the hot causal graph carries the session root (ByLineage finds it),
// for a login-first exec and for a retro-attached live node.
func TestHotGraphLineageFollowsSessionRoot(t *testing.T) {
	e := newSCEnv(t)
	hg := hotgraph.New(hotgraph.Options{MaxNodes: 1024})
	cache := canonical.NewProcKeyCache(canonical.CacheOptions{})
	e.p.HotGraph, e.p.ProcKeys = hg, cache
	for _, pid := range []uint32{400, 500, 510, 520, 610} {
		cache.Put(canonical.ProcKey{PID: pid, StartTicks: uint64(pid) * 10})
	}
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	login := e.identity(forgedLine(500, "sshd", "alice", "203.0.113.7"))
	anchor := lineage.LineageID(parseUint(login.Tags["source_anchor_id"]))
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42) // login-first: bound on the exec
	if n, ok := hg.Get(canonical.ProcKey{PID: 510, StartTicks: 5100}); !ok || n.LineageID != anchor {
		t.Fatalf("login-first shell hot lineage=%v ok=%v want %d", n.LineageID, ok, anchor)
	}
	// late login: shell 610 exists (pending) before its login line
	e.proc(false, 600, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	cache.Put(canonical.ProcKey{PID: 600, StartTicks: 6000})
	e.proc(false, 610, 600, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(true, 610, 600, scCGS2, 0, "bash", 1002, 43)
	if n, _ := hg.Get(canonical.ProcKey{PID: 610, StartTicks: 6100}); n.LineageID != 0 {
		t.Fatalf("pending shell already has lineage %d", n.LineageID)
	}
	late := e.identity(forgedLine(600, "sshd", "bob", "203.0.113.8"))
	lanchor := lineage.LineageID(parseUint(late.Tags["source_anchor_id"]))
	if n, _ := hg.Get(canonical.ProcKey{PID: 610, StartTicks: 6100}); n.LineageID != lanchor || lanchor == 0 {
		t.Fatalf("retro-attached shell hot lineage=%d want %d", n.LineageID, lanchor)
	}
	if len(hg.ByLineage(anchor)) == 0 || len(hg.ByLineage(lanchor)) == 0 {
		t.Fatal("ByLineage misses the session")
	}
}
