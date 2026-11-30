package pipeline

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/sessionchain"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/sensors/identity"
)

const (
	scNS     = uint64(4026531836)
	scCGSshd = uint64(100)
	scCGS1   = uint64(201) // session-1.scope
	scCGS2   = uint64(202) // session-2.scope
)

type scEnv struct {
	t     *testing.T
	p     *Pipeline
	store *source.Store
	tree  *proctree.Graph
	ctx   context.Context
	start map[uint32]uint64
}

func newSCEnv(t *testing.T) *scEnv {
	t.Helper()
	store, err := source.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	origins := lineage.NewStore()
	tree := proctree.New(0)
	p := &Pipeline{
		ProcTree:     tree,
		SourceMinter: source.NewMinter(store, lineage.NewMinter(), origins, "h"),
		Origins:      origins,
		Emit:         func(model.Alert) {},
		SessionBinder: sessionchain.New(sessionchain.Config{Window: 30 * time.Second, ResolveUID: func(n string) (uint32, bool) {
			switch n {
			case "alice":
				return 1001, true
			case "bob":
				return 1002, true
			}
			return 0, false
		}}),
	}
	return &scEnv{t: t, p: p, store: store, tree: tree, ctx: context.Background(), start: map[uint32]uint64{}}
}

// proc emits a fork or exec record. parent==0 means a root. audit (login,sid)
// of (AuditUnset,AuditUnset) models a task with no login session.
func (e *scEnv) proc(exec bool, pid, parent uint32, cg, parentCG uint64, comm string, login, sid uint32) model.Event {
	if _, ok := e.start[pid]; !ok {
		e.start[pid] = uint64(len(e.start)+1) * 1_000_000
	}
	ki := &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: e.start[pid], EventBootNS: e.start[pid] + 500, PIDNamespaceID: scNS,
		AuditSessionObserved: true, AuditLoginUID: login, AuditSessionID: sid}
	if parent != 0 {
		ki.ParentStartBootNS, ki.ParentPIDNamespaceID = e.start[parent], scNS
	}
	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev.PID, ev.ParentPID, ev.CGroupID, ev.Comm = pid, parent, cg, comm
	ev.KernelIdentity = ki
	ev.Tags["kind"] = "proc_spawn"
	if comm == "sshd" {
		ev.Image = "/usr/sbin/sshd"
	}
	if !exec {
		ev.Sensor = "ebpf.fork"
		ev.Tags["kind"] = "proc_fork"
		ki.ParentCGroupID = parentCG
	}
	e.p.Handle(e.ctx, ev)
	return ev
}

func (e *scEnv) identity(line string) model.Event {
	ev, ok := identity.ParseSSHDLine(line, "h")
	if !ok {
		e.t.Fatalf("unparsed line %q", line)
	}
	e.p.Handle(e.ctx, ev)
	return ev
}

func chainOf(ev model.Event) (chain, root, rtype string) {
	return ev.Tags["chain_id"], ev.Tags["root_id"], ev.Tags["root_type"]
}

const unset = model.AuditUnset

// The roadmap acceptance: ssh login -> sudo -> `id` on ONE chain, root=ssh,
// parent edges intact, sudo anchor a child scope of the ssh anchor; the shell
// was moved into session-N.scope (cgroup differs from sshd's) before it ran.
func TestSessionChainSSHSudoIDOneChain(t *testing.T) {
	e := newSCEnv(t)
	// sshd listener + privsep process (pid 500 logs "Accepted")
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	loginEv := e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 51234 ssh2")
	anchor := loginEv.Tags["source_anchor_id"]
	if anchor == "" {
		t.Fatal("no ssh anchor minted")
	}
	// session child forked in sshd.service, then moved into session-1.scope by
	// PAM/logind and exec'd the shell with a fresh audit session.
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	shell := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	// shell -> sudo -> id (all keep the session; cgroup stays the scope)
	e.proc(false, 520, 510, scCGS1, scCGS1, "bash", 1001, 42)
	sudoExec := e.proc(true, 520, 510, scCGS1, 0, "sudo", 1001, 42)
	sudoLog := e.identity("Nov 29 10:00:05 h sudo[520]:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id")
	e.proc(false, 530, 520, scCGS1, scCGS1, "sudo", 1001, 42)
	idExec := e.proc(true, 530, 520, scCGS1, 0, "id", 1001, 42)

	c0, r0, t0 := chainOf(loginEv)
	if c0 == "" || t0 != "ssh" || r0 != anchor {
		t.Fatalf("ssh login event not rooted at its anchor: chain=%q root=%q type=%q anchor=%s", c0, r0, t0, anchor)
	}
	for name, ev := range map[string]model.Event{"shell": shell, "sudo exec": sudoExec, "sudo identity": sudoLog, "id": idExec} {
		c, r, ty := chainOf(ev)
		if c != c0 || r != anchor || ty != "ssh" {
			t.Errorf("%s: chain=%q root=%q type=%q, want chain=%q root=%s type=ssh (tags=%v)", name, c, r, ty, c0, anchor, ev.Tags)
		}
		if ev.Tags["learnable"] != "false" {
			t.Errorf("%s: admin shell became learnable", name)
		}
	}
	// parent links intact and observed across the cgroup move
	anc := e.tree.Ancestors(530, 0)
	if len(anc) < 4 || anc[0].PID != 530 || anc[1].PID != 520 || anc[2].PID != 510 || anc[3].PID != 500 {
		t.Fatalf("ancestry broken: %+v", anc)
	}
	for _, a := range anc[:3] {
		if a.ParentEdge != "observed" {
			t.Errorf("edge of pid %d is %q, want observed", a.PID, a.ParentEdge)
		}
	}
	// sudo anchor: minted as a CHILD scope of the ssh anchor in source.db
	sudoAnchor := sudoLog.Tags["source_anchor_id"]
	if sudoAnchor == "" || sudoAnchor == anchor {
		t.Fatalf("sudo anchor %q", sudoAnchor)
	}
	var sid, aid uint64
	for _, a := range mustList(t, e.store) {
		if a.Kind == source.KindSudo {
			sid, aid = uint64(a.ID), uint64(a.ParentAnchorID)
		}
	}
	if sid == 0 || aid == 0 || strconv.FormatUint(aid, 10) != anchor {
		t.Fatalf("sudo anchor parent = %d, want ssh anchor %s", aid, anchor)
	}
	st := e.p.SessionStats()
	if st.CommandsTotal != 3 || st.CommandsWithSSHRoot != 3 || !st.RatioDefined || st.SSHRootRatio != 1 || st.SessionsBound != 1 || st.WrongRootRejected != 0 {
		t.Fatalf("stats %+v", st.Stats)
	}
	if st.CGroupMovesChildMoved != 1 || st.CGroupMovesParentMoved != 0 {
		t.Fatalf("cgroup move counters child=%d parent=%d", st.CGroupMovesChildMoved, st.CGroupMovesParentMoved)
	}
}

// Same journey, but the login line is processed AFTER the shell exec (tail
// latency): the commands are rooted retroactively and the counters agree.
func TestSessionChainLoginLineArrivesAfterShell(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	e.proc(false, 520, 510, scCGS1, scCGS1, "bash", 1001, 42)
	e.proc(true, 520, 510, scCGS1, 0, "ls", 1001, 42)
	if st := e.p.SessionStats(); st.CommandsPending != 2 || st.CommandsWithSSHRoot != 0 {
		t.Fatalf("before login: %+v", st.Stats)
	}
	loginEv := e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 51234 ssh2")
	anchor := lineage.LineageID(parseUint(loginEv.Tags["source_anchor_id"]))
	id510 := proctree.ProcessIdentity{BootID: "boot", PID: 510, StartBootNS: e.start[510], PIDNamespaceID: scNS}
	if p, _ := e.tree.SourceOfProcess(id510, scCGS1); p != anchor {
		t.Fatalf("retro attach missed the shell: %d want %d", p, anchor)
	}
	id520 := proctree.ProcessIdentity{BootID: "boot", PID: 520, StartBootNS: e.start[520], PIDNamespaceID: scNS}
	if p, _ := e.tree.SourceOfProcess(id520, scCGS1); p != anchor {
		t.Fatalf("retro attach missed the child: %d", p)
	}
	if st := e.p.SessionStats(); st.CommandsPending != 0 || st.CommandsWithSSHRoot != 0 || st.CommandsRootedLate != 2 {
		t.Fatalf("after login: %+v", st.Stats)
	}
}

// Two concurrent sessions (alice, bob) and a second alice session never share
// a root; a forged loginuid from a process outside sshd gets none.
func TestSessionChainsDoNotMixAndForgeryGetsNoRoot(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(false, 600, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(false, 700, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	la := e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 1111 ssh2")
	lb := e.identity("Nov 29 10:00:00 h sshd[600]: Accepted password for bob from 203.0.113.8 port 2222 ssh2")
	la2 := e.identity("Nov 29 10:00:00 h sshd[700]: Accepted publickey for alice from 203.0.113.9 port 3333 ssh2")
	// a web-ish service process forges loginuid=1001 (unset -> any value, once)
	e.proc(true, 900, 1, 999, 0, "php-fpm", unset, unset)
	forger := e.proc(true, 901, 900, 999, 0, "sh", 1001, 77)
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(false, 610, 600, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(false, 710, 700, scCGSshd, scCGSshd, "sshd", unset, unset)
	a := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
	b := e.proc(true, 610, 600, scCGS2, 0, "bash", 1002, 43)
	a2 := e.proc(true, 710, 700, 203, 0, "bash", 1001, 44)
	e.proc(false, 511, 510, scCGS1, scCGS1, "bash", 1001, 42)
	a3 := e.proc(true, 511, 510, scCGS1, 0, "whoami", 1001, 42)
	b3 := e.proc(false, 611, 610, scCGS2, scCGS2, "bash", 1002, 43)
	_ = b3
	bchild := e.proc(true, 611, 610, scCGS2, 0, "id", 1002, 43)

	rootOf := func(ev model.Event) string { return ev.Tags["root_id"] }
	ra, rb, ra2 := la.Tags["source_anchor_id"], lb.Tags["source_anchor_id"], la2.Tags["source_anchor_id"]
	if rootOf(a) != ra || rootOf(a3) != ra || rootOf(b) != rb || rootOf(bchild) != rb || rootOf(a2) != ra2 {
		t.Fatalf("session roots wrong: a=%s a3=%s b=%s bchild=%s a2=%s want a=%s b=%s a2=%s", rootOf(a), rootOf(a3), rootOf(b), rootOf(bchild), rootOf(a2), ra, rb, ra2)
	}
	if ra == rb || ra == ra2 || rb == ra2 {
		t.Fatal("anchors not distinct")
	}
	if forger.Tags["root_type"] == "ssh" || forger.Tags["chain_id"] != "" && forger.Tags["root_id"] == ra {
		t.Fatalf("forged session got an ssh root: %v", forger.Tags)
	}
	// a process with no audit session never gets one either
	nos := e.proc(true, 950, 1, 998, 0, "cron", unset, unset)
	if nos.Tags["root_type"] == "ssh" {
		t.Fatalf("no-session process rooted at ssh: %v", nos.Tags)
	}
	st := e.p.SessionStats()
	if st.SessionsBound != 3 || st.SessionsNoAncestry+st.SessionsPending < 1 {
		t.Fatalf("stats %+v", st.Stats)
	}
}

// An old object (no audit fields in the record) must not create any session
// state: the ssh login mints, but nothing attaches and nothing is guessed.
func TestSessionChainOldObjectFallsBackToNothing(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 1111 ssh2")
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	// shell record WITHOUT audit fields
	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	e.start[510] = e.start[510] + 0
	ev.PID, ev.ParentPID, ev.CGroupID, ev.Comm = 510, 500, scCGS1, "bash"
	ev.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: e.start[510], EventBootNS: e.start[510] + 900, PIDNamespaceID: scNS, ParentStartBootNS: e.start[500], ParentPIDNamespaceID: scNS}
	ev.Tags["kind"] = "proc_spawn"
	e.p.Handle(e.ctx, ev)
	if ev.Tags["root_type"] == "ssh" {
		t.Fatalf("rooted without audit evidence: %v", ev.Tags)
	}
	if st := e.p.SessionStats(); st.CommandsTotal != 0 || st.SessionsSeen != 0 {
		t.Fatalf("session state from a record with no audit fields: %+v", st.Stats)
	}
}

// A sudo log line whose process carries no session root must not borrow the
// user's most recent ssh anchor by name when the process is known.
func TestSudoAnchorDoesNotGuessParentByNameForKnownProcess(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 1111 ssh2")
	// alice also runs sudo from a process whose audit session xhelix could not
	// bind (e.g. a console login): known session, no root
	e.proc(true, 960, 1, 997, 0, "bash", 1001, 99)
	log := e.identity("sudo[960]:   alice : TTY=pts/9 ; PWD=/ ; USER=root ; COMMAND=/bin/true")
	for _, a := range mustList(t, e.store) {
		if a.Kind == source.KindSudo && a.ParentAnchorID != 0 {
			t.Fatalf("sudo anchor %d borrowed parent %d by name", a.ID, a.ParentAnchorID)
		}
	}
	if log.Tags["root_type"] == "ssh" {
		t.Fatalf("unrelated sudo rooted at ssh: %v", log.Tags)
	}
}

func mustList(t *testing.T, s *source.Store) []source.Anchor {
	t.Helper()
	l, err := s.List(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The shell inherits the sshd SERVICE's systemd root across the (now tolerated)
// cgroup move; the bound ssh root replaces that launcher root, but a root of
// any other kind is a conflict and is left alone.
func TestSessionRootReplacesOnlySSHLauncherRoot(t *testing.T) {
	for _, tc := range []struct {
		unit     string
		wantSSH  bool
		wantConf uint64
	}{{"ssh.service", true, 0}, {"sshd.service", true, 0}, {"nginx.service", false, 1}} {
		t.Run(tc.unit, func(t *testing.T) {
			e := newSCEnv(t)
			e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
			e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
			launcher := lineage.LineageID(4242)
			e.p.Origins.Put(lineage.Origin{ID: launcher, Type: lineage.RootSystemd, SystemdUnit: tc.unit})
			id500 := proctree.ProcessIdentity{BootID: "boot", PID: 500, StartBootNS: e.start[500], PIDNamespaceID: scNS}
			if e.tree.AttachSessionRoot(id500, scCGSshd, launcher, nil) != proctree.SessionAttachSet {
				t.Fatal("seed launcher root")
			}
			login := e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 1111 ssh2")
			e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
			shell := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42)
			gotSSH := shell.Tags["root_type"] == "ssh" && shell.Tags["root_id"] == login.Tags["source_anchor_id"]
			if gotSSH != tc.wantSSH {
				t.Fatalf("root_type=%q root_id=%s ssh_anchor=%s", shell.Tags["root_type"], shell.Tags["root_id"], login.Tags["source_anchor_id"])
			}
			if st := e.p.SessionStats(); st.AttachConflicts != tc.wantConf {
				t.Fatalf("attach conflicts=%d want %d (%+v)", st.AttachConflicts, tc.wantConf, st.Stats)
			}
			if !tc.wantSSH && shell.Tags["root_id"] != "4242" {
				t.Fatalf("conflicting root was overwritten: %s", shell.Tags["root_id"])
			}
		})
	}
}

// Honest limit, pinned: with no observed fork edge for the child (fork record
// lost) an exec in a different cgroup has no proven ancestry, so the session
// stays unbound instead of being guessed.
func TestSessionChainExecAcrossCGroupWithoutForkEdgeStaysUnbound(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 1111 ssh2")
	shell := e.proc(true, 510, 500, scCGS1, 0, "bash", 1001, 42) // no fork record for 510
	if shell.Tags["root_type"] == "ssh" {
		t.Fatalf("guessed a root without proven ancestry: %v", shell.Tags)
	}
	if st := e.p.SessionStats(); st.SessionsBound != 0 {
		t.Fatalf("bound without ancestry: %+v", st.Stats)
	}
}

// CLONE_INTO_CGROUP: the shell is created directly inside the session scope by
// a parent that stays in the sshd cgroup. The parent's cgroup at fork time
// differs from the child's, so no edge exists, there is no proven ancestry and
// the session must not be bound.
func TestSessionChainCloneIntoCGroupIsNotLinkedOrBound(t *testing.T) {
	e := newSCEnv(t)
	e.proc(true, 400, 1, scCGSshd, 0, "sshd", unset, unset)
	e.proc(false, 500, 400, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.identity("Nov 29 10:00:00 h sshd[500]: Accepted publickey for alice from 203.0.113.7 port 1111 ssh2")
	e.proc(false, 510, 500, scCGSshd, scCGSshd, "sshd", unset, unset)
	e.proc(true, 510, 500, scCGSshd, 0, "sshd", unset, unset)
	// parent (510, cgroup sshd) forks the shell straight into the scope
	fk := e.proc(false, 520, 510, scCGS1, scCGSshd, "bash", 1001, 42)
	sh := e.proc(true, 520, 510, scCGS1, 0, "bash", 1001, 42)
	if fk.Tags["root_type"] == "ssh" || sh.Tags["root_type"] == "ssh" {
		t.Fatalf("rooted across a cgroup-crossing spawn: fork=%v exec=%v", fk.Tags, sh.Tags)
	}
	if anc := e.tree.Ancestors(520, 0); len(anc) != 1 {
		t.Fatalf("edge across cgroups: %+v", anc)
	}
	if st := e.p.SessionStats(); st.SessionsBound != 0 {
		t.Fatalf("bound: %+v", st.Stats)
	}
}

// procAs emits an exec record with an explicit image and uid (forger fixtures).
func (e *scEnv) procAs(pid, parent uint32, cg uint64, comm, image string, uid uint32) model.Event {
	if _, ok := e.start[pid]; !ok {
		e.start[pid] = uint64(len(e.start)+1) * 1_000_000
	}
	ki := &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: e.start[pid], EventBootNS: e.start[pid] + 500, PIDNamespaceID: scNS,
		AuditSessionObserved: true, AuditLoginUID: unset, AuditSessionID: unset}
	if parent != 0 {
		ki.ParentStartBootNS, ki.ParentPIDNamespaceID = e.start[parent], scNS
	}
	ev := model.NewEvent("ebpf.proc", model.SeverityInfo)
	ev.PID, ev.ParentPID, ev.CGroupID, ev.Comm, ev.UID = pid, parent, cg, comm, uid
	ev.KernelIdentity = ki
	ev.Tags["kind"] = "proc_spawn"
	ev.Image = image
	e.p.Handle(e.ctx, ev)
	return ev
}
