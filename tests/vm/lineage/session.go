//go:build linux && xhelix_vm

// P2b-D session chains (docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md
// §8.1 row D). The guest is busybox-only: no sshd, logind or PAM. The login
// path is SIMULATED as faithfully as a guest allows:
//
//	scmon   "sshd [priv]" monitor: born (CLONE_INTO_CGROUP) in an sshd.service
//	        cgroup; the harness feeds the REAL identity parser
//	        (sensors/identity.ParseSSHDLine) a synthetic "Accepted ..." line
//	        carrying its pid, through the same channel the sensors use, so the
//	        ssh anchor is minted by the production pipeline/minter path.
//	scpriv  privsep child: sets ITS OWN loginuid via /proc/self/loginuid (the
//	        kernel assigns a fresh sessionid, exactly what pam_loginuid does),
//	        then moves itself into a session-N.scope cgroup (PAM/logind move),
//	        then either execs the shell in place (cgroup moved between fork and
//	        exec = case "child moved") or forks it (parent moved before fork =
//	        case "parent moved").
//	scshell -> scsudo -> /bin/busybox id: the "login shell", a setuid-less
//	        "sudo" and the command; they inherit the audit session unchanged.
//
// NOT exercised (no such software in the guest): real sshd privsep/monitor
// process layout, real pam_loginuid/pam_systemd, real logind scope creation,
// real sudo/su log lines, sshd's syslog timing.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/sensors/identity"
)

// task->loginuid/sessionid are per-TASK (thread) values copied at clone().
// /proc/self/loginuid may only be written by the thread-group leader, and
// fork/exec inherit the CALLING thread's values; a Go goroutine hopping to
// another OS thread would silently lose the session (a real sshd is
// single-threaded). Pin the main goroutine to the main thread: the roles run
// there. Found the hard way: s3 intermittently had no audit session.
func init() { runtime.LockOSThread() }

const (
	scDir     = "/tmp/sc"
	scCgRoot  = "/sys/fs/cgroup"
	scSshdCG  = "sshd.service"
	scBobUID  = 1002
	scAliceID = 1001
)

func scPath(tag, name string) string { return filepath.Join(scDir, tag+"."+name) }
func scTouch(tag, name string)       { _ = os.WriteFile(scPath(tag, name), []byte("1"), 0o600) }
func scExists(tag, name string) bool { _, err := os.Stat(scPath(tag, name)); return err == nil }
func scWait(tag, name string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if scExists(tag, name) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// scWriteAtomic publishes content with rename so a reader that sees the file
// never sees it empty.
func scWriteAtomic(path string, b []byte) {
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func scPIDFile(tag, role string) {
	scWriteAtomic(scPath(tag, role+".pid"), []byte(strconv.Itoa(os.Getpid())))
}
func scReadPID(tag, role string, d time.Duration) int {
	if !scWait(tag, role+".pid", d) {
		return 0
	}
	b, _ := os.ReadFile(scPath(tag, role+".pid"))
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func scMoveCgroup(name string) error {
	return os.WriteFile(filepath.Join(scCgRoot, name, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o600)
}

// scSelf is the ORIGINAL fixture binary. The monitor runs from a copy named
// sshd (see scMonBin); every other role must run from the original so the
// shell/sudo/priv processes do not look like sshd to the login verification.
func scSelf() string {
	if v := os.Getenv("SC_SELF"); v != "" {
		return v
	}
	return os.Args[0]
}

func scRole(role string) *exec.Cmd {
	c := exec.Command(scSelf())
	c.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE="+role)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c
}

func scEnvRole(role string) []string {
	env := []string{}
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "XHELIX_LINEAGE_ROLE=") {
			env = append(env, e)
		}
	}
	return append(env, "XHELIX_LINEAGE_ROLE="+role)
}

// sessionRole runs one fixture role; the tag/uid/scope/mode come from the environment.
func sessionRole(role string) {
	tag := os.Getenv("SC_TAG")
	exitName := "exit"
	switch role {
	case "scmon":
		scPIDFile(tag, "mon")
		if !scWait(tag, "go", 30*time.Second) {
			return
		}
		c := scRole("scpriv")
		if err := c.Start(); err != nil {
			fmt.Printf("SC_ERR mon start priv: %v\n", err)
			return
		}
		go func() { _ = c.Wait() }()
		scWait(tag, exitName, 60*time.Second)
	case "scpriv":
		scPIDFile(tag, "priv")
		if uid := os.Getenv("SC_UID"); uid != "" {
			if err := os.WriteFile("/proc/self/loginuid", []byte(uid), 0o600); err != nil {
				fmt.Printf("SC_ERR loginuid write: %v\n", err)
				scTouch(tag, "loginuid.failed")
				return
			}
		}
		if os.Getenv("SC_MODE") == "intocg" {
			// No move of this process: the child is placed straight into the
			// scope at fork (CLONE_INTO_CGROUP), so the parent's cgroup at fork
			// time differs from the child's. Must NOT link.
			fd, err := os.Open(filepath.Join(scCgRoot, os.Getenv("SC_SCOPE")))
			if err != nil {
				fmt.Printf("SC_ERR open scope: %v\n", err)
				return
			}
			c := scRole("scshell")
			c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(fd.Fd())}
			if err := c.Start(); err != nil {
				fmt.Printf("SC_ERR priv start shell into cgroup: %v\n", err)
				return
			}
			_ = c.Wait()
			return
		}
		if err := scMoveCgroup(os.Getenv("SC_SCOPE")); err != nil {
			fmt.Printf("SC_ERR cgroup move: %v\n", err)
			return
		}
		if os.Getenv("SC_MODE") == "exec" {
			// the shell replaces this process: the cgroup moved between its fork and its exec
			_ = syscall.Exec(scSelf(), []string{scSelf()}, scEnvRole("scshell"))
			fmt.Println("SC_ERR exec shell failed")
			return
		}
		c := scRole("scshell")
		if err := c.Start(); err != nil {
			fmt.Printf("SC_ERR priv start shell: %v\n", err)
			return
		}
		_ = c.Wait()
	case "scforge":
		// A process that was never under sshd forges its own loginuid. An unset
		// loginuid may be written once without privilege; it gets a fresh sessionid.
		scPIDFile(tag, "forge")
		if err := os.WriteFile("/proc/self/loginuid", []byte(os.Getenv("SC_UID")), 0o600); err != nil {
			fmt.Printf("SC_ERR forge loginuid: %v\n", err)
			scTouch(tag, "loginuid.failed")
			return
		}
		_ = syscall.Exec(scSelf(), []string{scSelf()}, scEnvRole("scshell"))
	case "scshell":
		scPIDFile(tag, "shell")
		c := scRole("scsudo")
		if err := c.Start(); err != nil {
			fmt.Printf("SC_ERR shell start sudo: %v\n", err)
			return
		}
		go func() { _ = c.Wait() }()
		scWait(tag, exitName, 60*time.Second)
	case "scsudo":
		scPIDFile(tag, "sudo")
		if !scWait(tag, "sudo.go", 30*time.Second) {
			return
		}
		c := exec.Command("/bin/busybox", "id")
		c.Stdout = nil
		if err := c.Start(); err != nil {
			fmt.Printf("SC_ERR sudo start id: %v\n", err)
			return
		}
		scWriteAtomic(scPath(tag, "id.pid"), []byte(strconv.Itoa(c.Process.Pid)))
		_ = c.Wait()
		scWait(tag, exitName, 60*time.Second)
	}
}

// ---------------------------------------------------------------- harness

// scAncestry records each exec event's ancestry at the moment it was handled
// (a short-lived `id` is gone from the graph by the time the checks run).
var (
	scCapture  atomic.Bool
	scAncestry sync.Map // pid -> []model.ProcNode (latest exec)
)

func scRecordAncestry(tree *proctree.Graph, ev model.Event) {
	if ev.Tags["kind"] == "proc_spawn" {
		scAncestry.Store(int(ev.PID), tree.Ancestors(ev.PID, 0))
	}
}

type scSession struct {
	tag, user string
	uid       int
	pids      map[string]int // mon, priv/forge, shell, sudo, id
	anchor    string         // ssh anchor id stamped on the login event
	loginEv   model.Event
	sudoEv    model.Event
	lateLogin bool
	expectSSH bool
	cmd       *exec.Cmd
	audit     string
	monName   string // image basename of the "sshd monitor": sshd (default) or sshd-session
}

type scHarness struct {
	col    *collector
	out    chan model.Event
	tree   *proctree.Graph
	store  *source.Store
	failed *bool
	cgFD   *os.File
	port   int
}

func (h *scHarness) check(name string, ok bool, detail string) {
	check("session_"+name, ok, detail, h.failed)
}

func (h *scHarness) wait(d time.Duration, m func(model.Event) bool) (model.Event, bool) {
	return h.col.wait(d, m)
}

func isIdentity(sensor, srcPort string) func(model.Event) bool {
	return func(ev model.Event) bool { return ev.Sensor == sensor && ev.Tags["src_port"] == srcPort }
}

// scMonBin installs a copy of this fixture under the name sshd / sshd-session so
// the monitor's kernel-observed image basename is what the login verification
// (pkg/pipeline verifySSHLogin) requires. Running as uid 0 in the guest.
func scMonBin(name string) (string, error) {
	dst := filepath.Join(scDir, name)
	if _, err := os.Stat(dst); err == nil {
		return dst, nil
	}
	src, err := os.Open(os.Args[0])
	if err != nil {
		return "", err
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		return "", err
	}
	return dst, out.Close()
}

// startMon launches the "sshd monitor" inside the sshd.service cgroup.
func (h *scHarness) startMon(s *scSession, mode, scope string, setLogin bool) bool {
	if s.monName == "" {
		s.monName = "sshd"
	}
	bin, err := scMonBin(s.monName)
	if err != nil {
		fmt.Printf("SC_ERR install %s: %v\n", s.monName, err)
		return false
	}
	c := exec.Command(bin)
	c.Env = append(os.Environ(), "SC_SELF="+scSelf(), "XHELIX_LINEAGE_ROLE=scmon", "SC_TAG="+s.tag, "SC_SCOPE="+scope, "SC_MODE="+mode)
	if setLogin {
		c.Env = append(c.Env, "SC_UID="+strconv.Itoa(s.uid))
	}
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(h.cgFD.Fd())}
	if err := c.Start(); err != nil {
		fmt.Printf("SC_ERR start mon %s: %v\n", s.tag, err)
		return false
	}
	s.cmd = c
	s.pids["mon"] = c.Process.Pid
	_, ok := h.wait(5*time.Second, isKind(s.pids["mon"], "ebpf.proc", "proc_spawn"))
	return ok
}

// login feeds the production sshd parser a synthetic "Accepted" line for the
// monitor's pid and waits until the pipeline has handled it.
func (h *scHarness) login(s *scSession) bool {
	h.port++
	port := strconv.Itoa(40000 + h.port)
	tag := s.monName
	if tag == "" {
		tag = "sshd"
	}
	line := fmt.Sprintf("Nov 29 10:00:00 vm %s[%d]: Accepted publickey for %s from 203.0.113.%d port %s ssh2", tag, s.pids["mon"], s.user, 10+h.port, port)
	ev, ok := identity.ParseSSHDLine(line, "vm")
	if !ok {
		return false
	}
	h.out <- ev
	got, ok := h.wait(5*time.Second, isIdentity("identity.sshd", port))
	s.loginEv, s.anchor = got, got.Tags["source_anchor_id"]
	return ok && s.anchor != ""
}

// run drives the rest of the chain after the monitor was told to go.
func (h *scHarness) collect(s *scSession, privRole string) {
	s.pids[privRole] = scReadPID(s.tag, "priv", 8*time.Second)
	s.pids["shell"] = scReadPID(s.tag, "shell", 8*time.Second)
	s.pids["sudo"] = scReadPID(s.tag, "sudo", 8*time.Second)
	if s.pids["sudo"] != 0 {
		_, _ = h.wait(5*time.Second, isKind(s.pids["sudo"], "ebpf.proc", "proc_spawn"))
	}
}

func (h *scHarness) sudoAndID(s *scSession, user string) {
	if s.pids["sudo"] == 0 {
		return
	}
	line := fmt.Sprintf("Nov 29 10:00:05 vm sudo[%d]:   %s : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/busybox id", s.pids["sudo"], user)
	ev, ok := identity.ParseSSHDLine(line, "vm")
	if ok {
		h.out <- ev
		s.sudoEv, _ = h.wait(5*time.Second, func(e model.Event) bool {
			return e.Sensor == "identity.sudo" && int(e.PID) == s.pids["sudo"]
		})
	}
	scTouch(s.tag, "sudo.go")
	s.pids["id"] = scReadPID(s.tag, "id", 8*time.Second)
	if s.pids["id"] != 0 {
		_, _ = h.wait(5*time.Second, isKind(s.pids["id"], "ebpf.proc", "proc_spawn"))
	}
}

func lastEv(c *collector, pid int, sensor, kind string) (model.Event, bool) {
	return c.find(isKind(pid, sensor, kind))
}

func runSessions(col *collector, out chan model.Event, tree *proctree.Graph, p *pipeline.Pipeline, store *source.Store, failed *bool) {
	_ = os.MkdirAll(scDir, 0o700)
	scCapture.Store(true)
	defer scCapture.Store(false)
	for _, n := range []string{scSshdCG, "session-1.scope", "session-2.scope", "session-3.scope", "session-4.scope"} {
		if err := os.Mkdir(filepath.Join(scCgRoot, n), 0o755); err != nil && !os.IsExist(err) {
			fmt.Printf("SESSION_SETUP_FAILED mkdir cgroup %s: %v\n", n, err)
			check("session_setup", false, err.Error(), failed)
			return
		}
	}
	cgFD, err := os.Open(filepath.Join(scCgRoot, scSshdCG))
	if err != nil {
		check("session_setup", false, err.Error(), failed)
		return
	}
	defer cgFD.Close()
	h := &scHarness{col: col, out: out, tree: tree, store: store, failed: failed, cgFD: cgFD}

	// Audit support probe: can this guest set a loginuid at all?
	probe := exec.Command("/bin/busybox", "sh", "-c", "echo 4242 > /proc/self/loginuid && cat /proc/self/sessionid")
	pb, perr := probe.CombinedOutput()
	fmt.Printf("SESSION_INFO audit_probe err=%v out=%q\n", perr, strings.TrimSpace(string(pb)))
	if perr != nil {
		check("audit_available", false, "guest kernel cannot set loginuid: "+strings.TrimSpace(string(pb)), failed)
		return
	}

	mk := func(tag, user string, uid int) *scSession {
		return &scSession{tag: tag, user: user, uid: uid, pids: map[string]int{}, expectSSH: true}
	}
	s1, s2, s3 := mk("s1", "alice", scAliceID), mk("s2", "bob", scBobUID), mk("s3", "alice", scAliceID)
	s2.monName = "sshd-session" // OpenSSH >= 9.8 tag and image name

	// s1: alice, login line BEFORE the session, shell exec'd in place.
	ok1 := h.startMon(s1, "exec", "session-1.scope", true) && h.login(s1)
	scTouch(s1.tag, "go")
	h.collect(s1, "priv")
	h.sudoAndID(s1, "alice")
	// s2: bob, concurrent, shell forked (parent moved before fork).
	ok2 := h.startMon(s2, "fork", "session-2.scope", true) && h.login(s2)
	scTouch(s2.tag, "go")
	h.collect(s2, "priv")
	h.sudoAndID(s2, "bob")
	// s3: alice again, concurrent with s1; the login line arrives AFTER the
	// shell exec (tail latency). A forger (loginuid=alice, not under sshd)
	// runs inside the same window, before the login line is handled.
	s3.lateLogin = true
	ok3 := h.startMon(s3, "exec", "session-3.scope", true)
	scTouch(s3.tag, "go")
	h.collect(s3, "priv")
	forge := &scSession{tag: "n2", user: "alice", uid: scAliceID, pids: map[string]int{}}
	fc := exec.Command(os.Args[0])
	fc.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=scforge", "SC_TAG=n2", "SC_UID="+strconv.Itoa(scAliceID))
	fc.Stdout, fc.Stderr = os.Stdout, os.Stderr
	_ = fc.Start()
	forge.pids["priv"] = fc.Process.Pid
	forge.pids["shell"] = scReadPID("n2", "shell", 8*time.Second)
	forge.pids["sudo"] = scReadPID("n2", "sudo", 8*time.Second)
	if forge.pids["sudo"] != 0 {
		_, _ = h.wait(5*time.Second, isKind(forge.pids["sudo"], "ebpf.proc", "proc_spawn"))
	}
	pendingSeen := false
	if ev, ok := lastEv(col, s3.pids["priv"], "ebpf.proc", "proc_spawn"); ok {
		pendingSeen = ev.Tags["session_state"] == "pending"
	}
	ok3 = ok3 && h.login(s3)
	h.sudoAndID(s3, "alice")
	h.sudoAndID(forge, "alice")
	// n1: a chain with no audit session at all (cron/systemd-like).
	n1 := &scSession{tag: "n1", pids: map[string]int{}}
	nc := exec.Command(os.Args[0])
	nc.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=scshell", "SC_TAG=n1")
	nc.Stdout, nc.Stderr = os.Stdout, os.Stderr
	_ = nc.Start()
	n1.pids["shell"] = nc.Process.Pid
	n1.pids["sudo"] = scReadPID("n1", "sudo", 8*time.Second)
	if n1.pids["sudo"] != 0 {
		_, _ = h.wait(5*time.Second, isKind(n1.pids["sudo"], "ebpf.proc", "proc_spawn"))
	}
	scTouch("n1", "sudo.go")
	n1.pids["id"] = scReadPID("n1", "id", 8*time.Second)
	if n1.pids["id"] != 0 {
		_, _ = h.wait(5*time.Second, isKind(n1.pids["id"], "ebpf.proc", "proc_spawn"))
	}
	// n3: a real login whose shell is placed into the scope by CLONE_INTO_CGROUP
	// (parent cgroup at fork != child cgroup): the parent EDGE must NOT be
	// created (the cgroup tolerance never applies to a new spawn). The root
	// still arrives through the kernel audit session, which is independent of
	// cgroup placement (a stray descendant of the sshd monitor in the same audit
	// session proves ancestry), so the shell carries ONLY carol's own anchor.
	n3 := mk("n3", "carol", 1003)
	n3.expectSSH = false
	scopeBefore := p.SessionStats().ScopeRejected
	okN3 := h.startMon(n3, "intocg", "session-4.scope", true) && h.login(n3)
	scTouch(n3.tag, "go")
	h.collect(n3, "priv")
	h.sudoAndID(n3, "carol")
	time.Sleep(400 * time.Millisecond) // let the handler drain

	h.check("setup", ok1 && ok2 && ok3 && okN3, fmt.Sprintf("s1=%v s2=%v s3=%v mon pids %d/%d/%d", ok1, ok2, ok3, s1.pids["mon"], s2.pids["mon"], s3.pids["mon"]))
	// per-session assertions
	anchors := map[string]string{s1.tag: s1.anchor, s2.tag: s2.anchor, s3.tag: s3.anchor}
	h.check("anchors_distinct", s1.anchor != "" && s1.anchor != s2.anchor && s1.anchor != s3.anchor && s2.anchor != s3.anchor,
		fmt.Sprintf("s1=%s s2=%s s3=%s", s1.anchor, s2.anchor, s3.anchor))
	for _, s := range []*scSession{s1, s2, s3} {
		h.verifyChain(s, tree)
	}
	// cross-session: every audit-session event of every session carries its
	// own anchor or none (a pending event of the late-login session); never
	// another session's.
	cross, rooted, pend, total := 0, 0, 0, 0
	sessionOfAnchor := map[string]string{}
	for tag, a := range anchors {
		sessionOfAnchor[a] = tag
	}
	seen := map[string]bool{}
	for _, s := range []*scSession{s1, s2, s3} {
		for _, pid := range s.pids {
			if pid == s.pids["mon"] || seen[strconv.Itoa(pid)] {
				continue
			}
			seen[strconv.Itoa(pid)] = true
			for _, ev := range col.snapshot() {
				if int(ev.PID) != pid || ev.Tags["audit_sessionid"] == "" {
					continue
				}
				total++
				r := ev.Tags["root_id"]
				switch {
				case r == anchors[s.tag]:
					rooted++
				case ev.Tags["session_state"] == "pending" && r == "0":
					pend++
				default:
					if other, ok := sessionOfAnchor[r]; ok && other != s.tag {
						cross++
					}
				}
			}
		}
	}
	fmt.Printf("SESSION_CROSS_SESSION_ROOTS=%d (events with an audit session in s1/s2/s3: %d, own ssh root: %d, pending-at-handling (late login, no root): %d)\n", cross, total, rooted, pend)
	h.check("cross_session_roots_zero", cross == 0 && total > 0, fmt.Sprintf("cross=%d total=%d rooted=%d pending=%d", cross, total, rooted, pend))
	h.check("every_session_event_rooted_or_pending", rooted+pend == total && total > 0 && pend > 0, fmt.Sprintf("rooted=%d pending=%d total=%d", rooted, pend, total))
	// late-login retro attach: the live nodes of the late session carry the root
	retroOK := true
	for _, role := range []string{"shell", "sudo"} {
		ev, _ := lastEv(col, s3.pids[role], "ebpf.proc", "proc_spawn")
		id, ok := proctree.IdentityFromEvent(ev)
		src, _ := tree.SourceOfProcess(id, ev.CGroupID)
		retroOK = retroOK && ok && strconv.FormatUint(uint64(src), 10) == s3.anchor
	}
	h.check("late_login_retro_attached_live_nodes", retroOK, fmt.Sprintf("s3 anchor=%s", s3.anchor))
	h.check("late_login_was_pending_then_bound", s3.lateLogin && pendingSeen, fmt.Sprintf("pending_seen=%v", pendingSeen))
	// negatives
	for _, n := range []*scSession{forge, n1} {
		bad := 0
		for _, role := range []string{"priv", "shell", "sudo", "id"} {
			pid := n.pids[role]
			if pid == 0 {
				continue
			}
			for _, ev := range col.snapshot() {
				if int(ev.PID) == pid && ev.Tags["root_type"] == "ssh" {
					bad++
				}
			}
		}
		h.check("negative_"+n.tag+"_no_ssh_root", bad == 0 && n.pids["shell"] != 0 && n.pids["id"] != 0,
			fmt.Sprintf("ssh_rooted_events=%d shell=%d id=%d", bad, n.pids["shell"], n.pids["id"]))
	}
	// n3: no edge across the cgroup at fork, so the shell is a node with no parent
	nsh, _ := scAncestry.Load(n3.pids["shell"])
	nAnc, _ := nsh.([]model.ProcNode)
	h.check("n3_clone_into_cgroup_no_edge_created", len(nAnc) == 1 && p.SessionStats().ScopeRejected > scopeBefore,
		fmt.Sprintf("shell_ancestors=%d scope_rejected %d->%d", len(nAnc), scopeBefore, p.SessionStats().ScopeRejected))
	n3bad, n3own := 0, 0
	for _, role := range []string{"shell", "sudo", "id"} {
		ev, _ := lastEv(col, n3.pids[role], "ebpf.proc", "proc_spawn")
		switch ev.Tags["root_id"] {
		case n3.anchor:
			n3own++
		case s1.anchor, s2.anchor, s3.anchor:
			n3bad++
		}
	}
	h.check("n3_root_is_own_anchor_never_another_session", n3own == 3 && n3bad == 0 && n3.anchor != "", fmt.Sprintf("own=%d foreign=%d", n3own, n3bad))
	// the forger's sudo anchor must not borrow alice's ssh anchor by name
	var forgeParent uint64 = 1
	if sa, perr := strconv.ParseUint(forge.sudoEv.Tags["source_anchor_id"], 10, 64); perr == nil {
		if as, err := h.store.List(ctxBG(), 100); err == nil {
			for _, a := range as {
				if uint64(a.ID) == sa {
					forgeParent = uint64(a.ParentAnchorID)
				}
			}
		}
	}
	h.check("negative_n2_sudo_anchor_not_parented_by_name", forgeParent == 0 && forge.sudoEv.Tags["root_type"] != "ssh",
		fmt.Sprintf("parent=%d root_type=%q", forgeParent, forge.sudoEv.Tags["root_type"]))
	// counters, read the way `xhelixctl session stats` reads them. The join
	// window is lowered to 6s in this fixture: wait it out so pending sessions
	// (the forger, the audit probe, ...) are finalised.
	time.Sleep(7 * time.Second)
	st := p.SessionStats()
	js, _ := json.Marshal(st)
	fmt.Printf("SESSION_STATS %s\n", js)
	loginFirst := 0
	for _, s := range []*scSession{s1, s2} {
		for _, role := range []string{"shell", "sudo", "id"} {
			if ev, ok := lastEv(col, s.pids[role], "ebpf.proc", "proc_spawn"); ok && ev.Tags["root_id"] == s.anchor {
				loginFirst++
			}
		}
	}
	fmt.Printf("SESSION_RATIO login_first_sessions=%d/6 ssh_root_ratio_all=%.4f (with_root=%d rooted_late=%d ssh_origin_unbound=%d: the late-login session and the forger are in the denominator on purpose) unbound_non_ssh=%d\n",
		loginFirst, st.SSHRootRatio, st.CommandsWithSSHRoot, st.CommandsRootedLate, st.CommandsSSHOriginUnbound, st.CommandsUnbound)
	h.check("stats_login_first_ratio_is_one", loginFirst == 6, fmt.Sprintf("%d/6", loginFirst))
	h.check("stats_counters_match_ground_truth", st.RatioDefined && st.SessionsBound == 4 && st.CommandsWithSSHRoot == 10 && st.CommandsRootedLate == 2 && st.SessionsPending == 0,
		fmt.Sprintf("with_root=%d (want 10: s1 3 + s2 3 + s3 id 1 + n3 3) rooted_late=%d (want 2: s3 shell+sudo) sessions_bound=%d pending=%d ratio=%.4f", st.CommandsWithSSHRoot, st.CommandsRootedLate, st.SessionsBound, st.SessionsPending, st.SSHRootRatio))
	h.check("stats_cgroup_moves_tolerated", st.CGroupMovesChildMoved >= 2 && st.CGroupMovesParentMoved >= 1,
		fmt.Sprintf("child_moved=%d parent_moved=%d scope_rejected=%d", st.CGroupMovesChildMoved, st.CGroupMovesParentMoved, st.ScopeRejected))
	h.check("stats_forger_refused", st.SessionsNoAncestry == 1 && st.WrongRootRejected == 1 && st.AttachConflicts == 0 && st.SessionsAmbiguous == 0,
		fmt.Sprintf("refused_no_ancestry=%d wrong_root_rejected=%d attach_conflicts=%d ambiguous=%d no_login=%d", st.SessionsNoAncestry, st.WrongRootRejected, st.AttachConflicts, st.SessionsAmbiguous, st.SessionsNoLogin))
	h.forgeryNegatives(p, s1, mk)
	for _, tag := range []string{"s1", "s2", "s3", "s5", "n1", "n2", "n3"} {
		scTouch(tag, "exit")
	}
	time.Sleep(300 * time.Millisecond)
}

// verifyChain asserts the acceptance chain for one session.
func (h *scHarness) verifyChain(s *scSession, tree *proctree.Graph) {
	shellPID := s.pids["shell"]
	if shellPID == 0 {
		h.check(s.tag+"_chain", false, "no shell pid")
		return
	}
	shellEv, _ := lastEv(h.col, shellPID, "ebpf.proc", "proc_spawn")
	sudoEv, _ := lastEv(h.col, s.pids["sudo"], "ebpf.proc", "proc_spawn")
	idEv, _ := lastEv(h.col, s.pids["id"], "ebpf.proc", "proc_spawn")
	chain := s.loginEv.Tags["chain_id"]
	same := chain != "" && s.loginEv.Tags["root_type"] == "ssh" && s.loginEv.Tags["root_id"] == s.anchor
	detail := fmt.Sprintf("anchor=%s chain=%s", s.anchor, chain)
	for name, ev := range map[string]model.Event{"shell": shellEv, "sudo": sudoEv, "id": idEv, "sudo_identity": s.sudoEv} {
		ok := ev.Tags["chain_id"] == chain && ev.Tags["root_id"] == s.anchor && ev.Tags["root_type"] == "ssh"
		if s.lateLogin && (name == "shell" || name == "sudo") {
			// handled before the login line: stamped rootless (pending); the
			// live node is attached retroactively (checked separately)
			ok = ev.Tags["session_state"] == "pending" && ev.Tags["root_id"] == "0"
		}
		same = same && ok
		detail += fmt.Sprintf(" %s(chain=%s root=%s type=%s state=%s)", name, ev.Tags["chain_id"], ev.Tags["root_id"], ev.Tags["root_type"], ev.Tags["session_state"])
	}
	h.check(s.tag+"_ssh_sudo_id_one_chain_root_ssh", same, detail)
	// the shell was really moved out of the sshd cgroup
	monEv, _ := lastEv(h.col, s.pids["mon"], "ebpf.proc", "proc_spawn")
	h.check(s.tag+"_shell_in_other_cgroup_than_sshd", shellEv.CGroupID != 0 && shellEv.CGroupID != monEv.CGroupID,
		fmt.Sprintf("sshd_cgroup=%d shell_cgroup=%d", monEv.CGroupID, shellEv.CGroupID))
	// parent links intact: id -> sudo -> shell -> (priv) -> mon, observed edges
	ancAny, _ := scAncestry.Load(s.pids["id"])
	anc, _ := ancAny.([]model.ProcNode)
	want := []int{s.pids["id"], s.pids["sudo"], s.pids["shell"]}
	if s.pids["priv"] != s.pids["shell"] {
		want = append(want, s.pids["priv"])
	}
	want = append(want, s.pids["mon"])
	okAnc := len(anc) >= len(want)
	edges := ""
	for i := range want {
		if i >= len(anc) || int(anc[i].PID) != want[i] {
			okAnc = false
			break
		}
		edges += anc[i].ParentEdge + ","
		if i < len(want)-1 && anc[i].ParentEdge != "observed" {
			okAnc = false
		}
	}
	h.check(s.tag+"_parent_links_observed", okAnc, fmt.Sprintf("want %v got=%v edges=%s", want, ancPIDs(anc), edges))
	// the sudo anchor is a CHILD scope of the ssh anchor in source.db
	var sudoID, parent uint64
	if as, err := h.store.List(ctxBG(), 100); err == nil {
		sa, _ := strconv.ParseUint(s.sudoEv.Tags["source_anchor_id"], 10, 64)
		for _, a := range as {
			if uint64(a.ID) == sa && a.Kind == source.KindSudo {
				sudoID, parent = uint64(a.ID), uint64(a.ParentAnchorID)
			}
		}
	}
	h.check(s.tag+"_sudo_anchor_child_of_ssh_anchor", sudoID != 0 && strconv.FormatUint(parent, 10) == s.anchor,
		fmt.Sprintf("sudo_anchor=%d parent=%d ssh_anchor=%s", sudoID, parent, s.anchor))
	_ = lineage.LineageID(0)
}

func ctxBG() context.Context { return context.Background() }

func ancPIDs(a []model.ProcNode) []uint32 {
	out := make([]uint32, 0, len(a))
	for _, n := range a {
		out = append(out, n.PID)
	}
	return out
}

// forgeryNegatives feeds forged "Accepted" lines through the SAME path the real
// ones take (identity.ParseSSHDLine -> pipeline -> minter/binder). Nothing in
// the guest can authenticate the log writer, so the pipeline must verify the
// pid against the kernel-observed graph:
//
//	f1  names an observed, root, NON-sshd process      -> not_sshd, no anchor
//	f2  names a pid the graph never saw                -> unknown_pid, no anchor
//	f3  the same words inside another message body     -> not parsed at all
//	f4  names a real sshd monitor twice (genuine+forged) -> both refused, the
//	    victim session is NOT bound to either anchor, counted
func (h *scHarness) forgeryNegatives(p *pipeline.Pipeline, s1 *scSession, mk func(tag, user string, uid int) *scSession) {
	before := p.SessionStats()
	feed := func(line string, port string) (model.Event, bool) {
		ev, ok := identity.ParseSSHDLine(line, "vm")
		if !ok {
			return model.Event{}, false
		}
		h.out <- ev
		got, ok := h.wait(5*time.Second, isIdentity("identity.sshd", port))
		return got, ok
	}
	f1, ok1 := feed(fmt.Sprintf("Nov 29 10:00:00 vm sshd[%d]: Accepted publickey for alice from 198.51.100.1 port 59001 ssh2", s1.pids["shell"]), "59001")
	f2, ok2 := feed("Nov 29 10:00:00 vm sshd[4194000]: Accepted publickey for alice from 198.51.100.2 port 59002 ssh2", "59002")
	_, parsed3 := identity.ParseSSHDLine(fmt.Sprintf("Nov 29 10:00:00 vm mallory: x sshd[%d]: Accepted publickey for alice from 198.51.100.3 port 59003 ssh2", s1.pids["mon"]), "vm")
	mid := p.SessionStats()
	fmt.Printf("SESSION_FORGERY f1(non-sshd observed pid) unverified=%q anchor=%q | f2(unknown pid) unverified=%q anchor=%q | f3(mid-line) parsed=%v\n",
		f1.Tags["login_unverified"], f1.Tags["source_anchor_id"], f2.Tags["login_unverified"], f2.Tags["source_anchor_id"], parsed3)
	h.check("forged_line_non_sshd_pid_mints_nothing", ok1 && f1.Tags["login_unverified"] == "not_sshd" && f1.Tags["source_anchor_id"] == "", fmt.Sprintf("%v", f1.Tags))
	h.check("forged_line_unknown_pid_mints_nothing", ok2 && f2.Tags["login_unverified"] == "unknown_pid" && f2.Tags["source_anchor_id"] == "", fmt.Sprintf("%v", f2.Tags))
	h.check("forged_midline_text_not_parsed", !parsed3, "")
	h.check("forgery_counters_refusals_counted_not_logins", mid.LoginsRefusedNotSSHD == before.LoginsRefusedNotSSHD+1 && mid.LoginsRefusedUnknownPID == before.LoginsRefusedUnknownPID+1 && mid.LoginsTotal == before.LoginsTotal && mid.SessionsBound == before.SessionsBound,
		fmt.Sprintf("not_sshd %d->%d unknown_pid %d->%d logins_total %d->%d bound %d->%d", before.LoginsRefusedNotSSHD, mid.LoginsRefusedNotSSHD, before.LoginsRefusedUnknownPID, mid.LoginsRefusedUnknownPID, before.LoginsTotal, mid.LoginsTotal, before.SessionsBound, mid.SessionsBound))

	// f4: a forged line naming a REAL monitor, next to the genuine line.
	s5 := mk("s5", "alice", scAliceID)
	okMon := h.startMon(s5, "exec", "session-1.scope", true)
	forged := okMon && h.login(s5) // the forged one (same pid, other anchor/ip)
	forgedAnchor := s5.anchor
	genuine := okMon && h.login(s5)
	scTouch(s5.tag, "go")
	h.collect(s5, "priv")
	shell, _ := lastEv(h.col, s5.pids["shell"], "ebpf.proc", "proc_spawn")
	time.Sleep(300 * time.Millisecond)
	after := p.SessionStats()
	bad := shell.Tags["root_id"] == forgedAnchor || shell.Tags["root_id"] == s5.anchor || shell.Tags["root_type"] == "ssh"
	fmt.Printf("SESSION_FORGERY f4(dup claim on real monitor pid %d) forged_anchor=%s genuine_anchor=%s shell_state=%q shell_root=%q forgery_suspected %d->%d\n",
		s5.pids["mon"], forgedAnchor, s5.anchor, shell.Tags["session_state"], shell.Tags["root_id"], mid.LoginsAmbiguousForgerySuspected, after.LoginsAmbiguousForgerySuspected)
	h.check("forged_dup_claim_on_real_monitor_never_binds_victim", forged && genuine && s5.pids["shell"] != 0 && !bad && after.LoginsAmbiguousForgerySuspected == mid.LoginsAmbiguousForgerySuspected+1 && after.SessionsBound == mid.SessionsBound,
		fmt.Sprintf("shell tags=%v bound %d->%d", shell.Tags, mid.SessionsBound, after.SessionsBound))
}
