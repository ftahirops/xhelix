//go:build linux && xhelix_vm

// P2b-G file chains (docs/CONTAINMENT_THREAT_MODEL_AND_FP_RND_2026-11-29.md
// §8.1 row G, §8.11). The guest is busybox-only: no curl, wget, gcc or package
// manager. The "download" is a fixture process that opens a REAL outbound TCP
// connection (so the writer is genuinely network-active) and then writes a file
// with the real syscalls; the "chmod" and "exec" are real busybox/exec calls by
// other processes. Everything the checks assert is produced by the PRODUCTION
// object (xhelix-progs.o: fentry security_file_open / security_mmap_file /
// security_path_chmod + the exec tracepoint) through the production
// pipeline.Handle; the fixture only records ground truth (pids, start times,
// request ids come from its own spawn/connect events and os.Stat).
//
//	fcdrop   curl-like writer: waits for a go marker, connects out, writes FC_OUT
//	         (copy of /bin/busybox or a tiny script), optionally chmods itself.
//	fcmid    intermediate "shell": waits for a go marker, then runs FC_TARGET.
//	fcworker php-fpm-like serial FastCGI worker (TCP 9002): X_MODE=write writes
//	         X_PATH during the request, after a marker connect to 23000+N.
//
// NOT exercised: real curl/wget/dpkg/pip/gcc, overlayfs/container mounts, a real
// nginx->php-fpm unix hop for a file write (the request root and chain come from
// the P2b-E TCP FastCGI path; ingress ip:port needs the unix hop), heavy write
// load.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/sensors"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

const (
	fcDir      = "/tmp/fc"
	fcBinDir   = "/tmp/fcbin"
	fcNCDir    = "/run/fcnc" // outside every configured class
	fcPort     = 9002        // armed FastCGI port the worker listens on
	fcMarkBase = 23000
	fcRootA    = 9101
	fcRootB    = 9102
	fcRootC    = 9103
	fcRootD    = 9104
	fcRootE    = 9105
	fcRootH    = 9106
	fcRootS1   = 9107 // "previous ssh session" root of the history writer
	fcRootS2   = 9108 // the new login shell's own session root
	fcRootI    = 9109
	fcRootJ    = 9110

	// fcBenignGlob: the canonical-path allowlist entry the guest engine adds so
	// a REAL root-owned image can be proven benign (the gcc-NAMED copy in /tmp
	// must not be).
	fcBenignGlob = "/usr/local/bin/fcbenign-*"
	fcBenignExe  = "/usr/local/bin/fcbenign-gcc"
)

// fcQuiet stops the collector from keeping the 100k file_write events of the
// flood test (the pipeline still handles every one).
var fcQuiet atomic.Bool

func fcRole(role string) {
	switch role {
	case "fcflood":
		fcFloodRole()
	case "fcself":
		fcSelfRole()
	case "fcdrop":
		fcDropRole()
	case "fcmid":
		fcMidRole()
	case "fcworker":
		fcWorkerRole()
	}
}

func fcWaitFile(path string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func fcWritePayload(path, mode string, perm os.FileMode) error {
	var data []byte
	if mode == "script" {
		data = []byte("#!/bin/sh\n/bin/busybox sleep 1\n")
	} else {
		var err error
		if data, err = os.ReadFile("/bin/busybox"); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, perm)
}

// fcSetComm sets the kernel comm (PR_SET_NAME): attacker-controlled by design.
func fcSetComm(name string) {
	b := append([]byte(name), 0)
	_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0)
}

func fcDropRole() {
	if c := os.Getenv("FC_COMM"); c != "" {
		fcSetComm(c)
	}
	if !fcWaitFile(os.Getenv("FC_GO"), 10*time.Second) {
		fmt.Println("FC_DROP_NO_GO")
		return
	}
	var cfd = -1
	if p, _ := strconv.Atoi(os.Getenv("FC_PORT")); p != 0 {
		if fd, err := rqDial(p); err == nil {
			cfd = fd
		}
	}
	perm := os.FileMode(0o644)
	if v := os.Getenv("FC_PERM"); v != "" {
		n, _ := strconv.ParseUint(v, 8, 32)
		perm = os.FileMode(n)
	}
	if err := fcWritePayload(os.Getenv("FC_OUT"), os.Getenv("FC_MODE"), perm); err != nil {
		fmt.Printf("FC_DROP_ERR=%v\n", err)
	}
	if os.Getenv("FC_CHMOD") == "1" {
		_ = os.Chmod(os.Getenv("FC_OUT"), 0o755)
	}
	time.Sleep(100 * time.Millisecond)
	if cfd >= 0 {
		_ = syscall.Close(cfd)
	}
}

// fcFloodRole creates FC_N distinct files under FC_DIR (open for write, no data):
// each new inode is one kernel table insert by THIS writer generation.
func fcFloodRole() {
	if !fcWaitFile(os.Getenv("FC_GO"), 20*time.Second) {
		return
	}
	n, _ := strconv.Atoi(os.Getenv("FC_N"))
	dir := os.Getenv("FC_DIR")
	for i := 0; i < n; i++ {
		fd, err := syscall.Open(dir+"/f"+strconv.Itoa(i), syscall.O_WRONLY|syscall.O_CREAT, 0o644)
		if err != nil {
			fmt.Printf("FC_FLOOD_ERR=%v at %d\n", err, i)
			return
		}
		_ = syscall.Close(fd)
	}
	fmt.Printf("FC_FLOOD_DONE=%d\n", n)
}

// fcSelfRole: write FC_OUT, chmod +x, then execve it IN THE SAME PROCESS (pid
// and start time are kept across execve).
func fcSelfRole() {
	if !fcWaitFile(os.Getenv("FC_GO"), 10*time.Second) {
		return
	}
	out := os.Getenv("FC_OUT")
	if err := fcWritePayload(out, "copy", 0o644); err != nil {
		fmt.Printf("FC_SELF_ERR=%v\n", err)
		return
	}
	_ = os.Chmod(out, 0o755)
	err := syscall.Exec(out, []string{"busybox", "sleep", "1"}, os.Environ())
	fmt.Printf("FC_SELF_EXEC_ERR=%v\n", err)
}

func fcMidRole() {
	if !fcWaitFile(os.Getenv("FC_GO"), 10*time.Second) {
		return
	}
	args := strings.Fields(os.Getenv("FC_ARGS"))
	c := exec.Command(os.Getenv("FC_TARGET"), args...)
	c.Stdout, c.Stderr = nil, nil
	_ = c.Run()
}

func fcWorkerRole() {
	lfd, err := rqListen(fcPort)
	if err != nil {
		fmt.Printf("FC_WORKER_LISTEN_ERR=%v\n", err)
		return
	}
	fmt.Println("FC_WORKER_LISTEN=1")
	for {
		cfd, _, err := syscall.Accept(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		fcServe(cfd)
		_ = syscall.Close(cfd)
	}
}

func fcServe(cfd int) {
	params := map[string]string{}
	var reqID uint16
	for {
		typ, id, content, err := rqReadRecord(cfd)
		if err != nil {
			return
		}
		switch typ {
		case fcgiBegin:
			reqID, params = id, map[string]string{}
		case fcgiParams:
			rqParseParams(content, params)
		case fcgiStdin:
			if len(content) > 0 {
				continue
			}
			n, _ := strconv.Atoi(params["X_N"])
			rqConnect(fcMarkBase + n) // ground-truth effect of THIS request
			if params["X_MODE"] == "write" {
				_ = fcWritePayload(params["X_PATH"], "copy", 0o755)
			}
			if params["X_MODE"] == "exec" {
				// a worker whose request spawns a CHILD that execs a file written
				// by ANOTHER request (the rooted-executor case): the child inherits
				// this request's own root/chain. X_PATH = the dropped file, X_PORT =
				// the local listener the child connects to.
				c := exec.Command(params["X_PATH"], "nc", "-w", "1", "127.0.0.1", params["X_PORT"])
				if err := c.Start(); err == nil {
					t := time.AfterFunc(5*time.Second, func() { _ = c.Process.Kill() })
					_ = c.Wait()
					t.Stop()
				}
			}
			if params["X_MODE"] == "mmap" {
				// a worker mapping a file written by ANOTHER request executable
				// (dlopen-like): an mmap_exec hit BY the worker itself
				if fd, err := syscall.Open(params["X_PATH"], syscall.O_RDONLY, 0); err == nil {
					if m, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE); err == nil {
						_ = syscall.Munmap(m)
					}
					_ = syscall.Close(fd)
				}
			}
			resp := fcgiRec(fcgiStdout, reqID, []byte("ok"))
			resp = append(resp, fcgiRec(fcgiStdout, reqID, nil)...)
			resp = append(resp, fcgiEndRec(reqID)...)
			if _, err := syscall.Write(cfd, resp); err != nil {
				return
			}
			return
		}
	}
}

type fcProc struct {
	cmd   *exec.Cmd
	pid   int
	spawn model.Event
	id    proctree.ProcessIdentity
}

// fcStart starts a role process, waits for its spawn event and (optionally)
// roots it at anchor via the tree, like the other suites root their fixtures.
func fcStart(col *collector, tree *proctree.Graph, role string, anchor lineage.LineageID, env ...string) (*fcProc, bool) {
	c := scRole(role)
	c.Env = append(c.Env, env...)
	if err := c.Start(); err != nil {
		return nil, false
	}
	pr := &fcProc{cmd: c, pid: c.Process.Pid}
	ev, ok := col.wait(8*time.Second, isKind(pr.pid, "ebpf.proc", "proc_spawn"))
	if !ok {
		return pr, false
	}
	pr.spawn = ev
	id, idOK := proctree.IdentityFromEvent(ev)
	pr.id = id
	if anchor != 0 && (!idOK || !tree.AttributeSourceProcess(id, ev.CGroupID, anchor)) {
		return pr, false
	}
	return pr, idOK
}

// fcRes is an exec observed through the sensor, with the executor's causal
// source captured WHILE it was alive (the graph retires exited nodes).
type fcRes struct {
	ev  model.Event
	pid int
	ok  bool
	src lineage.LineageID
	set []lineage.LineageID
}

func (r fcRes) has(id lineage.LineageID) bool {
	for _, m := range r.set {
		if m == id {
			return true
		}
	}
	return false
}

// fcExec execs path directly (a vfork/exec child of the controller), waits for
// the exec record, snapshots the executor's causal source while it still runs
// and then waits for the exit. busybox copies run `sleep 1` so they live.
func fcExec(col *collector, tree *proctree.Graph, path string, args ...string) fcRes {
	c := exec.Command(path, args...)
	if err := c.Start(); err != nil {
		return fcRes{}
	}
	r := fcRes{pid: c.Process.Pid}
	r.ev, r.ok = col.wait(8*time.Second, func(ev model.Event) bool {
		return int(ev.PID) == r.pid && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Image == path
	})
	if r.ok {
		src, cs := tree.SourceOfProcess(mustID(r.ev), r.ev.CGroupID)
		r.src, r.set = src, cs.Slice()
	}
	_ = c.Wait()
	return r
}

func fcGo(name string) string {
	p := fcDir + "/go-" + name
	_ = os.WriteFile(p, []byte("1"), 0o600)
	return p
}

func fcStat(path string) (filechain.Key, bool) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return filechain.Key{}, false
	}
	d := uint64(st.Dev)
	return filechain.Key{Dev: uint32(unix.Major(d))<<20 | uint32(unix.Minor(d))&0xfffff, Ino: uint64(st.Ino)}, true
}

func fcTag(ev model.Event, k string) string { return ev.Tags[k] }

func runFileChain(col *collector, p *pipeline.Pipeline, tree *proctree.Graph, sensor *ebpf.Sensor, failed *bool) {
	chk := func(name string, ok bool, detail string) { check("filechain_"+name, ok, detail, failed) }
	for _, d := range []string{fcDir, fcBinDir, fcNCDir} {
		_ = os.MkdirAll(d, 0o755)
	}
	if p.FileChain == nil {
		chk("setup", false, "pipeline has no file chain engine")
		return
	}
	fcRootOwnChain()
	hk := sensor.Health().FileChain
	chk("kernel_armed", hk != nil && hk.Armed && hk.ClassDirs >= 1 && hk.Hooks["fentry/security_file_open"] == "attached" &&
		hk.Hooks["fentry/security_path_chmod"] == "attached" && hk.Hooks["fentry/security_mmap_file"] == "attached",
		fmt.Sprintf("health=%+v", hk))
	if hk == nil || !hk.Armed {
		return
	}
	// A TCP listener the "download" connects to (genuine outbound flow).
	ln := rqListenAny()
	defer ln.close()

	listenPort := ln.port
	before := p.FileChainStats()

	// ---------------------------------------------------------------------
	// (a)+(c) curl-like writer -> a DIFFERENT process chmod +x -> exec, writer gone
	// ---------------------------------------------------------------------
	outA := fcDir + "/busybox"
	w1, ok := fcStart(col, tree, "fcdrop", fcRootA, "FC_GO="+fcDir+"/go-a", "FC_OUT="+outA, "FC_MODE=copy", "FC_PORT="+strconv.Itoa(listenPort))
	if !ok {
		chk("a_setup", false, "writer not started/rooted")
		return
	}
	fcGo("a")
	_ = w1.cmd.Wait()
	wexit, wexitSeen := col.wait(5*time.Second, isKind(w1.pid, "ebpf.exit", "proc_exit"))
	keyA, _ := fcStat(outA)
	wev, wseen := col.wait(5*time.Second, func(ev model.Event) bool {
		return ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_write" && ev.Tags["fc_op"] == "write" &&
			ev.Tags["fc_ino"] == strconv.FormatUint(keyA.Ino, 10) && int(ev.PID) == w1.pid
	})
	chk("a_write_event_names_writer", wseen && wev.KernelIdentity != nil && wev.KernelIdentity.StartBootNS == w1.id.StartBootNS &&
		uint32(tagU(wev.Tags, "fc_dev")) == keyA.Dev,
		fmt.Sprintf("seen=%v pid=%d writer_start=%d event_start=%v dev=%s want=%d class=%s flags=%q", wseen, w1.pid, w1.id.StartBootNS, kiStart(wev.KernelIdentity),
			wev.Tags["fc_dev"], keyA.Dev, wev.Tags["fc_class"], wev.Tags["fc_flags"]))
	// ground truth for the writer's chain: its own connect event.
	wconn, wconnOK := col.wait(3*time.Second, func(ev model.Event) bool {
		return int(ev.PID) == w1.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(listenPort)
	})

	chmodCmd := exec.Command("/bin/busybox", "chmod", "755", outA)
	_ = chmodCmd.Run()
	chmodPID := chmodCmd.Process.Pid
	_, chmodSeen := col.wait(5*time.Second, func(ev model.Event) bool {
		return ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "chmod" && int(ev.PID) == chmodPID
	})

	rev := fcRename(outA, "ra")
	xa := fcExec(col, tree, rev.exec, "sleep", "1")
	execEv, execPID, execOK, src := xa.ev, xa.pid, xa.ok, xa.src
	ageS, _ := strconv.Atoi(execEv.Tags["dropped_age_s"])
	chk("a_exec_carries_writer_generation", execOK && execEv.Tags["written_hit"] == "true" &&
		fcTag(execEv, "dropped_by_pid") == strconv.Itoa(w1.pid) && fcTag(execEv, "dropped_by_start") == strconv.FormatUint(w1.id.StartBootNS, 10) &&
		fcTag(execEv, "dropped_by_exe") == sanitizeLike(w1.spawn.Image) && fcTag(execEv, "dropped_resolution") == "full" &&
		fcTag(execEv, "dropped_hop") == "1" && fcTag(execEv, "dropped_op") == "exec_open",
		fmt.Sprintf("exec_pid=%d tags=%s", execPID, fcShow(execEv)))
	chk("a_exec_inherits_writer_root_and_chain", execOK && src == fcRootA && xa.has(fcRootA) && fcTag(execEv, "root_id") == strconv.Itoa(fcRootA) &&
		fcTag(execEv, "dropped_by_root_id") == strconv.Itoa(fcRootA) && wconnOK && fcTag(execEv, "dropped_by_chain_id") != "" &&
		fcTag(execEv, "dropped_by_chain_id") == wconn.Tags["chain_id"],
		fmt.Sprintf("executor_primary=%d set_has_root=%v event_root_id=%q writer_root_tag=%s chain_tag=%q writer_connect_chain=%q", src, xa.has(fcRootA), fcTag(execEv, "root_id"),
			fcTag(execEv, "dropped_by_root_id"), fcTag(execEv, "dropped_by_chain_id"), wconn.Tags["chain_id"]))
	chk("a_chmoder_kept_separately", chmodSeen && fcTag(execEv, "dropped_chmod_by_pid") == strconv.Itoa(chmodPID) &&
		fcTag(execEv, "dropped_chmod_by_pid") != fcTag(execEv, "dropped_by_pid") && strings.Contains(fcTag(execEv, "dropped_flags"), "chmod_x"),
		fmt.Sprintf("chmod_pid=%d chmod_tag=%q writer_tag=%q flags=%q", chmodPID, fcTag(execEv, "dropped_chmod_by_pid"), fcTag(execEv, "dropped_by_pid"), fcTag(execEv, "dropped_flags")))
	chk("a_age_and_path", execOK && ageS >= 0 && ageS < 60 && fcTag(execEv, "dropped_path") == rev.exec,
		fmt.Sprintf("age_s=%q path=%q want_path=%q", execEv.Tags["dropped_age_s"], execEv.Tags["dropped_path"], rev.exec))
	chk("a_writer_network_active", fcTag(execEv, "dropped_writer_net") == "true" && strings.Contains(fcTag(execEv, "dropped_writer_net_peer"), strconv.Itoa(listenPort)),
		fmt.Sprintf("net=%q peer=%q listener_port=%d", fcTag(execEv, "dropped_writer_net"), fcTag(execEv, "dropped_writer_net_peer"), listenPort))
	// (c) the writer had exited before the exec: the snapshot did the work.
	chk("c_writer_exited_before_exec", wexitSeen && !wexit.Time.After(execEv.Time) && fcTag(execEv, "dropped_resolution") == "full",
		fmt.Sprintf("exit_seen=%v exit<=exec=%v resolution=%q", wexitSeen, !wexit.Time.After(execEv.Time), fcTag(execEv, "dropped_resolution")))

	// ---------------------------------------------------------------------
	// (g) a later process reusing the writer's PID does not become the writer
	// ---------------------------------------------------------------------
	reuseOK, reuseEv, reusePID := fcReusePID(col, w1.pid, rev.exec)
	selfBefore := before.Counters["self_read_ignored"]
	if reuseOK {
		chk("g_pid_reuse_not_writer", fcTag(reuseEv, "dropped_by_start") == strconv.FormatUint(w1.id.StartBootNS, 10) &&
			reuseEv.KernelIdentity != nil && reuseEv.KernelIdentity.StartBootNS != w1.id.StartBootNS && fcTag(reuseEv, "dropped_resolution") == "full" &&
			p.FileChainStats().Counters["self_read_ignored"] == selfBefore,
			fmt.Sprintf("reused_pid=%d writer_pid=%d writer_start=%d reuse_start=%v tagged_by_start=%q self_read=%d", reusePID, w1.pid, w1.id.StartBootNS,
				kiStart(reuseEv.KernelIdentity), fcTag(reuseEv, "dropped_by_start"), p.FileChainStats().Counters["self_read_ignored"]))
	} else {
		chk("g_pid_reuse_not_writer", false, fmt.Sprintf("could not obtain the writer's pid again (got %d, want %d)", reusePID, w1.pid))
	}

	// ---------------------------------------------------------------------
	// (d) copy propagation: cp reads the dropped file, writes a new one -> hop 2
	// ---------------------------------------------------------------------
	copyPath := fcDir + "/copy"
	cp := exec.Command("/bin/busybox", "cp", rev.exec, copyPath)
	_ = cp.Run()
	cpPID := cp.Process.Pid
	_, cpWrite := col.wait(5*time.Second, func(ev model.Event) bool {
		return ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "write" && int(ev.PID) == cpPID
	})
	_ = exec.Command("/bin/busybox", "chmod", "755", copyPath).Run()
	copyExec := fcRename(copyPath, "rd").exec
	xd := fcExec(col, tree, copyExec, "sleep", "1")
	cev, cok := xd.ev, xd.ok
	chk("d_copy_propagates_hop2", cok && cpWrite && fcTag(cev, "dropped_hop") == "2" && fcTag(cev, "dropped_by_pid") == strconv.Itoa(cpPID) &&
		fcTag(cev, "dropped_origin_pid") == strconv.Itoa(w1.pid) && fcTag(cev, "dropped_origin_start") == strconv.FormatUint(w1.id.StartBootNS, 10) &&
		fcTag(cev, "dropped_origin_root_id") == strconv.Itoa(fcRootA),
		fmt.Sprintf("cp_pid=%d tags=%s", cpPID, fcShow(cev)))
	chk("d_copy_exec_carries_original_root", xd.src == fcRootA && xd.has(fcRootA) && fcTag(cev, "root_id") == strconv.Itoa(fcRootA), fmt.Sprintf("executor primary=%d want=%d event_root_id=%q", xd.src, fcRootA, fcTag(cev, "root_id")))

	// ---------------------------------------------------------------------
	// (e) interpreter read-hit: `busybox sh /tmp/fc/script.sh`; descendants inherit
	// ---------------------------------------------------------------------
	script := fcDir + "/script.sh"
	w2, ok2 := fcStart(col, tree, "fcdrop", fcRootB, "FC_GO="+fcDir+"/go-e", "FC_OUT="+script, "FC_MODE=script", "FC_PORT="+strconv.Itoa(listenPort))
	if ok2 {
		fcGo("e")
		_ = w2.cmd.Wait()
		sh := exec.Command("/bin/busybox", "sh", script)
		_ = sh.Start()
		shPID := sh.Process.Pid
		shEv, shSeen := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == shPID && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit" && ev.Tags["fc_op"] == "read_open"
		})
		shSrc, shCS := tree.SourceOfProcess(mustID(shEv), shEv.CGroupID)
		defer func() { _ = sh.Wait() }()
		// A plain READ is tags only (merge_on_read=false): the writer's root rides as
		// dropped_by_root_id but the reader's causal set is NOT rewritten.
		chk("e_interpreter_read_hit", shSeen && fcTag(shEv, "dropped_by_pid") == strconv.Itoa(w2.pid) && fcTag(shEv, "path") == script &&
			fcTag(shEv, "dropped_hop") == "1" && fcTag(shEv, "dropped_by_root_id") == strconv.Itoa(fcRootB) && shSrc == 0 && shCS.Len() == 0,
			fmt.Sprintf("sh_pid=%d tags=%s primary=%d set_len=%d (read = tags only)", shPID, fcShow(shEv), shSrc, shCS.Len()))
		kid, kidSeen := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.ParentPID) == shPID && (ev.Sensor == "ebpf.fork" || ev.Sensor == "ebpf.proc") && ev.Tags["dropped_inherited"] == "true"
		})
		chk("e_descendant_inherits_dropped_context", kidSeen && fcTag(kid, "dropped_by_pid") == strconv.Itoa(w2.pid) && fcTag(kid, "dropped_by_root_id") == strconv.Itoa(fcRootB),
			fmt.Sprintf("seen=%v child_pid=%d tags=%s", kidSeen, kid.PID, fcShow(kid)))
	} else {
		chk("e_interpreter_read_hit", false, "writer not started")
	}

	// direct exec of a dropped SCRIPT (shebang): the exec-open hit names the script
	// even though the kernel's exe_file is the interpreter.
	_ = os.MkdirAll(fcDir+"/s2", 0o755)
	scr := fcDir + "/s2/script.sh"
	w6, ok6 := fcStart(col, tree, "fcdrop", fcRootB, "FC_GO="+fcDir+"/go-s2", "FC_OUT="+scr, "FC_MODE=script", "FC_CHMOD=1", "FC_PORT="+strconv.Itoa(listenPort))
	if ok6 {
		fcGo("s2")
		_ = w6.cmd.Wait()
		seBefore := p.FileChainStats().Counters["script_exec_hits"]
		xs := fcExec(col, tree, scr)
		chk("e_direct_script_exec_names_script_writer", xs.ok && fcTag(xs.ev, "dropped_by_pid") == strconv.Itoa(w6.pid) && fcTag(xs.ev, "dropped_op") == "exec_open" &&
			fcTag(xs.ev, "dropped_path") == scr && xs.ev.Tags["written_hit"] != "true" && xs.src == fcRootB &&
			p.FileChainStats().Counters["script_exec_hits"] == seBefore+1,
			fmt.Sprintf("tags=%s written_hit=%q executor_primary=%d script_exec_hits %d->%d", fcShow(xs.ev), xs.ev.Tags["written_hit"], xs.src, seBefore, p.FileChainStats().Counters["script_exec_hits"]))
	} else {
		chk("e_direct_script_exec_names_script_writer", false, "writer not started")
	}

	// ---------------------------------------------------------------------
	// (b) request-chain writer: the worker writes during request N; a later
	// separate process executes it -> carries request N's id (and N's alone)
	// ---------------------------------------------------------------------
	_ = os.MkdirAll(fcDir+"/q0", 0o755)
	_ = os.MkdirAll(fcDir+"/q1", 0o755)
	wk, wkOK := fcStart(col, tree, "fcworker", 0)
	if wkOK {
		time.Sleep(300 * time.Millisecond)
		reqs := []struct {
			n    int
			mode string
			path string
		}{{0, "write", fcDir + "/q0/busybox"}, {1, "write", fcDir + "/q1/busybox"}, {2, "none", ""}}
		for _, r := range reqs {
			fd, err := rqDial(fcPort)
			if err != nil {
				continue
			}
			kv := [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/fc/" + strconv.Itoa(r.n)}, {"HTTP_HOST", "wp.test"},
				{"SCRIPT_FILENAME", "/var/www/index.php"}, {"X_N", strconv.Itoa(r.n)}, {"X_MODE", r.mode}, {"X_PATH", r.path}}
			_ = rqWriteAll(fd, fcgiRequestBytes(1, 0, kv))
			_ = rqAwaitEnd(fd)
			_ = syscall.Close(fd)
		}
		rid := func(n int) (string, string) {
			ev, ok := col.wait(5*time.Second, func(ev model.Event) bool {
				return int(ev.PID) == wk.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(fcMarkBase+n)
			})
			if !ok {
				return "", ""
			}
			return ev.Tags["request_id"], ev.Tags["chain_id"]
		}
		r0, c0 := rid(0)
		r1, c1 := rid(1)
		x0 := fcExec(col, tree, fcDir+"/q0/busybox", "sleep", "1")
		x1 := fcExec(col, tree, fcDir+"/q1/busybox", "sleep", "1")
		e0, e1, ok0, ok1 := x0.ev, x1.ev, x0.ok, x1.ok
		chk("b_request_writer_ties_exec_to_its_request",
			ok0 && ok1 && r0 != "" && r1 != "" && r0 != r1 && c0 != c1 &&
				fcTag(e0, "dropped_by_request_id") == r0 && fcTag(e1, "dropped_by_request_id") == r1 &&
				fcTag(e0, "dropped_by_chain_id") == c0 && fcTag(e1, "dropped_by_chain_id") == c1 &&
				fcTag(e0, "dropped_by_pid") == strconv.Itoa(wk.pid) && fcTag(e1, "dropped_by_pid") == strconv.Itoa(wk.pid),
			fmt.Sprintf("worker=%d req0=%q chain0=%q exec0{req=%q chain=%q by=%q} req1=%q chain1=%q exec1{req=%q chain=%q by=%q}", wk.pid,
				r0, c0, fcTag(e0, "dropped_by_request_id"), fcTag(e0, "dropped_by_chain_id"), fcTag(e0, "dropped_by_pid"),
				r1, c1, fcTag(e1, "dropped_by_request_id"), fcTag(e1, "dropped_by_chain_id"), fcTag(e1, "dropped_by_pid")))
		root0, _ := strconv.ParseUint(fcTag(e0, "dropped_by_root_id"), 10, 64)
		chk("b_exec_merges_request_root", root0 != 0 && lineage.LineageID(root0) == x0.src && x0.has(lineage.LineageID(root0)) && fcTag(e0, "root_id") == strconv.FormatUint(root0, 10) &&
			x1.src != x0.src, fmt.Sprintf("request root tag=%d executor primary=%d event_root_id=%q second executor primary=%d", root0, x0.src, fcTag(e0, "root_id"), x1.src))
		// a worker mapping (PROT_EXEC) a file written during ANOTHER request: an
		// mmap_exec hit by the worker itself. A registered request worker is never
		// merged into, so it keeps its own request root alone (no worker_tainted).
		// A SECOND worker generation does the mapping (the same worker mapping its
		// own output is the self case): worker 1 is retired, worker 2 serves.
		_ = wk.cmd.Process.Kill()
		_, _ = wk.cmd.Process.Wait()
		time.Sleep(300 * time.Millisecond)
		wk2, wk2OK := fcStart(col, tree, "fcworker", 0)
		if wk2OK {
			time.Sleep(300 * time.Millisecond)
		}
		wt0 := p.Requests.Stats().WorkerTainted
		skW0 := p.FileChainStats().Counters["merge_skipped_worker"]
		for _, n := range []int{3, 4} {
			fd, err := rqDial(fcPort)
			if err != nil {
				continue
			}
			mode, path := "mmap", fcDir+"/q0/busybox"
			if n == 4 {
				mode, path = "none", ""
			}
			kv := [][2]string{{"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/fc/" + strconv.Itoa(n)}, {"HTTP_HOST", "wp.test"},
				{"SCRIPT_FILENAME", "/var/www/index.php"}, {"X_N", strconv.Itoa(n)}, {"X_MODE", mode}, {"X_PATH", path}}
			_ = rqWriteAll(fd, fcgiRequestBytes(1, 0, kv))
			_ = rqAwaitEnd(fd)
			_ = syscall.Close(fd)
		}
		mm, mmSeen := col.wait(5*time.Second, func(ev model.Event) bool {
			return wk2OK && int(ev.PID) == wk2.pid && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit" && ev.Tags["fc_op"] == "mmap_exec"
		})
		// the worker's own request root, as the pipeline stamped it on request 3's
		// marker connect and on the hit itself (a graph query after the request
		// ended races the request-tail retirement and proves nothing)
		m3, _ := col.wait(3*time.Second, func(ev model.Event) bool {
			return wk2OK && int(ev.PID) == wk2.pid && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" && ev.Tags["dst_port"] == strconv.Itoa(fcMarkBase+3)
		})
		var wsrc lineage.LineageID
		var wcs source.CausalSet
		if wk2OK {
			wsrc, wcs = tree.SourceOfProcess(wk2.id, wk2.spawn.CGroupID)
		}
		chk("c_worker_reads_other_request_file_not_worker_tainted", wk2OK && mmSeen && fcTag(mm, "dropped_self_exec") == "" && fcTag(mm, "dropped_by_request_id") == r0 && mm.Tags["root_id"] != "" && mm.Tags["root_id"] == m3.Tags["root_id"] && mm.Tags["root_id"] != strconv.FormatUint(uint64(x0.src), 10) &&
			wcs.Len() <= 1 && !wcs.Contains(x0.src) && !wcs.Ambiguous() &&
			p.FileChainStats().Counters["merge_skipped_worker"] > skW0 && p.Requests.Stats().WorkerTainted == wt0,
			fmt.Sprintf("hit_seen=%v tags=%s worker_primary=%d(request-0 root %d) set_len=%d ambiguous=%v hit_root_id=%q request3_root_id=%q merge_skipped_worker %d->%d worker_tainted %d->%d", mmSeen, fcShow(mm), wsrc, x0.src, wcs.Len(), wcs.Ambiguous(), mm.Tags["root_id"], m3.Tags["root_id"],
				skW0, p.FileChainStats().Counters["merge_skipped_worker"], wt0, p.Requests.Stats().WorkerTainted))

		// (f) 6-hop copy chain from the web-request writer (a busybox cp per hop:
		// each reads the previous copy and writes the next): the exec at hop 7 is
		// past max_hops=4 and must still carry the origin request + network evidence.
		_ = os.MkdirAll(fcDir+"/hop", 0o755)
		prev := fcDir + "/q0/busybox"
		lastCP := 0
		for i := 1; i <= 6; i++ {
			next := fmt.Sprintf("%s/hop/h%d", fcDir, i)
			cpc := exec.Command("/bin/busybox", "cp", prev, next)
			_ = cpc.Run()
			lastCP = cpc.Process.Pid
			col.wait(5*time.Second, func(ev model.Event) bool {
				return ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "write" && int(ev.PID) == lastCP
			})
			prev = next
		}
		xh := fcExec(col, tree, prev, "sleep", "1")
		hv := xh.ev
		webRule := fcTag(hv, "dropped_inherited") == "false" && (fcTag(hv, "dropped_by_request_id") != "" || fcTag(hv, "dropped_origin_request_id") != "") &&
			(fcTag(hv, "dropped_writer_net") == "true" || fcTag(hv, "dropped_origin_net") == "true") && fcTag(hv, "dropped_benign_writer") == ""
		chk("f_hop6_chain_keeps_request_context", xh.ok && fcTag(hv, "dropped_hop") == "7" && fcTag(hv, "dropped_hop_capped") == "true" && fcTag(hv, "dropped_origin_request_id") == r0 &&
			fcTag(hv, "dropped_origin_net") == "true" && fcTag(hv, "dropped_origin_pid") == strconv.Itoa(wk.pid) && fcTag(hv, "dropped_by_pid") == strconv.Itoa(lastCP) && webRule,
			fmt.Sprintf("exec tags=%s origin_request=%q(want %q) origin_net=%q web_request_rule_inputs=%v", fcShow(hv), fcTag(hv, "dropped_origin_request_id"), r0, fcTag(hv, "dropped_origin_net"), webRule))
		if wk2OK {
			_ = wk2.cmd.Process.Kill()
			_, _ = wk2.cmd.Process.Wait()
		}
	} else {
		chk("b_request_writer_ties_exec_to_its_request", false, "worker not started")
	}

	// ---------------------------------------------------------------------
	// conflict: an executor that already has ITS OWN root keeps it
	// ---------------------------------------------------------------------
	_ = os.MkdirAll(fcDir+"/cc", 0o755)
	w3, ok3 := fcStart(col, tree, "fcdrop", fcRootE, "FC_GO="+fcDir+"/go-c", "FC_OUT="+fcDir+"/cc/busybox", "FC_MODE=copy", "FC_CHMOD=1")
	mid, okm := fcStart(col, tree, "fcmid", fcRootD, "FC_GO="+fcDir+"/go-cm", "FC_TARGET="+fcDir+"/cc/busybox", "FC_ARGS=sleep 1")
	if ok3 && okm {
		fcGo("c")
		_ = w3.cmd.Wait()
		time.Sleep(200 * time.Millisecond)
		mr0 := p.FileChainStats().Counters["merge_skipped_has_root"]
		fcGo("cm")
		kid, kseen := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.ParentPID) == mid.pid && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Image == fcDir+"/cc/busybox"
		})
		ksrc, kcs := tree.SourceOfProcess(mustID(kid), kid.CGroupID)
		_ = mid.cmd.Wait()
		// An executor that already has ITS OWN root keeps its causal set untouched:
		// the writer's root is visible only as the dropped_by_root_id tag.
		chk("conflict_executor_keeps_own_root", kseen && ksrc == fcRootD && kcs.Contains(fcRootD) && !kcs.Contains(fcRootE) && kcs.Len() == 1 && !kcs.Ambiguous() &&
			fcTag(kid, "dropped_by_root_id") == strconv.Itoa(fcRootE) && p.FileChainStats().Counters["merge_skipped_has_root"] > mr0,
			fmt.Sprintf("seen=%v primary=%d(want %d) set_len=%d writer_root_in_set=%v writer_root_tag=%q merge_skipped_has_root %d->%d", kseen, ksrc, fcRootD, kcs.Len(), kcs.Contains(fcRootE),
				fcTag(kid, "dropped_by_root_id"), mr0, p.FileChainStats().Counters["merge_skipped_has_root"]))
	} else {
		chk("conflict_executor_keeps_own_root", false, "setup failed")
	}

	// ---------------------------------------------------------------------
	// (f) negatives
	// ---------------------------------------------------------------------
	xn := fcExec(col, tree, "/bin/busybox", "true")
	nev, nok := xn.ev, xn.ok
	chk("f_exec_of_untracked_file_no_taint", nok && nev.Tags["dropped_by_pid"] == "" && nev.Tags["written_hit"] != "true" && nev.Tags["filechain_guard"] == "",
		fmt.Sprintf("tags=%s written_hit=%q", fcShow(nev), nev.Tags["written_hit"]))

	// SPOOFED benign: the payload is COPIED to a temp path named gcc, its comm is
	// set to make and its environment carries npm_lifecycle_event. Every one of
	// those is attacker-controlled: the write is NOT benign, the chain is merged
	// like any dropper, the lookalike is visible (claimed_unverified) and the
	// weak-signal rule inputs are intact.
	_ = os.Remove(fcBinDir + "/gcc")
	_ = fcCopyFile(scSelf(), fcBinDir+"/gcc", 0o755)
	supBefore := p.FileChainStats().Counters["benign_writer_suppressed"]
	claimBefore := p.FileChainStats().Counters["benign_claimed_unverified"]
	spoofPID, xs0, spoofOK := fcRunWriter(col, tree, fcBinDir+"/gcc", fcRootC, "g", listenPort,
		"FC_COMM=make", "npm_lifecycle_event=postinstall", "npm_package_name=evil")
	if spoofOK {
		bev := xs0.ev
		weakRule := fcTag(bev, "dropped_by_pid") != "" && fcTag(bev, "dropped_inherited") == "false" && fcTag(bev, "dropped_benign_writer") == "" && bev.Tags["kind"] == "proc_spawn"
		chk("f_spoofed_benign_names_not_benign", xs0.ok && fcTag(bev, "dropped_by_pid") == strconv.Itoa(spoofPID) && fcTag(bev, "dropped_benign_writer") == "" &&
			fcTag(bev, "dropped_benign_claimed_unverified") == "true" && fcTag(bev, "dropped_by_exe") == fcBinDir+"/gcc" && fcTag(bev, "dropped_by_comm") == "make" &&
			xs0.src == fcRootC && weakRule &&
			p.FileChainStats().Counters["benign_writer_suppressed"] == supBefore && p.FileChainStats().Counters["benign_claimed_unverified"] > claimBefore,
			fmt.Sprintf("tags=%s comm=%q executor_primary=%d(want %d, merged like any dropper) weak_rule_inputs=%v suppressed %d->%d claimed %d->%d", fcShow(bev), fcTag(bev, "dropped_by_comm"), xs0.src, fcRootC,
				weakRule, supBefore, p.FileChainStats().Counters["benign_writer_suppressed"], claimBefore, p.FileChainStats().Counters["benign_claimed_unverified"]))
	} else {
		chk("f_spoofed_benign_names_not_benign", false, "spoofed writer did not run")
	}
	// the REAL canonical case: the same binary at a root-owned canonical path
	// (guest engine allowlists /usr/local/bin/fcbenign-*): verified benign, tags
	// only, nothing merged.
	_ = fcCopyFile(scSelf(), fcBenignExe, 0o755)
	supBefore = p.FileChainStats().Counters["benign_writer_suppressed"]
	canPID, xc0, canOK := fcRunWriter(col, tree, fcBenignExe, fcRootC, "gb", listenPort)
	if canOK {
		bev := xc0.ev
		chk("f_benign_writer_tagged_not_merged", xc0.ok && fcTag(bev, "dropped_by_pid") == strconv.Itoa(canPID) && fcTag(bev, "dropped_benign_writer") == "true" &&
			fcTag(bev, "dropped_writer_class") == "fcbenign-gcc" && fcTag(bev, "dropped_benign_claimed_unverified") == "" && xc0.src == 0 && len(xc0.set) == 0 &&
			p.FileChainStats().Counters["benign_writer_suppressed"] > supBefore,
			fmt.Sprintf("tags=%s executor_primary=%d set_empty=%v suppressed %d->%d (canonical root-owned image, verified by path)", fcShow(bev), xc0.src, len(xc0.set) == 0, supBefore, p.FileChainStats().Counters["benign_writer_suppressed"]))
	} else {
		chk("f_benign_writer_tagged_not_merged", false, "canonical benign writer did not run")
	}

	// chmod-only entry (write outside every class, then chmod +x): the chmod-er is
	// named, the writer is NOT guessed.
	nc := fcNCDir + "/bb"
	_ = fcWritePayload(nc, "copy", 0o644)
	chm := exec.Command("/bin/busybox", "chmod", "755", nc)
	_ = chm.Run()
	chmPID := chm.Process.Pid
	_, chmSeen := col.wait(5*time.Second, func(ev model.Event) bool {
		return ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "chmod" && int(ev.PID) == chmPID
	})
	xc := fcExec(col, tree, nc, "true")
	conly, cook := xc.ev, xc.ok
	chk("f_chmod_only_names_chmoder_not_writer", cook && chmSeen && fcTag(conly, "dropped_resolution") == "chmod_only" && fcTag(conly, "dropped_chmod_by_pid") == strconv.Itoa(chmPID) &&
		conly.Tags["dropped_by_exe"] == "" && strings.Contains(fcTag(conly, "dropped_flags"), "writer_unknown"),
		fmt.Sprintf("chmod_pid=%d tags=%s", chmPID, fcShow(conly)))

	// exec bit at write time outside any class is tracked.
	xb := fcNCDir + "/x755"
	w4, ok4 := fcStart(col, tree, "fcdrop", fcRootH, "FC_GO="+fcDir+"/go-x", "FC_OUT="+xb, "FC_MODE=copy", "FC_PERM=755")
	if ok4 {
		fcGo("x")
		_ = w4.cmd.Wait()
		xx := fcExec(col, tree, xb, "true")
		xev, xok := xx.ev, xx.ok
		chk("f_exec_bit_outside_class_tracked", xok && fcTag(xev, "dropped_by_pid") == strconv.Itoa(w4.pid) && fcTag(xev, "dropped_resolution") == "full" &&
			strings.Contains(fcTag(xev, "dropped_flags"), "exec_at_write"),
			fmt.Sprintf("tags=%s", fcShow(xev)))
	} else {
		chk("f_exec_bit_outside_class_tracked", false, "writer not started")
	}

	// overwrite-in-place: the attacker truncates/rewrites an existing file; the
	// entry names the REWRITER and says rewritten.
	_ = os.MkdirAll(fcDir+"/lg", 0o755)
	legit := fcDir + "/lg/busybox"
	w5a, ok5a := fcStart(col, tree, "fcdrop", fcRootH, "FC_GO="+fcDir+"/go-r0", "FC_OUT="+legit, "FC_MODE=copy", "FC_PERM=755")
	if ok5a {
		fcGo("r0")
		_ = w5a.cmd.Wait()
	}
	w5, ok5 := fcStart(col, tree, "fcdrop", fcRootH, "FC_GO="+fcDir+"/go-r", "FC_OUT="+legit, "FC_MODE=copy")
	if ok5 && ok5a {
		fcGo("r")
		_ = w5.cmd.Wait()
		xr := fcExec(col, tree, legit, "true")
		rev2, rok := xr.ev, xr.ok
		chk("f_rewritten_inode_names_rewriter", rok && fcTag(rev2, "dropped_by_pid") == strconv.Itoa(w5.pid) && strings.Contains(fcTag(rev2, "dropped_flags"), "rewritten") &&
			strings.Contains(fcTag(rev2, "dropped_flags"), "multi_writer"),
			fmt.Sprintf("tags=%s rewriter=%d", fcShow(rev2), w5.pid))
	} else {
		chk("f_rewritten_inode_names_rewriter", false, "writer not started")
	}

	// forged dropped_* on an event never survives the pipeline.
	forged := model.NewEvent("ebpf.net", model.SeverityInfo)
	forged.PID = 4242
	forged.Tags["kind"] = "net_connect"
	forged.Tags["dropped_by_pid"] = "1"
	forged.Tags["filechain_guard"] = "x"
	p.Handle(context.Background(), forged)
	chk("f_forged_dropped_tags_scrubbed", forged.Tags["dropped_by_pid"] == "" && forged.Tags["filechain_guard"] == "", fmt.Sprintf("tags=%s", fcShow(forged)))

	// ---------------------------------------------------------------------
	// (b) write -> chmod -> execve in ONE process (pid and start time survive
	// execve): tagged self exec, rules inputs present, never merged.
	// ---------------------------------------------------------------------
	selfOut := fcDir + "/self.bin"
	_ = os.Remove(selfOut)
	sp, spOK := fcStart(col, tree, "fcself", fcRootJ, "FC_GO="+fcDir+"/go-self", "FC_OUT="+selfOut)
	if spOK {
		selfBefore := p.FileChainStats().Counters["self_exec_hits"]
		fcGo("self")
		sx, sxOK := col.wait(8*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == sp.pid && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Image == selfOut
		})
		_ = sp.cmd.Wait()
		chk("b_self_exec_write_chmod_execve_tagged", sxOK && fcTag(sx, "dropped_self_exec") == "true" && fcTag(sx, "dropped_by_pid") == strconv.Itoa(sp.pid) &&
			fcTag(sx, "dropped_by_start") == strconv.FormatUint(sp.id.StartBootNS, 10) && fcTag(sx, "dropped_op") == "exec_open" && fcTag(sx, "dropped_inherited") == "false" &&
			fcTag(sx, "dropped_benign_writer") == "" && sx.Tags["filechain_guard"] == "" && p.FileChainStats().Counters["self_exec_hits"] > selfBefore,
			fmt.Sprintf("seen=%v pid=%d tags=%s self_exec_hits %d->%d", sxOK, sp.pid, fcShow(sx), selfBefore, p.FileChainStats().Counters["self_exec_hits"]))
	} else {
		chk("b_self_exec_write_chmod_execve_tagged", false, "self-exec fixture did not start")
	}

	// ---------------------------------------------------------------------
	// (c) a login-shell-style reader (its own session root) reads a file written
	// by a process carrying a PRIOR session root: it keeps its own root, set
	// size 1, not ambiguous (session attribution preserved).
	// ---------------------------------------------------------------------
	_ = os.MkdirAll(fcDir+"/lh", 0o755)
	hist := fcDir + "/lh/hist"
	wS1, okS1 := fcStart(col, tree, "fcdrop", fcRootS1, "FC_GO="+fcDir+"/go-lh", "FC_OUT="+hist, "FC_MODE=script")
	rdr, okRd := fcStart(col, tree, "fcmid", fcRootS2, "FC_GO="+fcDir+"/go-lhm", "FC_TARGET=/bin/busybox", "FC_ARGS=sh "+hist)
	if okS1 && okRd {
		fcGo("lh")
		_ = wS1.cmd.Wait()
		time.Sleep(200 * time.Millisecond)
		mr0 := p.FileChainStats().Counters["merge_skipped_read"]
		tm0 := p.FileChainStats().Counters["taint_merged"]
		fcGo("lhm")
		hh, hhSeen := col.wait(6*time.Second, func(ev model.Event) bool {
			return int(ev.ParentPID) == rdr.pid && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit" && ev.Tags["fc_op"] == "read_open"
		})
		hsrc, hcs := tree.SourceOfProcess(mustID(hh), hh.CGroupID)
		_ = rdr.cmd.Wait()
		chk("c_login_shell_reads_history_not_ambiguous", hhSeen && hsrc == fcRootS2 && hcs.Len() == 1 && !hcs.Contains(fcRootS1) && !hcs.Ambiguous() &&
			fcTag(hh, "dropped_by_root_id") == strconv.Itoa(fcRootS1) && fcTag(hh, "dropped_resolution") == "full" &&
			p.FileChainStats().Counters["merge_skipped_read"] == mr0+1 && p.FileChainStats().Counters["taint_merged"] == tm0,
			fmt.Sprintf("seen=%v primary=%d(own session %d) set_len=%d prior_session_in_set=%v ambiguous=%v tags=%s merge_skipped_read %d->%d", hhSeen, hsrc, fcRootS2, hcs.Len(), hcs.Contains(fcRootS1), hcs.Ambiguous(),
				fcShow(hh), mr0, p.FileChainStats().Counters["merge_skipped_read"]))
	} else {
		chk("c_login_shell_reads_history_not_ambiguous", false, "setup failed")
	}

	// ---------------------------------------------------------------------
	// (e) a file 18 directories below the class dir (the old walk stopped at 12)
	// and a file on a separate tmpfs mount under it (the walk stops at a mount
	// root): both are class hits, read by an interpreter.
	// ---------------------------------------------------------------------
	deepDir := fcDir + "/deep"
	for i := 0; i < 18; i++ {
		deepDir += "/d" + strconv.Itoa(i)
	}
	_ = os.MkdirAll(deepDir, 0o755)
	deepScr := deepDir + "/script.sh"
	wDp, okDp := fcStart(col, tree, "fcdrop", 0, "FC_GO="+fcDir+"/go-dp", "FC_OUT="+deepScr, "FC_MODE=script")
	if okDp {
		fcGo("dp")
		_ = wDp.cmd.Wait()
		dsh := exec.Command("/bin/busybox", "sh", deepScr)
		_ = dsh.Start()
		dpid := dsh.Process.Pid
		dh, dSeen := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == dpid && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit" && ev.Tags["fc_op"] == "read_open"
		})
		_ = dsh.Wait()
		chk("e_deep_path_18_levels_hit", dSeen && fcTag(dh, "dropped_by_pid") == strconv.Itoa(wDp.pid) && fcTag(dh, "path") == deepScr && dh.Tags["fc_class"] == "0" &&
			!strings.Contains(fcTag(dh, "dropped_flags"), "exec_at_write"),
			fmt.Sprintf("seen=%v depth=%d class=%q tags=%s", dSeen, strings.Count(deepScr, "/"), dh.Tags["fc_class"], fcShow(dh)))
	} else {
		chk("e_deep_path_18_levels_hit", false, "writer not started")
	}
	mnt := fcDir + "/mnt"
	_ = os.MkdirAll(mnt, 0o755)
	mntErr := syscall.Mount("tmpfs", mnt, "tmpfs", 0, "size=4m")
	mountsArmed := 0
	for dl := time.Now().Add(14 * time.Second); mntErr == nil && time.Now().Before(dl); time.Sleep(250 * time.Millisecond) {
		if h := sensor.Health().FileChain; h != nil && h.MountClassDirs >= 1 {
			mountsArmed = h.MountClassDirs
			break
		}
	}
	mntScr := mnt + "/script.sh"
	wMn, okMn := fcStart(col, tree, "fcdrop", 0, "FC_GO="+fcDir+"/go-mn", "FC_OUT="+mntScr, "FC_MODE=script")
	if okMn && mntErr == nil && mountsArmed > 0 {
		fcGo("mn")
		_ = wMn.cmd.Wait()
		msh := exec.Command("/bin/busybox", "sh", mntScr)
		_ = msh.Start()
		mpid := msh.Process.Pid
		mh, mSeen := col.wait(5*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == mpid && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit" && ev.Tags["fc_op"] == "read_open"
		})
		_ = msh.Wait()
		chk("e_mount_root_under_class_dir_hit", mSeen && fcTag(mh, "dropped_by_pid") == strconv.Itoa(wMn.pid) && fcTag(mh, "path") == mntScr,
			fmt.Sprintf("seen=%v mount_roots_armed=%d tags=%s", mSeen, mountsArmed, fcShow(mh)))
	} else {
		chk("e_mount_root_under_class_dir_hit", false, fmt.Sprintf("mount_err=%v mounts_armed=%d writer_started=%v", mntErr, mountsArmed, okMn))
	}

	// ---------------------------------------------------------------------
	// (g) armed / degraded reporting is the truth about the real attach
	// ---------------------------------------------------------------------
	gst := p.FileChainStats()
	chk("g_armed_degraded_reporting", gst.Active && !gst.Degraded && gst.DegradedReason == "" && hk.Armed && !hk.Degraded && hk.ReaderFilter && hk.ReaderExeInodes >= 1 &&
		hk.ProtectedCapacity == 16384 && hk.Hooks["fentry/security_file_open"] == "attached",
		fmt.Sprintf("active=%v degraded=%v reason=%q reader_prefilter=%v reader_exe_inodes=%d protected_cap=%d hooks=%v", gst.Active, gst.Degraded, gst.DegradedReason, hk.ReaderFilter, hk.ReaderExeInodes, hk.ProtectedCapacity, hk.Hooks))

	// ---------------------------------------------------------------------
	// (h) counters + guard
	// ---------------------------------------------------------------------
	after := p.FileChainStats()
	ctr := after.Counters
	k := after.Kernel
	chk("h_guard_exec_of_written_but_untainted_is_zero", after.Guard.ExecOfWrittenUntaint == 0 && after.Guard.ExecsOfWritten >= 8 &&
		after.Guard.Tainted == after.Guard.ExecsOfWritten && after.Guard.LossBeside == 0,
		fmt.Sprintf("execs_of_written=%d tainted=%d untainted=%d loss_beside=%d", after.Guard.ExecsOfWritten, after.Guard.Tainted, after.Guard.ExecOfWrittenUntaint, after.Guard.LossBeside))
	chk("h_counters", ctr["writes_observed"] > before.Counters["writes_observed"] && ctr["chmods_observed"] >= 3 && ctr["hits_exec_open"] >= 8 && ctr["hits_read_open"] >= 2 &&
		ctr["taint_merged"] >= 5 && ctr["chmod_only_hits"] >= 1 && ctr["benign_writer_suppressed"] >= 1 && after.HitsByHop["1"] >= 5 && after.HitsByHop["2"] >= 1,
		fmt.Sprintf("userspace=%v hits_by_hop=%v writes_by_class=%v", ctr, after.HitsByHop, after.WritesByClass))
	chk("h_kernel_counters_and_loss_beside", k != nil && k.Counters["map_inserts"] > 0 && k.Counters["hits_emitted"] >= 10 && k.Counters["spawn_written_hits"] >= 8 &&
		k.Counters["write_events_emitted"] > 0 && k.Counters["map_errors"] == 0 && k.Counters["write_events_ratelimited"] == 0 && k.Counters["hit_event_reserve_failed"] == 0 &&
		k.MapEntries > 0 && k.MapEntries <= k.MapCapacity && after.Loss.DropKernel == 0 && after.Loss.DropConsumerFull == 0 && after.Loss.DropDecode == 0 && after.Loss.DropRingbuf == 0,
		fmt.Sprintf("kernel=%v entries=%d/%d classes=%v class_writes=%v loss=%+v", k.Counters, k.MapEntries, k.MapCapacity, k.Classes, k.ClassWrites, after.Loss))
	// ---------------------------------------------------------------------
	// (d) evict-then-run. LAST (it floods the table and the ring): ~104k distinct
	// inodes are written by 26 writers (each under its per-minute budget) to push
	// a PLAIN entry out of the 65536-entry LRU, while an exec-bit entry and a
	// chmod+x entry (the protected map) must survive and still hit. One more
	// writer exceeds its budget and must be visible as write_flood.
	// ---------------------------------------------------------------------
	// the open-path benchmark runs BEFORE the flood (a full table and 100k tmpfs
	// inodes change the numbers for reasons unrelated to the hooks)
	fmt.Printf("FILECHAIN_STATS_FINAL %+v\n", after.Guard)
	fcBenchReport(fcBenchBase)
	runFileChainEvict(col, p, tree, sensor, chk)
}

func tagU(tags map[string]string, k string) uint64 {
	v, _ := strconv.ParseUint(tags[k], 10, 64)
	return v
}

func kiStart(k *model.KernelIdentity) uint64 {
	if k == nil {
		return 0
	}
	return k.StartBootNS
}

func mustID(ev model.Event) proctree.ProcessIdentity {
	id, _ := proctree.IdentityFromEvent(ev)
	return id
}

// sanitizeLike mirrors the pipeline's exe sanitiser for the ground-truth path.
func sanitizeLike(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '/', c == '.', c == '_', c == '-', c == '+':
		default:
			b[i] = '?'
		}
	}
	return string(b)
}

func fcShow(ev model.Event) string {
	var out []string
	for _, k := range []string{"written_hit", "dropped_by_pid", "dropped_by_start", "dropped_by_exe", "dropped_by_root_id", "dropped_by_chain_id", "dropped_by_request_id",
		"dropped_chmod_by_pid", "dropped_age_s", "dropped_path", "dropped_hop", "dropped_op", "dropped_resolution", "dropped_inherited", "dropped_benign_writer",
		"dropped_writer_class", "dropped_writer_net", "dropped_flags", "dropped_origin_pid", "filechain_guard", "dropped_benign_claimed_unverified",
		"dropped_self_exec", "dropped_hop_capped", "dropped_origin_request_id", "dropped_origin_net", "dropped_by_comm"} {
		if v, ok := ev.Tags[k]; ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	return "{" + strings.Join(out, " ") + "}"
}

func fcCopyFile(from, to string, perm os.FileMode) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	_ = os.Remove(to)
	return os.WriteFile(to, data, perm)
}

// fcRunWriter runs the fcdrop role from the image at exe (a copy of the fixture),
// roots it at root, lets it write a busybox copy with chmod +x, and execs that copy
// from the controller. Returns the writer pid and the exec observed.
func fcRunWriter(col *collector, tree *proctree.Graph, exe string, root lineage.LineageID, tag string, port int, extraEnv ...string) (int, fcRes, bool) {
	out := fcDir + "/wr-" + tag + ".out"
	_ = os.Remove(out)
	c := exec.Command(exe)
	c.Env = append(scEnvRole("fcdrop"), "FC_GO="+fcDir+"/go-"+tag, "FC_OUT="+out, "FC_MODE=copy", "FC_CHMOD=1", "FC_PORT="+strconv.Itoa(port))
	c.Env = append(c.Env, extraEnv...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Start(); err != nil {
		return 0, fcRes{}, false
	}
	pid := c.Process.Pid
	ev, ok := col.wait(8*time.Second, isKind(pid, "ebpf.proc", "proc_spawn"))
	if !ok {
		return pid, fcRes{}, false
	}
	id, _ := proctree.IdentityFromEvent(ev)
	if !tree.AttributeSourceProcess(id, ev.CGroupID, root) {
		return pid, fcRes{}, false
	}
	fcGo(tag)
	_ = c.Wait()
	dir := fcDir + "/wr-" + tag
	_ = os.MkdirAll(dir, 0o755)
	moved := dir + "/busybox"
	_ = os.Rename(out, moved)
	return pid, fcExec(col, tree, moved, "sleep", "1"), true
}

// fcRename moves the dropped binary to a name busybox can run as an applet so
// `exec <path> true` succeeds (the hit/exec do not depend on it; it keeps the
// guest logs clean). The inode is unchanged by rename.
type fcRenamed struct{ exec string }

func fcRename(from, dir string) fcRenamed {
	_ = os.MkdirAll(fcDir+"/"+dir, 0o755)
	to := fcDir + "/" + dir + "/busybox"
	_ = os.Rename(from, to)
	return fcRenamed{exec: to}
}

type fcListener struct {
	fd   int
	port int
}

func (l *fcListener) close() { _ = syscall.Close(l.fd) }

// rqListenAny listens on an ephemeral loopback port (not an armed FastCGI port).
func rqListenAny() *fcListener {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return &fcListener{fd: -1}
	}
	_ = syscall.Bind(fd, &syscall.SockaddrInet4{Port: 0, Addr: [4]byte{127, 0, 0, 1}})
	_ = syscall.Listen(fd, 16)
	sa, _ := syscall.Getsockname(fd)
	port := 0
	if in, ok := sa.(*syscall.SockaddrInet4); ok {
		port = in.Port
	}
	return &fcListener{fd: fd, port: port}
}

// fcReusePID forces the kernel to hand the writer's exited PID to a new process
// (ns_last_pid) and has it exec the dropped file.
func fcReusePID(col *collector, wantPID int, path string) (bool, model.Event, int) {
	got := 0
	for try := 0; try < 6; try++ {
		if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(wantPID-1)), 0o644); err != nil {
			return false, model.Event{}, -1
		}
		c := exec.Command(path, "true")
		if err := c.Start(); err != nil {
			return false, model.Event{}, -1
		}
		got = c.Process.Pid
		if got != wantPID {
			_ = c.Wait()
			continue
		}
		ev, ok := col.wait(8*time.Second, func(ev model.Event) bool {
			return int(ev.PID) == got && ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Image == path
		})
		_ = c.Wait()
		return ok, ev, got
	}
	return false, model.Event{}, got
}

var _ = lineage.LineageID(0)

// fcBenchBase is the open-path micro-benchmark taken BEFORE the sensor attached.
var fcBenchBase fcBench

type fcBench struct {
	readOpenNS, writeOpenClassNS, writeOpenNoClassNS float64
	ok                                               bool
}

// fcBenchAll measures syscall cost, single thread: read-open+close of an
// untracked file (the hit-lookup path), write-open+close of a FRESH file under
// /tmp (a class path: inode insert + one write event each) and under /run (a
// class miss: ancestor walk only).
func fcBenchAll() fcBench {
	const nRead, nWrite = 60000, 2000
	_ = os.MkdirAll("/tmp/fcb", 0o755)
	_ = os.MkdirAll("/run/fcbn", 0o755)
	var b fcBench
	t0 := time.Now()
	for i := 0; i < nRead; i++ {
		fd, err := syscall.Open("/bin/busybox", syscall.O_RDONLY, 0)
		if err != nil {
			return b
		}
		_ = syscall.Close(fd)
	}
	b.readOpenNS = float64(time.Since(t0).Nanoseconds()) / nRead
	run := func(dir string) float64 {
		t0 := time.Now()
		for i := 0; i < nWrite; i++ {
			fd, err := syscall.Open(dir+"/f"+strconv.Itoa(i), syscall.O_WRONLY|syscall.O_CREAT, 0o644)
			if err != nil {
				return 0
			}
			_ = syscall.Close(fd)
		}
		d := float64(time.Since(t0).Nanoseconds()) / nWrite
		for i := 0; i < nWrite; i++ {
			_ = syscall.Unlink(dir + "/f" + strconv.Itoa(i))
		}
		return d
	}
	b.writeOpenClassNS = run("/tmp/fcb")
	b.writeOpenNoClassNS = run("/run/fcbn")
	b.ok = b.readOpenNS > 0 && b.writeOpenClassNS > 0 && b.writeOpenNoClassNS > 0
	return b
}

// fcSetEnabled flips xh_fc_cfg.enabled in the running object (guest-only: finds
// the map by name through the bpf ID iterator), so the bench can separate the
// cost of the file-chain hooks from the rest of the sensor.
func fcSetEnabled(on bool) bool {
	var id cebpf.MapID
	for {
		next, err := cebpf.MapGetNextID(id)
		if err != nil {
			return false
		}
		id = next
		m, err := cebpf.NewMapFromID(id)
		if err != nil {
			continue
		}
		info, err := m.Info()
		if err != nil || info.Name != "xh_fc_cfg" {
			_ = m.Close()
			continue
		}
		v := struct {
			Enabled      uint32
			ReaderFilter uint32
			MaxAge       uint64
		}{ReaderFilter: 1, MaxAge: uint64((24 * time.Hour).Nanoseconds())}
		if on {
			v.Enabled = 1
		}
		err = m.Update(uint32(0), v, cebpf.UpdateAny)
		_ = m.Close()
		return err == nil
	}
}

func fcBenchReport(base fcBench) {
	on := fcBenchAll()
	offOK := fcSetEnabled(false)
	off := fcBenchAll()
	onAgainOK := fcSetEnabled(true)
	fmt.Printf("FILECHAIN_BENCH ok=%v toggle_ok=%v ns_per_op (VM, KVM, single thread, tmpfs; 60000 read-opens / 2000 fresh-file creates)\n", base.ok && on.ok && off.ok, offOK && onAgainOK)
	fmt.Printf("FILECHAIN_BENCH no_xhelix{read_open=%.0f write_open_class=%.0f write_open_noclass=%.0f}\n", base.readOpenNS, base.writeOpenClassNS, base.writeOpenNoClassNS)
	fmt.Printf("FILECHAIN_BENCH sensor_filechain_cfg_off{read_open=%.0f write_open_class=%.0f write_open_noclass=%.0f} (all other hooks + fentry attached but returning after one array lookup)\n", off.readOpenNS, off.writeOpenClassNS, off.writeOpenNoClassNS)
	fmt.Printf("FILECHAIN_BENCH sensor_filechain_on{read_open=%.0f write_open_class=%.0f write_open_noclass=%.0f}\n", on.readOpenNS, on.writeOpenClassNS, on.writeOpenNoClassNS)
}

func runFileChainEvict(col *collector, p *pipeline.Pipeline, tree *proctree.Graph, sensor *ebpf.Sensor, chk func(string, bool, string)) {
	_ = os.MkdirAll(fcDir+"/ev", 0o755)
	plain, prot, chm := fcDir+"/ev/plain.sh", fcDir+"/ev/prot", fcDir+"/ev/chm"
	type tgt struct {
		w  *fcProc
		ok bool
	}
	mk := func(tag, out, mode, perm string, chmod bool) tgt {
		env := []string{"FC_GO=" + fcDir + "/go-" + tag, "FC_OUT=" + out, "FC_MODE=" + mode, "FC_PERM=" + perm}
		if chmod {
			env = append(env, "FC_CHMOD=1")
		}
		w, ok := fcStart(col, tree, "fcdrop", 0, env...)
		if ok {
			fcGo(tag)
			_ = w.cmd.Wait()
		}
		return tgt{w, ok}
	}
	tp := mk("evp", plain, "script", "644", false)
	tx := mk("evx", prot, "copy", "755", false)
	tc := mk("evc", chm, "copy", "644", true)
	time.Sleep(300 * time.Millisecond)
	k0 := sensor.Health().FileChain
	var c0 map[string]uint64
	if k0 != nil {
		c0 = k0.Counters
	}
	d0 := func(h *sensors.FileChainHealth, n string) uint64 {
		if h == nil || c0 == nil {
			return 0
		}
		return h.Counters[n] - c0[n]
	}
	fcQuiet.Store(true)
	const writers, per = 26, 4000
	var procs []*exec.Cmd
	for i := 0; i < writers; i++ {
		dir := fmt.Sprintf("%s/ev/f%d", fcDir, i)
		_ = os.MkdirAll(dir, 0o755)
		c := scRole("fcflood")
		c.Env = append(c.Env, "FC_GO="+fcDir+"/go-flood", "FC_DIR="+dir, "FC_N="+strconv.Itoa(per))
		if err := c.Start(); err == nil {
			procs = append(procs, c)
		}
	}
	fcGo("flood")
	for _, c := range procs {
		_ = c.Wait()
	}
	// a single writer over its budget
	_ = os.MkdirAll(fcDir+"/ev/flooder", 0o755)
	fl := scRole("fcflood")
	fl.Env = append(fl.Env, "FC_GO="+fcDir+"/go-flooder", "FC_DIR="+fcDir+"/ev/flooder", "FC_N=6000")
	flOK := fl.Start() == nil
	if flOK {
		fcGo("flooder")
		_ = fl.Wait()
	}
	time.Sleep(500 * time.Millisecond)
	fcQuiet.Store(false)
	// the pipeline is ~100k events behind: wait for a marker exec to come out the
	// other end before judging anything (a slow consumer is not a missed hit)
	drained := fcDrain(col)
	k1 := sensor.Health().FileChain
	ev, evSeen := col.wait(20*time.Second, func(ev model.Event) bool {
		return flOK && int(ev.PID) == fl.Process.Pid && ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "write_flood"
	})
	chk("d_pipeline_drained_after_flood", drained, fmt.Sprintf("marker exec observed after the flood backlog=%v loss=%+v", drained, p.FileChainStats().Loss))
	chk("d_class_churn_evicts_plain_entries", k1 != nil && d0(k1, "plain_new_entries") >= 100000 && k1.MapEntries <= k1.MapCapacity && k1.PlainEvictionsEstimate > 0,
		fmt.Sprintf("plain_new_entries +%d map_entries=%d/%d plain_lru_evictions_estimate=%d protected=%d/%d", d0(k1, "plain_new_entries"), entriesOf(k1), capOf(k1), evOf(k1), protOf(k1), protCapOf(k1)))
	chk("d_flooder_is_visible_as_write_flood", evSeen && ev.Tags["filechain_write_flood"] == "true" && d0(k1, "inserts_dropped_writer_flood") >= 1000 && d0(k1, "write_flood_events") >= 1 &&
		p.FileChainStats().Counters["write_flood_events"] >= 1,
		fmt.Sprintf("seen=%v tags=%v inserts_dropped_writer_flood +%d write_flood_events +%d userspace=%d", evSeen, ev.Tags, d0(k1, "inserts_dropped_writer_flood"), d0(k1, "write_flood_events"), p.FileChainStats().Counters["write_flood_events"]))
	// the plain entry was evicted: an interpreter read of it no longer hits
	if tp.ok {
		sh := exec.Command("/bin/busybox", "sh", plain)
		_ = sh.Start()
		spid := sh.Process.Pid
		_, hitSeen := col.wait(2500*time.Millisecond, func(ev model.Event) bool {
			return int(ev.PID) == spid && ev.Sensor == "ebpf.filechain" && ev.Tags["kind"] == "file_taint_hit"
		})
		_ = sh.Wait()
		chk("d_plain_entry_evicted_no_hit", !hitSeen, fmt.Sprintf("hit_for_evicted_plain_entry=%v (the documented residual: a plain 0644 payload is evictable)", hitSeen))
	} else {
		chk("d_plain_entry_evicted_no_hit", false, "plain writer not started")
	}
	// the protected entries survived the same churn and still hit
	if tx.ok && tc.ok {
		xp := fcExec(col, tree, prot, "true")
		xc := fcExec(col, tree, chm, "true")
		chk("d_protected_exec_bit_entry_survives_and_hits", xp.ok && fcTag(xp.ev, "dropped_by_pid") == strconv.Itoa(tx.w.pid) && strings.Contains(fcTag(xp.ev, "dropped_flags"), "exec_at_write") &&
			xp.ev.Tags["written_hit"] == "true", fmt.Sprintf("tags=%s", fcShow(xp.ev)))
		chk("d_protected_chmod_entry_survives_and_hits", xc.ok && fcTag(xc.ev, "dropped_by_pid") == strconv.Itoa(tc.w.pid) && strings.Contains(fcTag(xc.ev, "dropped_flags"), "chmod_x") &&
			xc.ev.Tags["written_hit"] == "true", fmt.Sprintf("tags=%s", fcShow(xc.ev)))
	} else {
		chk("d_protected_exec_bit_entry_survives_and_hits", false, "protected writers not started")
		chk("d_protected_chmod_entry_survives_and_hits", false, "protected writers not started")
	}
}

func entriesOf(h *sensors.FileChainHealth) int {
	if h == nil {
		return -1
	}
	return h.MapEntries
}
func capOf(h *sensors.FileChainHealth) int {
	if h == nil {
		return -1
	}
	return h.MapCapacity
}
func evOf(h *sensors.FileChainHealth) uint64 {
	if h == nil {
		return 0
	}
	return h.PlainEvictionsEstimate
}
func protOf(h *sensors.FileChainHealth) int {
	if h == nil {
		return -1
	}
	return h.ProtectedEntries
}
func protCapOf(h *sensors.FileChainHealth) int {
	if h == nil {
		return -1
	}
	return h.ProtectedCapacity
}

// fcRootOwnChain makes the guest's initramfs paths the engine verifies
// (the canonical interpreter/copier and the fixture's own install dir) truly
// root-owned and not group/world-writable. The initramfs files are owned by the
// build user (uid 65534); the guest runs as root and is disposable, so the
// real ownership check (lstat, no fake) is exercised against real ownership.
func fcRootOwnChain() {
	for _, d := range []string{"/", "/usr", "/usr/local", "/usr/local/bin", "/bin", "/sbin", "/usr/bin", "/usr/sbin"} {
		if st, err := os.Lstat(d); err == nil && st.IsDir() {
			_ = os.Lchown(d, 0, 0)
			_ = os.Chmod(d, st.Mode().Perm()&^0o022)
		}
	}
	for _, f := range []string{"/bin/busybox", "/bin/sh", "/usr/local/bin/vm-lineage"} {
		if st, err := os.Lstat(f); err == nil {
			_ = os.Lchown(f, 0, 0)
			if st.Mode()&os.ModeSymlink == 0 {
				_ = os.Chmod(f, st.Mode().Perm()&^0o022)
			}
		}
	}
	var out []string
	for _, f := range []string{"/", "/bin", "/bin/busybox", "/usr", "/usr/local", "/usr/local/bin", "/tmp"} {
		if st, err := os.Lstat(f); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				out = append(out, fmt.Sprintf("%s=uid%d/%o", f, sys.Uid, sys.Mode&0o7777))
			}
		}
	}
	fmt.Printf("FILECHAIN_GUEST_OWNERSHIP %s\n", strings.Join(out, " "))
}

// fcDrain waits (up to 3 minutes) until an exec started now is observed, i.e.
// the consumer has worked through everything queued before it.
func fcDrain(col *collector) bool {
	c := exec.Command("/bin/busybox", "true")
	if err := c.Start(); err != nil {
		return false
	}
	pid := c.Process.Pid
	_ = c.Wait()
	_, ok := col.wait(3*time.Minute, isKind(pid, "ebpf.proc", "proc_spawn"))
	return ok
}
