//go:build linux && xhelix_vm

// Guest-only Phase L0 lineage regression (docs/LEARNING_AND_CAUSAL_ENGINE_REVIEW_2026-11-29.md
// §9.2 L0). Must run only as PID 1's child inside run_preflight.py's VM.
//
// It loads the PRODUCTION xhelix-progs.o through the real sensors/ebpf
// backend, feeds every decoded event through the real pipeline.Handle into a
// real proctree + connstate, and asserts:
//
//	(a) an exec'd child of an exec'd parent links (parent edge, matching
//	    non-zero PIDNamespaceID equal to /proc/<pid>/ns/pid, parent generation
//	    claimed in the same record) and inherits the parent's source;
//	(b) a fork-only child (raw fork, never execs) becomes a node with the
//	    parent's inherited source;
//	(c) an accepted TCP connection produces net_accept attributed to the
//	    server pid and an inbound connstate flow;
//	(d) the captured namespace is the task's OWN namespace: a CLONE_NEWPID
//	    child reports its new namespace and does not link across it, and a
//	    process that unshare(CLONE_NEWPID)'d (own ns unchanged, children ns
//	    new) reports its own namespace, not pid_for_children;
//	(e) a pid-only node seeded by BootstrapFromProc (real /proc starttime)
//	    is upgraded by the real fork record of that process, and the same
//	    record with a different parent start time (PID reuse) is refused.
//	(f) P2b-A storm: ~10k fork/exec children across a 4-level tree with
//	    kernel fork-rate-guard drops AND consumer-induced fork/exit drops; the
//	    bounded /proc reconciler (loss-triggered) must leave 0 wrong parents,
//	    every survivor attached (observed/repaired) or explicitly unknown, no
//	    leaked exit-dropped nodes, attach_ratio >= 0.99; real PID reuse
//	    (ns_last_pid) never yields a wrong parent; clone(CLONE_PARENT) is
//	    attributed to the real parent; orphans are marked reparented.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/hopjoin"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/pkglifecycle"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/requestscope"
	"github.com/xhelix/xhelix/pkg/rules"
	"github.com/xhelix/xhelix/pkg/sessionchain"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/pkg/webroot"
	"github.com/xhelix/xhelix/sensors"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

const anchor = 777

// rawForkSleeper forks WITHOUT exec. The child only issues raw syscalls
// (nanosleep, exit_group) so it never touches the (single-threaded, copied)
// Go runtime state.
func rawForkSleeper(sec int64) (int, error) {
	ts := unix.Timespec{Sec: sec}
	pid, _, errno := syscall.RawSyscall(syscall.SYS_FORK, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	if pid == 0 {
		syscall.RawSyscall(syscall.SYS_NANOSLEEP, uintptr(unsafe.Pointer(&ts)), 0, 0)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		for {
		}
	}
	return int(pid), nil
}

// serverRole is exec'd by the controller. After "go" it raw-forks a sleeper,
// execs a child, then accepts one TCP connection.
func serverRole() {
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() || in.Text() != "go" {
		fmt.Println("SERVER_NO_GO")
		return
	}
	fpid, err := rawForkSleeper(4)
	if err != nil {
		fmt.Printf("FORK_ERR=%v\n", err)
		return
	}
	go func() { var ws unix.WaitStatus; _, _ = unix.Wait4(fpid, &ws, 0, nil) }()
	fmt.Printf("FORK_CHILD=%d\n", fpid)
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=sleep")
	if err := child.Start(); err != nil {
		fmt.Printf("EXEC_ERR=%v\n", err)
		return
	}
	fmt.Printf("EXEC_CHILD=%d\n", child.Process.Pid)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("LISTEN_ERR=%v\n", err)
		return
	}
	fmt.Printf("LISTEN=%d\n", ln.Addr().(*net.TCPAddr).Port)
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(6 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		fmt.Printf("ACCEPT_ERR=%v\n", err)
		return
	}
	fmt.Println("ACCEPTED")
	_, _ = io.Copy(io.Discard, c)
	c.Close()
	ln.Close()
	_ = child.Wait()
	time.Sleep(2 * time.Second)
}

type collector struct {
	mu     sync.Mutex
	events []model.Event
}

// snapshot returns the events that went through the pipeline's full stamping:
// the withheld second record of a connect (pipeline connect dedupe) is left out,
// as the production consumers never see it either. rawSnapshot keeps it.
func (c *collector) snapshot() []model.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]model.Event, 0, len(c.events))
	for _, ev := range c.events {
		if ev.Tags["connect_duplicate"] != "true" {
			out = append(out, ev)
		}
	}
	return out
}

func (c *collector) rawSnapshot() []model.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]model.Event(nil), c.events...)
}

func (c *collector) add(ev model.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *collector) find(match func(model.Event) bool) (model.Event, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var last model.Event
	found := false
	for _, ev := range c.events {
		// The withheld second record of a connect (pipeline connect dedupe) never
		// went through the pipeline's stamping, so it is not "the" event of that
		// connect; snapshot() still returns it (raw record counts).
		if ev.Tags["connect_duplicate"] == "true" {
			continue
		}
		if match(ev) {
			last, found = ev, true
		}
	}
	return last, found
}

func (c *collector) wait(d time.Duration, match func(model.Event) bool) (model.Event, bool) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ev, ok := c.find(match); ok {
			return ev, true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return model.Event{}, false
}

func isKind(pid int, sensor, kind string) func(model.Event) bool {
	return func(ev model.Event) bool {
		return int(ev.PID) == pid && ev.Sensor == sensor && ev.Tags["kind"] == kind
	}
}

func nsInode(pid int, which string) uint64 {
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, which))
	if err != nil {
		return 0
	}
	// Links read "pid:[N]" for both ns/pid and ns/pid_for_children.
	if i := strings.Index(link, ":["); i >= 0 {
		link = link[i+2:]
	}
	link = strings.TrimSuffix(link, "]")
	n, _ := strconv.ParseUint(link, 10, 64)
	return n
}

// lossProbe reads the live sensor loss counters (set once the sensor started).
var lossProbe func() sensors.Health

// lossLine renders every loss counter the sensor exposes.
func lossLine(h sensors.Health) string {
	return fmt.Sprintf("count=%d kernel=%d fork_rate=%d ringbuf=%d consumer_full=%d decode=%d events=%d low(kernel=%d consumer=%d) high_priority_drops_total=%d",
		h.DropCount, h.DropKernel, h.DropForkRateLimited, h.DropRingbuf, h.DropConsumerFull, h.DropDecode, h.EventsReceived,
		h.DropKernelLow, h.DropConsumerLow, h.HighPriorityDropsTotal)
}

// missDiag prints, for one missing effect, every raw collector record that
// names it (any sensor, any phase) so a loss can be told from a mis-tag.
func missDiag(col *collector, what, token string) {
	n := 0
	for _, ev := range col.rawSnapshot() {
		if rqTokenIn(ev.Tags["argv"], token) || strings.Contains(ev.Tags["argv"], token) {
			n++
			fmt.Printf("LINEAGE_MISS %s token=%s raw sensor=%s kind=%s pid=%d tid=%d root=%q dup=%q\n", what, token, ev.Sensor, ev.Tags["kind"], ev.PID, ev.TID, ev.Tags["root_id"], ev.Tags["connect_duplicate"])
		}
	}
	fmt.Printf("LINEAGE_MISS %s token=%s raw_records_naming_it=%d\n", what, token, n)
	// A proc_spawn whose argv could not be read (the decoder reads
	// /proc/<pid>/cmdline AFTER the event left the ring buffer) is one record
	// that names nothing: list those so a lost-argv record is distinguishable
	// from a lost record.
	empty := 0
	for _, ev := range col.rawSnapshot() {
		if ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" && ev.Tags["argv"] == "" {
			empty++
			if empty <= 8 {
				fmt.Printf("LINEAGE_MISS %s empty_argv_spawn pid=%d image=%q path=%q\n", what, ev.PID, ev.Image, ev.Tags["path"])
			}
		}
	}
	fmt.Printf("LINEAGE_MISS %s proc_spawn_with_empty_argv=%d\n", what, empty)
}

func check(name string, ok bool, detail string, failed *bool) {
	verdict := "PASS"
	if !ok {
		verdict = "FAIL"
		*failed = true
		if lossProbe != nil {
			fmt.Printf("LINEAGE_LOSS_AT_FAIL %s %s\n", name, lossLine(lossProbe()))
		}
	}
	fmt.Printf("LINEAGE_CHECK %s=%s %s\n", name, verdict, detail)
}

func main() {
	switch os.Getenv("XHELIX_LINEAGE_ROLE") {
	case "server":
		serverRole()
		return
	case "sleep":
		time.Sleep(3 * time.Second)
		return
	case "storm-mid":
		stormMidRole()
		return
	case "napms":
		time.Sleep(1500 * time.Millisecond)
		return
	case "reuse":
		reuseRole()
		return
	case "cloneparent":
		cloneParentRole()
		return
	case "cpmid":
		cloneParentMidRole()
		return
	case "nfserver":
		nfServerRole()
		return
	case "nfclient":
		nfClientRole()
		return
	case "nfpre":
		nfPreexistRole()
		return
	case "nfbidisrv":
		nfBidiSrvRole()
		return
	case "nfbidicli":
		nfBidiCliRole()
		return
	case "nflong":
		nfLongRole()
		return
	case "nfchurn":
		nfChurnRole()
		return
	case "rqworker", "rqmux", "rqexec", "rqslow", "rqedge", "rqthreads":
		requestRole(os.Getenv("XHELIX_LINEAGE_ROLE"))
		return
	case "argvchild":
		argvChildRole()
		return
	case "hpfpm", "hpphp", "hpnginx", "hpmysqld", "hpattacker", "hpevil", "hpexec":
		hopRole(os.Getenv("XHELIX_LINEAGE_ROLE"))
		return
	case "scmon", "scpriv", "scshell", "scsudo", "scforge":
		sessionRole(os.Getenv("XHELIX_LINEAGE_ROLE"))
		return
	case "dddial":
		ddRole()
		return
	case "fcdrop", "fcmid", "fcworker", "fcflood", "fcself":
		fcRole(os.Getenv("XHELIX_LINEAGE_ROLE"))
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_LINEAGE") != "1" {
		fmt.Println("REFUSED: lineage fixture requires disposable guest init parent")
		os.Exit(125)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// P2b-B: sockets that exist BEFORE the sensor attaches (pre-existing flows).
	nfPre := nfStartPreexist()
	fcBenchBase = fcBenchAll()
	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ForkRatePerCPU: stormForkRatePerCPU,
		FCGIUnixPaths: []string{hpSock, hpSockSlow, hpSockStale}, FCGIUnixRefresh: 5 * time.Second,
		FCGIWorkerExes: []string{hpFpmBin},
		FileChain: ebpf.FileChainConfig{Enabled: true, ClassDirs: []string{"/tmp"}, Refresh: 5 * time.Second,
			ReaderExeGlobs: filechain.ReaderGlobs(nil)}})
	out := make(chan model.Event, 1<<16)
	lossProbe = sensor.Health
	if err := sensor.Start(ctx, out); err != nil {
		fmt.Printf("SENSOR_START_FAILED %v\n", err)
		perProgramLoadReport("/usr/lib/xhelix/xhelix-progs.o")
		fmt.Println("XHELIX_VM_LINEAGE_RESULT=FAIL")
		return
	}
	for _, prog := range sensor.Health().Programs {
		if strings.Contains(prog.Name, "fork") || strings.Contains(prog.Name, "accept") || strings.Contains(prog.Name, "proc_spawn") ||
			strings.Contains(prog.Name, "udp") || strings.Contains(prog.Name, "close") || strings.Contains(prog.Name, "tcp_") {
			fmt.Printf("LINEAGE_PROGRAM %s hook=%s state=%s %s\n", prog.Name, prog.Hook, prog.State, prog.Reason)
		}
	}

	tree := proctree.New(0)
	conns := connstate.New(0)
	nfInitEvictPipe()
	var alerts int
	// P2b-D: real anchor minter + audit-session binder (login names resolve
	// through a fixed table: the busybox guest has no /etc/passwd).
	srcStore, srcErr := source.Open("/tmp/lineage-source.db")
	if srcErr != nil {
		fmt.Printf("SOURCE_STORE_FAILED %v\n", srcErr)
		fmt.Println("XHELIX_VM_LINEAGE_RESULT=FAIL")
		return
	}
	defer srcStore.Close()
	origins := lineage.NewStore()
	ddEng, ddErr := rules.NewEngine(ddEmit) // no rules loaded except during the DEDUPE suite
	if ddErr != nil {
		fmt.Printf("RULES_ENGINE_FAILED %v\n", ddErr)
		fmt.Println("XHELIX_VM_LINEAGE_RESULT=FAIL")
		return
	}
	p := &pipeline.Pipeline{Rules: ddEng, ProcTree: tree, ConnTable: conns, FlowStats: nfFlowStats, Emit: func(model.Alert) { alerts++ },
		SourceMinter: source.NewMinter(srcStore, lineage.NewMinter(), origins, "vm"), Origins: origins,
		WebRoots: webroot.New(), Requests: requestscope.New(), Hops: hopjoin.New(hopjoin.Config{ClientExes: hpClientExes()}),
		RequestKernel: func() *sensors.FCGIHealth { return sensor.Health().FCGI },
		FileChain:     filechain.New(filechain.Config{BenignWriterExes: append(append([]string(nil), filechain.DefaultBenignWriterExes...), fcBenignGlob)}),
		PkgLifecycle:  pkglifecycle.New(nil),
		FileChainKernel: func() (*sensors.FileChainHealth, pipeline.FileChainLoss) {
			h := sensor.Health()
			return h.FileChain, pipeline.FileChainLoss{DropKernel: h.DropKernel, DropRingbuf: h.DropRingbuf, DropConsumerFull: h.DropConsumerFull, DropDecode: h.DropDecode}
		},
		SessionBinder: sessionchain.New(sessionchain.Config{Window: 6 * time.Second, ResolveUID: func(n string) (uint32, bool) {
			switch n {
			case "alice":
				return scAliceID, true
			case "bob":
				return scBobUID, true
			case "carol":
				return 1003, true
			}
			return 0, false
		}})}
	var col collector
	var storm stormState
	go func() {
		var pending []model.Event
		handle := func(ev model.Event) {
			if storm.shouldDrop(ev) {
				col.add(ev) // the collector still sees it; the pipeline does not
				return
			}
			// Handle moves dst_* to peer_* IN PLACE on non-outbound flows, so the
			// collector (ground-truth comparison against the decoded record)
			// gets a copy with the decoded dst_* restored next to the stamps.
			pristine := nfCloneEvent(ev)
			p.Handle(ctx, ev)
			if scCapture.Load() && ev.Sensor == "ebpf.proc" {
				scRecordAncestry(tree, ev)
			}
			storm.audit(tree, ev)
			if fcQuiet.Load() && ev.Sensor == "ebpf.filechain" && ev.Tags["fc_op"] == "write" {
				return // flood test: the pipeline saw it, the collector need not keep 100k of them
			}
			col.add(nfWithDecodedDst(ev, pristine))
			if nfEvictPipe != nil {
				nfEvictPipe.Handle(ctx, pristine)
			}
		}
		flush := time.NewTicker(50 * time.Millisecond)
		defer flush.Stop()
		for {
			if !storm.hold.Load() && len(pending) > 0 {
				for _, ev := range pending {
					handle(ev)
				}
				pending = nil
			}
			select {
			case <-flush.C:
				continue
			case ev := <-out:
				if storm.hold.Load() {
					pending = append(pending, ev)
					continue
				}
				handle(ev)
			case <-ctx.Done():
				return
			}
		}
	}()

	failed := false
	server := exec.Command(os.Args[0])
	server.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=server")
	stdin, _ := server.StdinPipe()
	stdout, _ := server.StdoutPipe()
	server.Stderr = os.Stdout
	if err := server.Start(); err != nil {
		fmt.Printf("SERVER_START_FAILED %v\n", err)
		fmt.Println("XHELIX_VM_LINEAGE_RESULT=FAIL")
		return
	}
	spid := server.Process.Pid
	sev, ok := col.wait(5*time.Second, isKind(spid, "ebpf.proc", "proc_spawn"))
	sid, idOK := proctree.IdentityFromEvent(sev)
	if !ok || !idOK || !tree.AttributeSourceProcess(sid, sev.CGroupID, anchor) {
		fmt.Printf("SERVER_NOT_GRAPHED seen=%v identity=%v ki=%+v\n", ok, idOK, sev.KernelIdentity)
		fmt.Println("XHELIX_VM_LINEAGE_RESULT=FAIL")
		return
	}
	// (e) setup: bootstrap graphs while the server is alive and has not yet
	// forked, so it is seeded pid-only with its /proc start time.
	bootTree, reuseTree := proctree.New(0), proctree.New(0)
	bootTree.BootstrapFromProc()
	reuseTree.BootstrapFromProc()
	serverNS := nsInode(spid, "pid")
	check("server_pidns_is_own_ns", sid.PIDNamespaceID != 0 && sid.PIDNamespaceID == serverNS,
		fmt.Sprintf("event=%d proc=%d", sid.PIDNamespaceID, serverNS), &failed)
	// Let > 1 clock tick pass so check (e)'s reused-generation variant
	// (claimed start between the server's start and the fork) is distinct
	// from the server's start at /proc tick granularity.
	time.Sleep(50 * time.Millisecond)
	fmt.Fprintln(stdin, "go")

	lines := bufio.NewScanner(stdout)
	var forkPID, execPID, port int
	for lines.Scan() {
		line := lines.Text()
		fmt.Printf("SERVER_OUT %s\n", line)
		if v, ok := strings.CutPrefix(line, "FORK_CHILD="); ok {
			forkPID, _ = strconv.Atoi(v)
		}
		if v, ok := strings.CutPrefix(line, "EXEC_CHILD="); ok {
			execPID, _ = strconv.Atoi(v)
		}
		if v, ok := strings.CutPrefix(line, "LISTEN="); ok {
			port, _ = strconv.Atoi(v)
			break
		}
		if strings.Contains(line, "_ERR=") || strings.Contains(line, "NO_GO") {
			break
		}
	}
	if port != 0 {
		if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), 2*time.Second); err == nil {
			_, _ = c.Write([]byte("ping"))
			c.Close()
		} else {
			fmt.Printf("CLIENT_DIAL_FAILED %v\n", err)
		}
	}

	// (a) exec'd child of an exec'd parent.
	cev, ok := col.wait(5*time.Second, isKind(execPID, "ebpf.proc", "proc_spawn"))
	cid, cidOK := proctree.IdentityFromEvent(cev)
	csrc, _ := tree.SourceOfProcess(cid, cev.CGroupID)
	anc := tree.Ancestors(uint32(execPID), 2)
	linked := len(anc) == 2 && int(anc[1].PID) == spid
	ki := cev.KernelIdentity
	check("a_exec_child_links", ok && cidOK && linked && csrc == anchor && cid.PIDNamespaceID == sid.PIDNamespaceID &&
		ki != nil && ki.ParentStartBootNS == sid.StartBootNS && int(cev.ParentPID) == spid,
		fmt.Sprintf("pid=%d seen=%v ppid=%d linked=%v source=%d pidns=%d parent_pidns=%d claimed_parent_start=%v server_start=%d",
			execPID, ok, cev.ParentPID, linked, csrc, cid.PIDNamespaceID, sid.PIDNamespaceID, kiParent(ki), sid.StartBootNS), &failed)

	// (b) fork-only child.
	fev, ok := col.wait(5*time.Second, isKind(forkPID, "ebpf.fork", "proc_fork"))
	fid, fidOK := proctree.IdentityFromEvent(fev)
	fsrc, _ := tree.SourceOfProcess(fid, fev.CGroupID)
	fanc := tree.Ancestors(uint32(forkPID), 2)
	_, execSeen := col.find(isKind(forkPID, "ebpf.proc", "proc_spawn"))
	check("b_fork_only_child_node", ok && fidOK && !execSeen && fsrc == anchor && len(fanc) == 2 && int(fanc[1].PID) == spid &&
		fid.PIDNamespaceID == nsInode(forkPID, "pid"),
		fmt.Sprintf("pid=%d fork_event=%v exec_event=%v source=%d ancestors=%d pidns=%d proc_pidns=%d",
			forkPID, ok, execSeen, fsrc, len(fanc), fid.PIDNamespaceID, nsInode(forkPID, "pid")), &failed)
	// (e) the real fork record upgrades the bootstrap node; a reused-PID
	// variant (a parent generation that started after the bootstrap read but
	// before the child — still a consistent record) must not.
	if ok && fev.KernelIdentity != nil {
		bootPipe := &pipeline.Pipeline{ProcTree: bootTree, Emit: func(model.Alert) {}}
		bootPipe.Handle(ctx, cloneForkEvent(fev, 0))
		eanc := bootTree.Ancestors(uint32(forkPID), 2)
		check("e_bootstrap_parent_upgraded_by_fork", bootTree.Stats().IdentityUpgrades >= 1 && len(eanc) == 2 && int(eanc[1].PID) == spid,
			fmt.Sprintf("upgrades=%d ancestors=%d claimed_parent_start=%d", bootTree.Stats().IdentityUpgrades, len(eanc), kiParent(fev.KernelIdentity)), &failed)
		gap := int64(fev.KernelIdentity.StartBootNS) - 1 - int64(fev.KernelIdentity.ParentStartBootNS)
		reusePipe := &pipeline.Pipeline{ProcTree: reuseTree, Emit: func(model.Alert) {}}
		reusePipe.Handle(ctx, cloneForkEvent(fev, uint64(max(gap, 0))))
		ranc := reuseTree.Ancestors(uint32(forkPID), 2)
		check("e_reused_pid_parent_not_upgraded", gap > int64(12*time.Millisecond) && reuseTree.Stats().IdentityUpgrades == 0 && len(ranc) == 1,
			fmt.Sprintf("claimed_shift_ns=%d upgrades=%d ancestors=%d", gap, reuseTree.Stats().IdentityUpgrades, len(ranc)), &failed)
	} else {
		check("e_bootstrap_parent_upgraded_by_fork", false, "no fork event", &failed)
	}
	// Go's exec.Command clone is also a fork; the exec child must have had one.
	_, execFork := col.find(isKind(execPID, "ebpf.fork", "proc_fork"))
	fmt.Printf("LINEAGE_INFO exec_child_fork_event_seen=%v\n", execFork)

	// (c) accept attribution.
	aev, ok := col.wait(5*time.Second, func(ev model.Event) bool {
		return ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_accept" && ev.Tags["src_port"] == strconv.Itoa(port)
	})
	var conn connstate.Conn
	var connOK bool
	if ok {
		peerPort, _ := strconv.Atoi(aev.Tags["dst_port"])
		conn, connOK = conns.Lookup(connstate.Tuple{Proto: connstate.ProtoTCP, SrcPort: uint16(port), DstAddr: netip.MustParseAddr("127.0.0.1"), DstPort: uint16(peerPort)})
	}
	check("c_accept_attributed", ok && int(aev.PID) == spid && aev.Tags["dst_ip"] == "127.0.0.1" && aev.Tags["direction"] == "inbound" &&
		connOK && conn.Direction == connstate.DirInbound && int(conn.PID) == spid,
		fmt.Sprintf("seen=%v pid=%d server=%d tags_peer=%s:%s local=%s:%s conn=%v dir=%v conn_pid=%d",
			ok, aev.PID, spid, aev.Tags["dst_ip"], aev.Tags["dst_port"], aev.Tags["local_ip"], aev.Tags["src_port"], connOK, conn.Direction, conn.PID), &failed)

	// (d1) CLONE_NEWPID child: own (new) namespace, no cross-namespace edge.
	nsChild := exec.Command(os.Args[0])
	nsChild.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=sleep")
	nsChild.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	if err := nsChild.Start(); err != nil {
		check("d1_newpid_child_own_ns", false, "start: "+err.Error(), &failed)
	} else {
		npid := nsChild.Process.Pid
		nev, ok := col.wait(5*time.Second, isKind(npid, "ebpf.proc", "proc_spawn"))
		nid, _ := proctree.IdentityFromEvent(nev)
		procNS := nsInode(npid, "pid")
		check("d1_newpid_child_own_ns", ok && nid.PIDNamespaceID != 0 && nid.PIDNamespaceID == procNS && procNS != nsInode(os.Getpid(), "pid"),
			fmt.Sprintf("pid=%d event=%d proc=%d controller=%d", npid, nid.PIDNamespaceID, procNS, nsInode(os.Getpid(), "pid")), &failed)
		_ = nsChild.Wait()
	}
	// (d2) unshare -p without --fork: the process's own ns is unchanged while
	// pid_for_children names the new ns; its exec record must report its own
	// ns, its forked child the new one, and no edge may cross the boundary.
	// The new namespace only becomes nameable (ns/pid_for_children) once it
	// has a reaper, so the unshared shell forks one background child first.
	un := exec.Command("/bin/busybox", "unshare", "-p", "/bin/busybox", "sh", "-c", "/bin/busybox sleep 3 & /bin/busybox sleep 3")
	if err := un.Start(); err != nil {
		check("d2_unshare_reports_own_ns", false, "start: "+err.Error(), &failed)
	} else {
		upid := un.Process.Pid
		time.Sleep(700 * time.Millisecond)
		own, forChildren := nsInode(upid, "pid"), nsInode(upid, "pid_for_children")
		uev, ok := col.wait(5*time.Second, func(ev model.Event) bool {
			return isKind(upid, "ebpf.proc", "proc_spawn")(ev) && strings.Contains(ev.Image, "busybox")
		})
		var got uint64
		if ok && uev.KernelIdentity != nil {
			got = uev.KernelIdentity.PIDNamespaceID
		}
		kev, kok := col.wait(3*time.Second, func(ev model.Event) bool {
			return ev.Sensor == "ebpf.fork" && int(ev.ParentPID) == upid
		})
		var kidNS uint64
		if kok && kev.KernelIdentity != nil {
			kidNS = kev.KernelIdentity.PIDNamespaceID
		}
		kidAnc := tree.Ancestors(kev.PID, 2)
		check("d2_unshare_reports_own_ns", ok && own != 0 && forChildren != 0 && own != forChildren && got == own && kok && kidNS == forChildren,
			fmt.Sprintf("pid=%d event=%d own=%d pid_for_children=%d fork_child=%d fork_child_pidns=%d", upid, got, own, forChildren, kev.PID, kidNS), &failed)
		check("d3_no_edge_across_pidns", kok && len(kidAnc) == 1,
			fmt.Sprintf("fork_child=%d ancestors=%d (want 1: node present, no cross-namespace parent)", kev.PID, len(kidAnc)), &failed)
		_ = un.Wait()
	}

	for lines.Scan() {
		fmt.Printf("SERVER_OUT %s\n", lines.Text())
	}
	_ = server.Wait()
	runSessions(&col, out, tree, p, srcStore, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runSessions", lossLine(sensor.Health()))
	runNetflow(&col, conns, nfPre, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runNetflow", lossLine(sensor.Health()))
	// After NETFLOW: the controller is the FastCGI client here, and its own
	// socket closes are (by design) outside the sensor's self-skip, so they leave
	// unknown-origin rows that the NETFLOW row-count check must not see.
	runRequests(&col, p, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runRequests", lossLine(sensor.Health()))
	runHops(&col, p, sensor, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runHops", lossLine(sensor.Health()))
	{
		h := sensor.Health()
		check("loss_counters_clean_before_flood_suites",
			h.DropForkRateLimited == 0 && h.DropKernel == 0 && h.DropRingbuf == 0 && h.DropConsumerFull == 0 && h.DropDecode == 0 && h.DropCount == 0,
			"after sessions/netflow/requests/hops, before the file-chain flood: "+lossLine(h), &failed)
	}
	runFileChain(&col, p, tree, sensor, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runFileChain", lossLine(sensor.Health()))
	runIncident(&col, p, tree, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runIncident", lossLine(sensor.Health()))
	runDedupe(&col, p, conns, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runDedupe", lossLine(sensor.Health()))
	runArgvBurst(&col, sensor.Health, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runArgvBurst", lossLine(sensor.Health()))
	runFloodExec(&col, sensor.Health, &failed)
	fmt.Printf("LINEAGE_LOSS_AFTER %s %s\n", "runFloodExec", lossLine(sensor.Health()))
	runStorm(ctx, sensor.Health, tree, &col, &storm, &failed)
	h := sensor.Health()
	st := tree.Stats()
	fmt.Printf("LINEAGE_HEALTH ancestry_available=%v reason=%q events=%d drop_kernel=%d drop_fork_rate=%d tree_nodes=%d uncertain_admission_drops=%d upgrades=%d\n",
		h.ProcessAncestryAvailable, h.ProcessAncestryReason, h.EventsReceived, h.DropKernel, h.DropForkRateLimited, st.NodeCount, st.AdmissionDrops, st.IdentityUpgrades)
	check("health_ancestry_available", h.ProcessAncestryAvailable, "", &failed)
	_ = sensor.Stop(context.Background())
	if failed {
		fmt.Println("XHELIX_VM_LINEAGE_RESULT=FAIL")
		return
	}
	fmt.Println("XHELIX_VM_LINEAGE_RESULT=PASS")
}

// perProgramLoadReport loads each program of the object on its own so one
// verifier rejection does not hide the others (diagnostic only).
func perProgramLoadReport(path string) {
	spec, err := cebpf.LoadCollectionSpec(path)
	if err != nil {
		fmt.Printf("LINEAGE_LOADREPORT spec_error=%v\n", err)
		return
	}
	for name, ps := range spec.Programs {
		if strings.HasPrefix(ps.SectionName, "lsm/") {
			continue
		}
		one := spec.Copy()
		for other := range one.Programs {
			if other != name {
				delete(one.Programs, other)
			}
		}
		coll, err := cebpf.NewCollection(one)
		if err != nil {
			msg := err.Error()
			if len(msg) > 600 {
				msg = msg[:600]
			}
			fmt.Printf("LINEAGE_LOADREPORT program=%s section=%s result=REJECTED %s\n", name, ps.SectionName, msg)
			continue
		}
		coll.Close()
		fmt.Printf("LINEAGE_LOADREPORT program=%s section=%s result=OK\n", name, ps.SectionName)
	}
}

// cloneForkEvent deep-copies a fork event (tags + kernel identity) and
// shifts the claimed parent start time by shift ns.
func cloneForkEvent(ev model.Event, shift uint64) model.Event {
	tags := make(map[string]string, len(ev.Tags))
	for k, v := range ev.Tags {
		tags[k] = v
	}
	ev.Tags = tags
	if ev.KernelIdentity != nil {
		ki := *ev.KernelIdentity
		ki.ParentStartBootNS += shift
		ev.KernelIdentity = &ki
	}
	return ev
}

func kiParent(k *model.KernelIdentity) uint64 {
	if k == nil {
		return 0
	}
	return k.ParentStartBootNS
}
