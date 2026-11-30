//go:build linux && xhelix_vm

// Connect dedupe (pipeline stage before rule evaluation). One TCP connect() is
// reported by TWO kernel hooks (sys_enter_connect tracepoint: no src_port;
// kprobe/tcp_connect: src_port + local_ip). REAL kernel records through the REAL
// pipeline with a weak test rule that matches every net_connect:
//
//	tcp2     one process, two real connect() calls to the same dst    -> 2 evaluated
//	udp      connect() on a datagram socket (tracepoint only)          -> 1 evaluated
//	refused  connect() to a closed port (SYN sent, RST back)           -> 1 evaluated
//	unreach  non-blocking connect() to a documentation address         -> 1 evaluated
//
// Asserted: raw records per connect are what the kernel produced (2 for a
// TCP connect), evaluated == real connect() calls, withheld records are
// counted, the connstate row still gets the kprobe-only fields (src_port,
// local_ip) and is not left unbound, replaying the SAME raw records with the
// kill switch restores the old double evaluation, and a kprobe record on its
// own (first record lost) is promoted and evaluated.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/rules"
)

const ddRuleID = "vm.dedupe_connect"

var (
	ddMu     sync.Mutex
	ddAlerts = map[string]int{} // "pid:dst_port" -> alerts of the weak rule
)

func ddEmit(a model.Alert) {
	if a.RuleID != ddRuleID {
		return
	}
	ddMu.Lock()
	ddAlerts[fmt.Sprintf("%d:%s", a.Event.PID, a.Event.Tags["dst_port"])]++
	ddMu.Unlock()
}

func ddCount(pid int, port string) int {
	ddMu.Lock()
	defer ddMu.Unlock()
	return ddAlerts[fmt.Sprintf("%d:%s", pid, port)]
}

var ddWeakRule = []model.Rule{{ID: ddRuleID, Match: `event.sensor == "ebpf.net" && event.tags["kind"] == "net_connect"`}}

// ddRole is the dialer child: it issues real connect() syscalls and exits.
func ddRole() {
	port, _ := strconv.Atoi(os.Getenv("XH_DD_PORT"))
	sa := &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
	switch os.Getenv("XH_DD_MODE") {
	case "tcp2":
		for i := 0; i < 2; i++ {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
			if err != nil {
				fmt.Println("DD_ERR", err)
				return
			}
			err = syscall.Connect(fd, sa)
			fmt.Printf("DD_CONNECT %d err=%v\n", i, err)
			_ = syscall.Close(fd)
			time.Sleep(300 * time.Millisecond) // two distinct connect() calls, not one burst
		}
	case "udp":
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		fmt.Printf("DD_CONNECT udp err=%v\n", syscall.Connect(fd, sa))
		_ = syscall.Close(fd)
	case "refused":
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		fmt.Printf("DD_CONNECT refused err=%v\n", syscall.Connect(fd, sa))
		_ = syscall.Close(fd)
	case "unreach":
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
		fmt.Printf("DD_CONNECT unreach err=%v\n", syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: [4]byte{203, 0, 113, 1}}))
		_ = syscall.Close(fd)
	}
	time.Sleep(200 * time.Millisecond)
}

type ddRun struct {
	pid                    int
	tp, kp, dupTagged, pri int
	alerts                 int
	out                    []model.Event // raw net_connect records of the pid, arrival order
}

func ddDial(col *collector, mode string, port int) ddRun {
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), "XHELIX_LINEAGE_ROLE=dddial", "XH_DD_MODE="+mode, "XH_DD_PORT="+strconv.Itoa(port))
	c.Stdout = os.Stdout
	t := time.AfterFunc(8*time.Second, func() { _ = c.Process.Kill() })
	defer t.Stop()
	if err := c.Start(); err != nil {
		return ddRun{}
	}
	r := ddRun{pid: c.Process.Pid}
	_ = c.Wait()
	time.Sleep(600 * time.Millisecond) // let the dispatch loop drain
	for _, ev := range col.rawSnapshot() {
		if int(ev.PID) != r.pid || ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_connect" || ev.Tags["dst_port"] != strconv.Itoa(port) {
			continue
		}
		r.out = append(r.out, ev)
		if ev.Tags["src_port"] != "" {
			r.kp++
		} else {
			r.tp++
		}
		if ev.Tags["connect_duplicate"] == "true" {
			r.dupTagged++
		} else {
			r.pri++
		}
	}
	r.alerts = ddCount(r.pid, strconv.Itoa(port))
	return r
}

func ddReplay(raw []model.Event, off bool) (int, connstate.ConnectDedupeStats) {
	n := 0
	eng, err := rules.NewEngine(func(a model.Alert) {
		if a.RuleID == ddRuleID {
			n++
		}
	})
	if err != nil || eng.Load(ddWeakRule) != nil {
		return -1, connstate.ConnectDedupeStats{}
	}
	p := &pipeline.Pipeline{Rules: eng, Emit: func(model.Alert) {}, DedupeConnectOff: off}
	for _, ev := range raw {
		e := nfCloneEvent(ev)
		delete(e.Tags, "connect_duplicate")
		p.Handle(context.Background(), e)
	}
	return n, p.ConnectDedupeStats()
}

func runDedupe(col *collector, p *pipeline.Pipeline, conns *connstate.Table, failed *bool) {
	chk := func(name string, ok bool, detail string) { check("dedupe_"+name, ok, detail, failed) }
	if p.Rules == nil || p.Rules.Load(ddWeakRule) != nil {
		chk("setup", false, "weak rule not loaded")
		return
	}
	defer func() { _ = p.Rules.Load(nil) }()
	ln := rqListenAny()
	defer ln.close()
	if ln.fd < 0 {
		chk("setup", false, "listener not started")
		return
	}
	go func() {
		for {
			cfd, _, err := syscall.Accept(ln.fd)
			if err != nil {
				return
			}
			_ = syscall.Close(cfd)
		}
	}()
	// a port with nothing listening (the listener's neighbour is not guaranteed
	// free, so bind-probe a fresh one and close it)
	closedPort := 0
	if l2 := rqListenAny(); l2.fd >= 0 {
		closedPort = l2.port
		l2.close()
	}
	before := p.ConnectDedupeStats()

	a := ddDial(col, "tcp2", ln.port)
	b := ddDial(col, "udp", ln.port)
	c := ddDial(col, "refused", closedPort)
	d := ddDial(col, "unreach", 9)
	fmt.Printf("DEDUPE_RAW tcp2{pid=%d tp=%d kp=%d withheld=%d evaluated_records=%d alerts=%d} udp{tp=%d kp=%d withheld=%d alerts=%d} refused{tp=%d kp=%d withheld=%d alerts=%d} unreach{tp=%d kp=%d withheld=%d alerts=%d}\n",
		a.pid, a.tp, a.kp, a.dupTagged, a.pri, a.alerts, b.tp, b.kp, b.dupTagged, b.alerts, c.tp, c.kp, c.dupTagged, c.alerts, d.tp, d.kp, d.dupTagged, d.alerts)

	// 1. one real TCP connect = two raw records, ONE evaluation; two real connects = 2
	chk("tcp_connect_is_two_raw_records_one_evaluation", a.pid != 0 && a.tp == 2 && a.kp == 2 && a.dupTagged == 2 && a.pri == 2 && a.alerts == 2,
		fmt.Sprintf("two real connect() calls: raw tracepoint=%d kprobe=%d (per connect: 2 raw) withheld=%d evaluated_records=%d rule_alerts=%d (want 4/2/2/2: once per connect, two distinct connects both evaluated)",
			a.tp, a.kp, a.dupTagged, a.pri, a.alerts))
	// the withheld record is the kprobe one (second in kernel causal order)
	wk := 0
	for _, ev := range a.out {
		if ev.Tags["connect_duplicate"] == "true" && ev.Tags["src_port"] != "" && ev.Tags["local_ip"] != "" {
			wk++
		}
	}
	chk("withheld_record_is_the_kprobe_one", wk == 2, fmt.Sprintf("withheld kprobe records carrying src_port+local_ip=%d", wk))
	// 2. tracepoint-only connects are evaluated, never lost
	chk("udp_connect_tracepoint_only_is_evaluated", b.pid != 0 && b.tp == 1 && b.kp == 0 && b.alerts == 1 && b.dupTagged == 0,
		fmt.Sprintf("udp connect: raw tp=%d kp=%d withheld=%d alerts=%d", b.tp, b.kp, b.dupTagged, b.alerts))
	chk("refused_connect_evaluated_once", c.pid != 0 && c.tp == 1 && c.alerts == 1 && c.dupTagged == c.tp+c.kp-1,
		fmt.Sprintf("refused connect: raw tp=%d kp=%d withheld=%d alerts=%d", c.tp, c.kp, c.dupTagged, c.alerts))
	chk("unreachable_connect_evaluated_once", d.pid != 0 && d.tp == 1 && d.alerts == 1 && d.dupTagged == d.tp+d.kp-1,
		fmt.Sprintf("unreachable connect: raw tp=%d kp=%d (kp=0 means the kernel failed before tcp_connect: tracepoint-only) withheld=%d alerts=%d", d.tp, d.kp, d.dupTagged, d.alerts))
	// 3. counters
	after := p.ConnectDedupeStats()
	rawAll := a.tp + a.kp + b.tp + b.kp + c.tp + c.kp + d.tp + d.kp
	wantDup := a.dupTagged + b.dupTagged + c.dupTagged + d.dupTagged
	fmt.Printf("DEDUPE_STATS delta{events_total=%d evaluated=%d duplicates_suppressed=%d duplicate_unmatched=%d reverse_merged=%d unpaired_tracepoint=%d row_enriched=%d} state{size=%d evictions=%d expired=%d} (suite raw records=%d withheld_tagged=%d)\n",
		after.EventsTotal-before.EventsTotal, after.Evaluated-before.Evaluated, after.DuplicatesSuppressed-before.DuplicatesSuppressed,
		after.DuplicateUnmatched-before.DuplicateUnmatched, after.ReverseMerged-before.ReverseMerged, after.UnpairedTracepoint-before.UnpairedTracepoint,
		after.RowEnriched-before.RowEnriched, after.StateSize, after.StateEvictions, after.StateExpired, rawAll, wantDup)
	chk("counters_match_raw_records", after.DuplicatesSuppressed-before.DuplicatesSuppressed >= uint64(wantDup) &&
		after.EventsTotal-before.EventsTotal >= uint64(rawAll) && after.Evaluated-before.Evaluated >= uint64(rawAll-wantDup) &&
		after.EventsTotal-before.EventsTotal == (after.Evaluated-before.Evaluated)+(after.DuplicatesSuppressed-before.DuplicatesSuppressed),
		fmt.Sprintf("events_total=%d == evaluated=%d + duplicates_suppressed=%d (>= the dialers' %d raw / %d withheld; other suites' connects can add)",
			after.EventsTotal-before.EventsTotal, after.Evaluated-before.Evaluated, after.DuplicatesSuppressed-before.DuplicatesSuppressed, rawAll, wantDup))
	// 4. the connstate row kept the kprobe-only fields and was rebound, not duplicated
	enriched, unbound := 0, 0
	for _, r := range conns.SnapshotByPID(uint32(a.pid)) {
		if r.Tuple.DstPort != uint16(ln.port) {
			continue
		}
		if r.Tuple.SrcPort != 0 && r.LocalAddr.IsValid() && r.LocalAddr.String() == "127.0.0.1" && r.FromConnect {
			enriched++
		}
		if r.Tuple.SrcPort == 0 {
			unbound++
		}
	}
	chk("connstate_row_enriched_by_withheld_kprobe", enriched >= 1 && unbound == 0,
		fmt.Sprintf("rows of the dialer to the listener: with src_port+local_ip+FromConnect=%d, still-unbound(src_port 0)=%d", enriched, unbound))
	// 5. kill switch on the SAME raw records: legacy double evaluation
	off, offSt := ddReplay(a.out, true)
	on, onSt := ddReplay(a.out, false)
	chk("kill_switch_restores_double_evaluation", off == len(a.out) && on == a.pri && !offSt.Enabled && onSt.DuplicatesSuppressed == uint64(a.dupTagged),
		fmt.Sprintf("replay of the dialer's %d raw records: dedupe_off alerts=%d (legacy: every record), dedupe_on alerts=%d (want %d)", len(a.out), off, on, a.pri))
	// 6. the first record lost: a lone kprobe record is promoted, not dropped
	var lone []model.Event
	for _, ev := range a.out {
		if ev.Tags["src_port"] != "" {
			lone = append(lone, ev)
			break
		}
	}
	pr, prSt := ddReplay(lone, false)
	chk("promoted_duplicate_when_first_record_lost", len(lone) == 1 && pr == 1 && prSt.DuplicateUnmatched == 1 && prSt.DuplicatesSuppressed == 0,
		fmt.Sprintf("lone real kprobe record: alerts=%d duplicate_unmatched=%d duplicates_suppressed=%d (want 1/1/0)", pr, prSt.DuplicateUnmatched, prSt.DuplicatesSuppressed))
}
