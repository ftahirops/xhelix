//go:build linux && xhelix_vm

// kgate is a differential test of the shadow gate against the real kernel
// cage (final review 2026-12-25, finding 4).
//
// For one hand-sealed policy it runs the same matrix of operations twice from
// a caged workload (cgroup slice xhelix-kgate.slice):
//
//	phase 1, cage NOT armed: the production ebpf sensor (scoped to the slice)
//	  emits events; each op's events go through shadowgate.Convert and
//	  Evaluator.Eval. This is what the shadow soak sees before arming.
//	phase 2, cage armed through the production path (xhelixctl cage add, the
//	  daemon's cagearm and egressguard): the real kernel verdict, EPERM or not.
//
// It prints one row per op with both verdicts and classifies every
// disagreement. Run only as a child of systemd on a disposable VM
// (tests/vm/kgate/run.sh); setup.sh/cleanup.sh create and remove the
// workload, user and unit.
package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/shadowgate"
	"github.com/xhelix/xhelix/sensors/ebpf"
)

const (
	workload   = "kgate"
	slicePath  = "/sys/fs/cgroup/xhelix.slice/xhelix-kgate.slice"
	policyPath = "/var/lib/xhelix/vm-policies/kgate.json"
)

type row struct {
	op      op
	events  []string // converted observations of phase 1 (display)
	shadow  string
	kernel  string // phase 2 errno name
	phase1  string // phase 1 errno name (nothing armed)
	p2ev    int    // events the sensor still emitted in phase 2
	verdict string // classification
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		runProbe()
		return
	}
	if os.Getppid() != 1 || os.Getenv("XHELIX_DISPOSABLE_KGATE") == "" {
		fmt.Println("REFUSED: kgate requires a systemd parent and XHELIX_DISPOSABLE_KGATE")
		os.Exit(125)
	}
	pol := buildPolicy(workload)
	if err := writePolicy(pol); err != nil {
		fatal("write policy", err)
	}
	ev, err := shadowgate.NewEvaluator(pol)
	if err != nil {
		fatal("NewEvaluator", err)
	}
	fmt.Printf("KGATE policy hash=%s egress=%d named=%d listen=%d not_allowed=%d CannotShadow=%q\n",
		pol.Hash[:12], len(pol.Egress), len(pol.EgressNamed), len(pol.Listen), len(pol.NotAllowed), ev.CannotShadow)
	portZeroProbe()

	closeL := startListeners()
	defer closeL()

	col := &collector{}
	sensor := ebpf.New(ebpf.Config{ObjectPath: "/usr/lib/xhelix/xhelix-progs.o", ScopeRefresh: 300 * time.Millisecond, RingbufSizeMB: 4,
		ScopeSlices: func() []string { return []string{slicePath} }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan model.Event, 4096)
	if err := sensor.Start(ctx, out); err != nil {
		fatal("sensor start", err)
	}
	go func() {
		for e := range out {
			col.add(e)
		}
	}()
	time.Sleep(1500 * time.Millisecond)

	var probe net.Conn
	var rd *bufio.Reader
	dial := func() {
		var err error
		probe, err = net.Dial("unix", ctlSock)
		if err != nil {
			fatal("dial probe (is kgate.service running in the slice?)", err)
		}
		rd = bufio.NewReader(probe)
	}
	dial()
	run := func(o op) (string, []model.Event) {
		mark := col.len()
		fmt.Fprintln(probe, o.ID)
		line, err := rd.ReadString('\n')
		if err != nil {
			fatal("probe read", err)
		}
		time.Sleep(600 * time.Millisecond)
		return strings.TrimSpace(line), col.since(mark)
	}

	// Phase 1 events go through the REAL pipeline path (connstate flow
	// resolution, then the unit observation) so the shadow sees the same
	// UnitObservation the daemon hands it: FlowKnown/FlowInbound for byte
	// events. An empty observation hid the production UDP coverage gap.
	sink := &obsSink{}
	pipe := &pipeline.Pipeline{ConnTable: connstate.New(0), UnitShadow: sink}
	observe := func(e *model.Event) baseline.UnitObservation {
		sink.have = false
		pipe.Handle(ctx, *e)
		if sink.have {
			return sink.obs
		}
		return baseline.UnitObservation{}
	}

	fmt.Println("KGATE cage status before arming:")
	sh("xhelixctl", "cage", "status")

	rows := make([]row, len(matrix))
	for i, o := range matrix {
		res, evs := run(o)
		rows[i] = row{op: o, phase1: res}
		var verdicts []shadowgate.Verdict
		gap := false
		for _, e := range evs {
			e := e
			uo := observe(&e)
			obs, ok := shadowgate.Convert(&e, &uo)
			if !ok {
				if d, g := shadowgate.UDPGapDest(&e, &uo); g {
					gap = true
					rows[i].events = append(rows[i].events, "gap(udp-bytes "+d+")")
					continue
				}
				k := e.Tags["kind"]
				if k == "net_bytes" {
					k += ":dir=" + e.Tags["dir"] + ",proto=" + e.Tags["protocol"] + ",unconn=" + e.Tags["udp_unconnected"] + ",dst=" + e.Tags["dst_ip"] + ":" + e.Tags["dst_port"]
				}
				rows[i].events = append(rows[i].events, "skip("+k+")")
				continue
			}
			v := ev.Eval(obs)
			verdicts = append(verdicts, v)
			rows[i].events = append(rows[i].events, fmt.Sprintf("%s/%s:%d->%s", obs.Kind, obs.Addr, obs.Port, resultName(v.Result)))
			if obs.Kind == shadowgate.KindListen {
				rows[i].events[len(rows[i].events)-1] = fmt.Sprintf("listen/proto%d:%d->%s", obs.Proto, obs.Port, resultName(v.Result))
			}
		}
		rows[i].shadow = shadowVerdict(verdicts, gap)
	}

	// The kernel guard needs an EMPTY slice to arm: stop the service, arm,
	// start it again (the same order the production start gate uses).
	probe.Close()
	fmt.Println("KGATE arming the cage (stop unit, xhelixctl cage add, start unit):")
	sh("systemctl", "stop", "kgate.service")
	if !sh("xhelixctl", "cage", "add", workload) {
		fatal("cage add", fmt.Errorf("see output above"))
	}
	sh("systemctl", "start", "kgate.service")
	time.Sleep(2 * time.Second)
	dial()
	sh("xhelixctl", "cage", "verify", workload)
	for i, o := range matrix {
		res, evs := run(o)
		rows[i].kernel = res
		for _, e := range evs {
			if _, ok := shadowgate.Convert(&e, &baseline.UnitObservation{}); ok {
				rows[i].p2ev++
			}
		}
		rows[i].verdict = classify(rows[i].shadow, kernelVerdict(res), o)
	}
	sh("xhelixctl", "cage", "status")

	report(rows)
	fmt.Println("KGATE disarming (the slice must be empty again):")
	probe.Close()
	sh("systemctl", "stop", "kgate.service")
	sh("xhelixctl", "cage", "remove", workload)
	sh("systemctl", "start", "kgate.service")
}

func fatal(msg string, err error) {
	fmt.Printf("KGATE_FATAL %s: %v\n", msg, err)
	os.Exit(1)
}

func sh(name string, args ...string) bool {
	cmd := exec.Command(name, args...)
	b, err := cmd.CombinedOutput()
	fmt.Printf("$ %s %s\n%s", name, strings.Join(args, " "), b)
	if err != nil {
		fmt.Println("  exit:", err)
		return false
	}
	return true
}

func writePolicy(p cagepolicy.Policy) error {
	raw, err := p.Encode()
	if err != nil {
		return err
	}
	return os.WriteFile(policyPath, raw, 0o644)
}

// portZeroProbe records what a wildcard-port entry does: the kernel loader
// side (EgressEndpoints) and the shadow side (NewEvaluator) must both refuse.
func portZeroProbe() {
	p := buildPolicy(workload)
	p.Egress = append(p.Egress, cagepolicy.EgressAllow{IP: "127.0.0.1", Port: 0, Proto: "tcp", Basis: []cagepolicy.Basis{}})
	p.Hash = p.ComputeHash()
	_, e1 := p.EgressEndpoints()
	_, e2 := shadowgate.NewEvaluator(p)
	fmt.Printf("KGATE wildcard-port entry (port 0): kernel-side EgressEndpoints err=%v ; shadow NewEvaluator err=%v\n", e1, e2)
}

// obsSink captures the observation the pipeline hands the shadow.
type obsSink struct {
	obs  baseline.UnitObservation
	have bool
}

func (s *obsSink) ObserveUnitEvent(_ model.Event, o baseline.UnitObservation) {
	s.obs, s.have = o, true
}

type collector struct {
	mu sync.Mutex
	ev []model.Event
}

func (c *collector) add(e model.Event) {
	if e.Sensor != "ebpf.net" {
		return
	}
	c.mu.Lock()
	c.ev = append(c.ev, e)
	c.mu.Unlock()
}
func (c *collector) len() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.ev) }
func (c *collector) since(i int) []model.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]model.Event(nil), c.ev[i:]...)
}

// startListeners opens a tcp and udp listener for every connect/sendto target
// except the "wrong port" ones, outside the cage, so an allowed op can finish.
func startListeners() func() {
	var closers []func()
	seen := map[string]bool{}
	for _, o := range matrix {
		if o.Kind == "bind" || o.Port == pWrong {
			continue
		}
		ip := strings.TrimPrefix(o.IP, "::ffff:")
		key := o.Net + ip + strconv.Itoa(o.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		addr := net.JoinHostPort(ip, strconv.Itoa(o.Port))
		if o.Net == "udp" {
			pc, err := net.ListenPacket("udp", addr)
			if err != nil {
				fatal("listen udp "+addr, err)
			}
			closers = append(closers, func() { pc.Close() })
			continue
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			fatal("listen tcp "+addr, err)
		}
		closers = append(closers, func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	return func() {
		for _, c := range closers {
			c()
		}
	}
}

func resultName(r shadowgate.Result) string {
	switch r {
	case shadowgate.Allowed:
		return "Allowed"
	case shadowgate.AllowedAmbiguousProto:
		return "AllowedAmbiguousProto"
	case shadowgate.ExpectedBlock:
		return "ExpectedBlock"
	case shadowgate.WouldBlock:
		return "WouldBlock"
	}
	return "Unattributed"
}

func report(rows []row) {
	fmt.Println("\nKGATE_TABLE id | operation | errno unarmed | errno armed | kernel verdict | shadow verdict | class | judged events when armed | shadow observations (unarmed run)")
	dis := 0
	for _, r := range rows {
		fmt.Printf("KGATE_ROW %s | %s [%s] | %s | %s | %s | %s | %s | %d | %s\n", r.op.ID, r.op.Desc, r.op.target(), r.phase1, r.kernel,
			kernelVerdict(r.kernel), r.shadow, r.verdict, r.p2ev, strings.Join(r.events, " "))
		if r.verdict != agree {
			dis++
		}
	}
	fmt.Printf("KGATE_SUMMARY ops=%d disagreements=%d\n", len(rows), dis)
}
