package pipeline

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/model"
)

// Detections for the ways a caged workload reaches the network through
// something that is not caged (docs/FEATURES.md, adversarial campaign). All
// of it reports; none of it blocks. See pkg/cagepivot for the logic and its
// limits.
//
// Tags derived here (never trusted from an event), set on a caged workload's
// connect to a loopback port whose listener is outside every cage:
//
//	cage_workload          the workload
//	pivot_listener         "uncaged"
//	pivot_listener_pid/comm/uid   who listens
//
// Alerts raised directly (no rule: they come from state kept across events):
//
//	cage.loopback_relay    the uncaged listener dialled out to a denied destination
//	cage.dns_tunnel        a caged workload's queries look like a DNS tunnel

// RelayLookup is what the pipeline needs from pkg/cagepivot.Relay.
type RelayLookup interface {
	CagedConnect(workload string, cagedPID int, dst netip.Addr, port uint16, at time.Time) *cagepivot.Listener
}

// CagePivot holds the detectors. Zero value is not usable: NewCagePivot.
type CagePivot struct {
	// Relay and DNS may be replaced (tests); NewCagePivot fills both.
	Relay RelayLookup
	DNS   *cagepivot.Tunnel

	once sync.Once
	emit func(model.Alert)

	mu      sync.Mutex
	wlCache map[wlKey]string
	// connEv remembers the caged connect event of a relay watch so the
	// asynchronous finding carries its identity.
	connEv map[uint16]model.Event
	pidWL  map[uint32]string // recently seen pid -> workload (remember/recall)
}

type wlKey struct {
	pid   uint32
	start uint64
}

// NewCagePivot builds the detectors with their defaults. The relay needs the
// workload resolver and an alert sink, both bound on first use from the
// pipeline that owns it.
func NewCagePivot() *CagePivot {
	return &CagePivot{DNS: cagepivot.NewTunnel(cagepivot.TunnelConfig{}), wlCache: map[wlKey]string{}, connEv: map[uint16]model.Event{}}
}

// bind connects the real relay detector to this pipeline once.
func (c *CagePivot) bind(p *Pipeline) {
	c.once.Do(func() {
		c.emit = p.Emit
		if c.Relay == nil && p.CageWorkloads != nil && p.CageWorkloads.ByCgroupPath != nil {
			c.Relay = cagepivot.NewRelay(cagepivot.RelayConfig{Allowed: p.relayAllowed(), OnShed: c.relayShed}, p.CageWorkloads.ByCgroupPath, func(f cagepivot.RelayFinding) { c.relayFinding(f) })
		}
	})
}

func (c *CagePivot) relayFinding(f cagepivot.RelayFinding) {
	if c.emit == nil {
		return
	}
	c.mu.Lock()
	ev, ok := c.connEv[f.LocalPort]
	c.mu.Unlock()
	if !ok {
		ev = model.NewEvent("ebpf.net", model.SeverityHigh)
	}
	ae := ev
	ae.Tags = pivotCloneTags(ev.Tags)
	ae.Severity = model.SeverityHigh
	ae.Tags["cage_workload"] = f.Workload
	ae.Tags["pivot_listener_pid"] = strconv.Itoa(f.ListenerPID)
	ae.Tags["pivot_listener_comm"] = f.ListenerComm
	ae.Tags["pivot_dialer_pid"] = strconv.Itoa(f.DialerPID)
	ae.Tags["pivot_remote"] = f.Remote.String()
	c.emit(model.Alert{Event: ae, RuleID: "cage.loopback_relay", Mode: model.ModeDetect,
		Reason: fmt.Sprintf("caged workload %s connected to 127.0.0.1:%d; its uncaged listener %s (pid %d) then opened %s, which the cage does not allow",
			f.Workload, f.LocalPort, f.ListenerComm, f.ListenerPID, f.Remote)})
}

// remember/recall keep the workload of recently seen pids (bounded), so a
// short-lived child or its already-gone parent can still be named.
func (c *CagePivot) remember(pid uint32, workload string) {
	if c == nil || pid == 0 || workload == "" {
		return
	}
	c.mu.Lock()
	if len(c.pidWL) >= 1024 {
		c.pidWL = nil
	}
	if c.pidWL == nil {
		c.pidWL = map[uint32]string{}
	}
	c.pidWL[pid] = workload
	c.mu.Unlock()
}

func (c *CagePivot) recall(pid uint32) string {
	if c == nil || pid == 0 {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pidWL[pid]
}

// relayAllowed is the relay detector's "the workload's policy allows this
// destination" hook (nil when no resolver can answer: nothing is allowed).
func (p *Pipeline) relayAllowed() func(string, cagepivot.Dest) bool {
	if p == nil || p.CageWorkloads == nil || p.CageWorkloads.DestAllowed == nil {
		return nil
	}
	allowed := p.CageWorkloads.DestAllowed
	return func(w string, d cagepivot.Dest) bool { return allowed(w, d.IP, d.Port, d.Proto) }
}

// relayShed raises ONE finding per workload per window when its loopback
// listener lookups had to be deferred: sweeping loopback ports is how a
// workload would try to exhaust the relay detector, and it is worth a look
// on its own.
func (c *CagePivot) relayShed(workload string, deferred int) {
	if c.emit == nil {
		return
	}
	ev := model.NewEvent("ebpf.net", model.SeverityHigh)
	ev.Tags["cage_workload"] = workload
	ev.Tags["relay_lookups_deferred"] = strconv.Itoa(deferred)
	c.emit(model.Alert{Event: ev, RuleID: "cage.relay_lookup_shed", Mode: model.ModeDetect,
		Reason: fmt.Sprintf("caged workload %s connected to more loopback listeners than the relay detector may look up (%d deferred): a possible loopback port sweep to evade it; the lookups are retried, none is dropped unless the backlog overflows", workload, deferred)})
}

// RelayStats is the relay detector's shed counters ("telemetry health").
func (c *CagePivot) RelayStats() (cagepivot.RelayStats, bool) {
	if c == nil {
		return cagepivot.RelayStats{}, false
	}
	if r, ok := c.Relay.(*cagepivot.Relay); ok && r != nil {
		return r.Stats(), true
	}
	return cagepivot.RelayStats{}, false
}

func pivotCloneTags(t map[string]string) map[string]string {
	out := make(map[string]string, len(t)+6)
	for k, v := range t {
		out[k] = v
	}
	return out
}

var derivedPivotTags = []string{"pivot_listener", "pivot_listener_pid", "pivot_listener_comm", "pivot_listener_uid", "persist_via"}

// persistenceBins are the programs a process runs to have something else run
// later. The job they install executes in cron's, atd's or systemd's cgroup,
// not in the workload's cage slice: it is uncaged by construction.
var persistenceBins = map[string]string{"crontab": "crontab", "at": "at", "batch": "at", "systemd-run": "systemd-run"}

// enrichCagePivot tags a caged workload's connect to a loopback port whose
// listener is outside every cage and starts the relay watch. Cheap when the
// event is not such a connect: a tag lookup and a loopback test.
func (p *Pipeline) enrichCagePivot(ev *model.Event) {
	if ev == nil {
		return
	}
	for _, k := range derivedPivotTags {
		delete(ev.Tags, k)
	}
	cp := p.CagePivot
	if cp == nil {
		return
	}
	if ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn" {
		p.enrichCagePersistence(ev)
		return
	}
	if ev.Sensor != "ebpf.net" || ev.Tags["kind"] != "net_connect" || ev.PID == 0 {
		return
	}
	dst, err := netip.ParseAddr(ev.Tags["dst_ip"])
	if err != nil || cagepivot.LocalKind(dst) != "loopback" {
		return
	}
	port, err := strconv.ParseUint(ev.Tags["dst_port"], 10, 16)
	if err != nil || port == 0 {
		return
	}
	cp.bind(p)
	if cp.Relay == nil || p.CageWorkloads == nil || p.CageWorkloads.ByCgroupPath == nil {
		return
	}
	cg, ok := procCgroupPath(uint64(ev.PID))
	if !ok {
		return
	}
	name, ok := p.CageWorkloads.ByCgroupPath(cg)
	if !ok {
		return
	}
	cp.mu.Lock()
	if len(cp.connEv) >= 64 {
		cp.connEv = map[uint16]model.Event{}
	}
	keep := *ev
	keep.Raw = nil
	keep.Tags = pivotCloneTags(ev.Tags)
	cp.connEv[uint16(port)] = keep
	cp.mu.Unlock()
	cp.remember(ev.PID, name)
	l := cp.Relay.CagedConnect(name, int(ev.PID), dst, uint16(port), ev.Time)
	if l == nil {
		return
	}
	// A loopback service the workload's armed policy lists is the workload's
	// own database/resolver, not a pivot: no weak signal. The relay watch above
	// still ran, so a listener it may reach that forwards elsewhere still alerts.
	if d := p.CageWorkloads.DestAllowed; d != nil && d(name, dst, uint16(port), "tcp") {
		return
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	ev.Tags["cage_workload"] = name
	ev.Tags["pivot_listener"] = "uncaged"
	ev.Tags["pivot_listener_pid"] = strconv.Itoa(l.PID)
	ev.Tags["pivot_listener_comm"] = l.Comm
	ev.Tags["pivot_listener_uid"] = strconv.FormatUint(uint64(l.UID), 10)
}

// workloadOf names the registered workload whose cage slice contains the
// process ("" if none), cached per process generation.
func (p *Pipeline) workloadOf(pid uint32, start uint64) string {
	cp := p.CagePivot
	if p.CageWorkloads == nil || p.CageWorkloads.ByCgroupPath == nil || pid == 0 {
		return ""
	}
	k := wlKey{pid, start}
	cp.mu.Lock()
	if v, ok := cp.wlCache[k]; ok {
		cp.mu.Unlock()
		return v
	}
	cp.mu.Unlock()
	name := ""
	if cg, ok := procCgroupPath(uint64(pid)); ok {
		name, _ = p.CageWorkloads.ByCgroupPath(cg)
	}
	cp.mu.Lock()
	if len(cp.wlCache) >= 1024 {
		cp.wlCache = map[wlKey]string{}
	}
	if start != 0 { // an unknown generation is not cached: the pid may be reused
		cp.wlCache[k] = name
	}
	cp.mu.Unlock()
	return name
}

// observeCageDNS feeds the queries of caged workloads to the per-workload
// DNS-tunnel heuristic. Queries only (answers carry nothing the sender chose);
// UDP and TCP both, with TCP's two-byte length prefix stripped.
func (p *Pipeline) observeCageDNS(ev model.Event) {
	cp := p.CagePivot
	if cp == nil || cp.DNS == nil {
		return
	}
	rec, ok := ev.Raw.(*dnscapture.Record)
	if !ok || rec == nil || rec.Dir != dnscapture.DirQuery {
		return
	}
	cp.bind(p)
	name, qtype, ok := parseDNSQuestion(rec.Data, rec.Proto == dnscapture.ProtoTCP)
	if !ok {
		return
	}
	w := p.workloadOf(rec.Proc.PID, rec.Proc.StartBootNS)
	if w == "" {
		return
	}
	cp.mu.Lock()
	f := cp.DNS.Observe(cagepivot.DNSQuery{Workload: w, Name: name, QType: qtype, At: ev.Time})
	cp.mu.Unlock()
	if f == nil || p.Emit == nil {
		return
	}
	ae := ev
	ae.Tags = pivotCloneTags(ev.Tags)
	ae.Severity = model.SeverityHigh
	ae.Raw = nil // the bus cannot size/snapshot a capture record and would drop the alert
	ae.Tags["cage_workload"] = w
	ae.Tags["dns_qname"] = name
	ae.Tags["dns_qtype"] = qtype
	ae.Tags["dnstunnel_reg_domain"] = f.RegDomain
	ae.Tags["dnstunnel_unique"] = strconv.Itoa(f.Unique)
	ae.Tags["dnstunnel_avg_entropy"] = fmt.Sprintf("%.2f", f.AvgEntropy)
	ae.Tags["dnstunnel_avg_sublen"] = fmt.Sprintf("%.1f", f.AvgSubLen)
	ae.Tags["dnstunnel_reasons"] = strings.Join(f.Reasons, ",")
	p.Emit(model.Alert{Event: ae, RuleID: "cage.dns_tunnel", Mode: model.ModeDetect,
		Reason: fmt.Sprintf("caged workload %s sent %d queries (%d distinct names) under %s in one window; signals: %s",
			w, f.Queries, f.Unique, f.RegDomain, strings.Join(f.Reasons, "+"))})
}

func parseDNSQuestion(b []byte, tcp bool) (name, qtype string, ok bool) {
	if tcp {
		if len(b) < 2 {
			return "", "", false
		}
		b = b[2:]
	}
	var ps dnsmessage.Parser
	h, err := ps.Start(b)
	if err != nil || h.Response || h.OpCode != 0 {
		return "", "", false
	}
	q, err := ps.Question()
	if err != nil {
		return "", "", false
	}
	return strings.TrimSuffix(strings.ToLower(q.Name.String()), "."), strings.TrimPrefix(q.Type.String(), "Type"), true
}

// enrichCagePersistence tags an exec of crontab/at/batch/systemd-run by a
// caged workload process (persist_via, cage_workload). The installer lives for
// milliseconds, so when its own cgroup is gone the parent's is used; in scoped
// collection, where the sensor emits only workload processes, one that still
// cannot be resolved is a workload process of unknown name "(scoped)".
func (p *Pipeline) enrichCagePersistence(ev *model.Event) {
	base := ev.Image
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	via, ok := persistenceBins[base]
	if !ok || p.CageWorkloads == nil || p.CageWorkloads.ByCgroupPath == nil {
		return
	}
	name := ""
	for _, pid := range []uint32{ev.PID, ev.ParentPID} {
		if pid == 0 {
			continue
		}
		if cg, ok := procCgroupPath(uint64(pid)); ok {
			name, _ = p.CageWorkloads.ByCgroupPath(cg)
			break
		}
	}
	if name == "" && p.AttributionBlind {
		// Scoped collection: this IS a workload process whose cgroup is gone.
		// Name it from a pid already seen in a workload, else the only
		// registered workload; "(scoped)" only when neither is known.
		if p.CageWorkloads.ByCgroupID != nil && ev.CGroupID != 0 {
			name, _ = p.CageWorkloads.ByCgroupID(ev.CGroupID)
		}
		if name == "" {
			name = p.CagePivot.recall(ev.PID)
		}
		if name == "" {
			name = p.CagePivot.recall(ev.ParentPID)
		}
		if name == "" && p.CageWorkloads.SoleWorkload != nil {
			name, _ = p.CageWorkloads.SoleWorkload()
		}
		if name == "" {
			name = "(scoped)"
		}
	}
	if name != "" && name != "(scoped)" {
		p.CagePivot.remember(ev.PID, name)
	}
	if name == "" {
		return
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	ev.Tags["cage_workload"] = name
	ev.Tags["persist_via"] = via
}
