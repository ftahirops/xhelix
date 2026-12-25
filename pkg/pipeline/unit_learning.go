package pipeline

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/xhelix/xhelix/pkg/assetclass"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/secrettaint"
	"github.com/xhelix/xhelix/pkg/tier"
)

// Phase L1 unit learning: builds the typed, kernel-derived UnitObservation
// for pkg/baseline's per-(systemd unit, exe sha256) aggregator. Nothing here
// reads identity from event tags written by sensors: the unit comes from the
// cgroup classifier (/proc/<pid>/cgroup), the digest from the verified
// process-generation binding (or a kernel fork record inheriting it), and the
// flow direction from connstate's own connect/accept rows.

const maxUnitForkImages = 65536

// unitForkImages remembers the verified image of fork-only children (which
// never exec, e.g. nginx/php-fpm workers) so their events can be attributed
// to the parent's digest. Bounded; an evicted/unknown child is skipped and
// counted by the aggregator as exe_digest_unavailable, never guessed.
type unitForkImages struct {
	mu    sync.Mutex
	byID  map[imagecache.ProcessIdentity]imagecache.ProcessExecutable
	order []imagecache.ProcessIdentity
}

func (f *unitForkImages) get(id imagecache.ProcessIdentity) (imagecache.ProcessExecutable, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	x, ok := f.byID[id]
	return x, ok
}

// put returns how many live entries were evicted to make room.
func (f *unitForkImages) put(id imagecache.ProcessIdentity, x imagecache.ProcessExecutable) (evicted uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byID == nil {
		f.byID = make(map[imagecache.ProcessIdentity]imagecache.ProcessExecutable, 1024)
	}
	if _, exists := f.byID[id]; !exists {
		for len(f.byID) >= maxUnitForkImages && len(f.order) > 0 {
			if _, live := f.byID[f.order[0]]; live {
				evicted++
			}
			delete(f.byID, f.order[0])
			f.order = f.order[1:]
		}
		f.order = append(f.order, id)
	}
	f.byID[id] = x
	if len(f.order) > 2*maxUnitForkImages {
		live := f.order[:0]
		for _, k := range f.order {
			if _, ok := f.byID[k]; ok {
				live = append(live, k)
			}
		}
		f.order = live
	}
	return evicted
}

func (f *unitForkImages) forget(id imagecache.ProcessIdentity) {
	f.mu.Lock()
	delete(f.byID, id)
	f.mu.Unlock()
}

// unitRiskExclusion returns the pipeline's risk verdicts for unit learning.
// Attribution/identity exclusions are deliberately absent: unit learning is
// its own lower-assurance admission. Tags consulted here are written by the
// pipeline's own stages; a sensor forging one can only EXCLUDE learning.
func (p *Pipeline) unitRiskExclusion(ev model.Event) string {
	t := ev.Tags
	switch {
	case t["brp_decision"] == "hard_deny", t["verify_outcome"] == "promote", t["verify_outcome"] == "suspicious", t["egress_decision"] == "deny":
		return "suspicious behavior verdict"
	case t["database_volume_fast_anomaly"] == "true":
		return "database volume fast anomaly"
	case t["database_volume_fast_error"] != "":
		return "database volume fast scoring unavailable"
	case t["runtime_contract_violation"] == "true":
		return "runtime contract violation"
	case t["learning_incident_id"] != "" || t["learning_incident_error"] != "":
		return "learning incident admission"
	case t["secret_taint_promotion"] != "":
		return "secret taint promotion"
	case p.knownMaliciousIndicator(ev):
		return "known malicious indicator"
	}
	return ""
}

// isProcessExitEvent reports a thread-group (process) exit record.
func isProcessExitEvent(ev model.Event) bool {
	switch {
	case ev.Sensor == "ebpf.exit":
		return ev.TID == 0 || ev.TID == ev.PID
	case ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_exit":
		return true
	}
	return false
}

// UnitShadowSink is the Phase P5 shadow-gate consumer. It is handed the SAME
// kernel-derived UnitObservation unit learning uses (so both attribute an
// event to the identical (unit, exe sha256)), and by contract it only
// OBSERVES: it never blocks, never returns an error and never mutates the
// event or the pipeline. Implementations must be O(1) per event.
type UnitShadowSink interface {
	ObserveUnitEvent(ev model.Event, obs baseline.UnitObservation)
}

func (p *Pipeline) observeUnitBaseline(ev model.Event) {
	p.observeUnitBaselineWithSignals(ev, 0)
}

// observeUnitBaselineWithSignals feeds unit learning with the detector
// verdicts Handle computed for this event (Phase L3 per-item flags).
func (p *Pipeline) observeUnitBaselineWithSignals(ev model.Event, sig baseline.UnitSignal) {
	if p.UnitBaselineAgg == nil && p.UnitShadow == nil {
		return
	}
	if ev.Sensor == "snicheck" {
		// Synthetic userspace detector event: no kernel identity, so no exe
		// digest. It is not behaviour of the unit and would otherwise taint
		// every window of an app that connects to TLS without SNI. The
		// no-SNI signal itself is decided from connstate at flow close.
		return
	}
	if isProcessExitEvent(ev) {
		// An exit carries no behaviour and its pid's cgroup can no longer be
		// read (and must not be re-cached); only retire fork attribution.
		if id, ok := executableProcessIdentity(ev); ok {
			p.unitForks.forget(id)
		}
		return
	}
	obs := p.unitObservation(ev)
	obs.Signals |= sig
	if p.UnitEventTime != nil {
		ev.Time = p.UnitEventTime(ev.Time)
	}
	if p.UnitBaselineAgg != nil {
		p.UnitBaselineAgg.ObserveUnit(ev, obs)
	}
	if p.UnitShadow != nil {
		p.UnitShadow.ObserveUnitEvent(ev, obs)
	}
}

// unitSignalSources reports which detectors could have produced a flag for
// this pipeline (static per daemon run). A flag source that is off makes
// the flag "signal unavailable" for the tier engine instead of "clean".
func (p *Pipeline) unitSignalSources() baseline.UnitSignal {
	src := baseline.UnitSigIMDSUnexpected | baseline.UnitSigRevshell | baseline.UnitSigWebshell | baseline.UnitSigLolbinMedium | baseline.UnitSigLolbinHigh
	if p.SNICheck != nil && p.UnitSNICapture {
		src |= baseline.UnitSigTLSNoSNI
	}
	if p.CDNDNS != nil {
		src |= baseline.UnitSigCDNFronting
	}
	if p.BeaconDet != nil {
		src |= baseline.UnitSigBeacon
	}
	if p.IntelMgr != nil {
		src |= baseline.UnitSigIntelBadIP
	}
	if p.YaraScanner != nil && p.YaraScanner.Enabled() {
		src |= baseline.UnitSigYara
	}
	if p.ShmDet != nil {
		src |= baseline.UnitSigShmExec
	}
	return src
}

// unitSNICapturePorts are the destination ports the dpi ClientHello sniffer
// attaches SNI for (sensors/dpi/sniffer_linux.go: dstPort == 443). On any
// other TLS port an empty SNI is unobserved, not "no SNI".
var unitSNICapturePorts = map[uint16]bool{443: true}

func (p *Pipeline) unitObservation(ev model.Event) baseline.UnitObservation {
	var obs baseline.UnitObservation
	if p.CGroupClassifier != nil && ev.PID != 0 {
		info := p.CGroupClassifier.ClassifyCgroup(ev.PID, ev.CGroupID)
		obs.CGroupClass, obs.Unit, obs.CGroupPath = info.Class.String(), info.Unit, info.RawPath
	}
	if obs.CGroupClass == "" {
		obs.CGroupClass = "unknown"
	}
	id, idOK := executableProcessIdentity(ev)
	isExec := ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_spawn"
	isFork := ev.Sensor == "ebpf.fork" && ev.Tags["kind"] == "proc_fork"

	// exe_sha256 is derived by enrichExecutableIdentity (input tags are
	// deleted there), so it is the verified process-generation digest.
	if isExec && idOK {
		p.unitForks.forget(id) // exec replaces any inherited image, bound or not
	}
	if sha := ev.Tags["exe_sha256"]; sha != "" {
		// exe_bound_path / exe_digest_source are written by
		// enrichExecutableIdentity alongside the digest (inputs deleted).
		obs.ExeSHA256, obs.ShaSource, obs.ExePath = sha, "exec_bound", ev.Tags["exe_bound_path"]
		if ev.Tags["exe_digest_source"] == baseline.UnitShaSourceProcBootstrap {
			obs.ShaSource = baseline.UnitShaSourceProcBootstrap
		}
	} else if idOK && !isExec {
		if isFork {
			p.recordUnitFork(ev, id)
		}
		if x, ok := p.unitForks.get(id); ok {
			obs.ExeSHA256, obs.ShaSource, obs.ExePath = x.SHA256, "fork_inherited", x.Path
		}
	}
	obs.RiskExclusion = p.unitRiskExclusion(ev)
	obs.SignalSources = p.unitSignalSources()

	if isExec && p.ImageCache != nil && ev.KernelIdentity != nil && ev.KernelIdentity.ParentStartBootNS != 0 && ev.ParentPID != 0 {
		k := ev.KernelIdentity
		parent := imagecache.ProcessIdentity{BootID: k.BootID, PID: ev.ParentPID, StartBootNS: k.ParentStartBootNS, CGroupID: ev.CGroupID}
		if x, ok := p.ImageCache.ProcessExecutableAt(parent, k.EventBootNS); ok {
			obs.ParentSHA256 = x.SHA256
		} else if x, ok := p.unitForks.get(parent); ok {
			obs.ParentSHA256 = x.SHA256
		}
	}
	if isExec && p.ProcTree != nil && ev.ParentPID != 0 {
		if anc := p.ProcTree.Ancestors(ev.ParentPID, 1); len(anc) > 0 {
			obs.ParentComm = anc[0].Comm
		}
	}
	if ev.Sensor == "ebpf.file" {
		if path := ev.Tags["path"]; path != "" {
			resolver := p.AssetResolver
			if resolver == nil {
				resolver = defaultUnitAssetResolver
			}
			obs.AssetClass = string(resolver.ClassifyPath(path, ""))
		}
	}
	if class, ok := secrettaint.ClassifyEvent(ev); ok {
		obs.SecretClass = string(class)
	}
	if ev.Sensor == "ebpf.net" && p.ConnTable != nil {
		p.unitFlowContext(ev, &obs)
		if obs.FlowKnown && !obs.FlowInbound {
			// L1 will treat this record as an outbound destination: real guard
			// that the stamped direction agrees.
			p.guardConsumer(ev, connstate.ConsumerL1)
		}
	}
	// Phase L2.5 dns_attribution source bit (intersected over the window):
	// only outbound events to public, non-DNS destinations ask the question;
	// any other event leaves the bit set so it cannot narrow the window.
	if p.UnitDNSAttribution != nil && (!unitDNSAttributionApplies(ev, obs) || p.UnitDNSAttribution(ev)) {
		obs.SignalSources |= baseline.UnitSigDNSAttribution
	}
	return obs
}

// unitDNSAttributionApplies: the event records an outbound destination of
// the unit (a connect, or a byte/close record of a flow connstate knows is
// outbound) that is public and not a DNS port — the only items for which
// "resolved by the process or not" means anything.
func unitDNSAttributionApplies(ev model.Event, obs baseline.UnitObservation) bool {
	if ev.Sensor != "ebpf.net" {
		return false
	}
	switch ev.Tags["kind"] {
	case "net_connect":
	case "net_bytes", "net_close", "net_udp_close":
		if !obs.FlowKnown || obs.FlowInbound {
			return false
		}
	default:
		return false
	}
	port, err := strconv.ParseUint(ev.Tags["dst_port"], 10, 16)
	return err == nil && tier.IsPublicDestination(ev.Tags["dst_ip"], uint16(port))
}

var defaultUnitAssetResolver = assetclass.NewStaticResolver()

// recordUnitFork inherits the parent's verified image for a fork-only child.
// The parent identity (pid + start time + cgroup) comes from the same kernel
// fork record.
func (p *Pipeline) recordUnitFork(ev model.Event, child imagecache.ProcessIdentity) {
	k := ev.KernelIdentity
	if k == nil || k.ParentStartBootNS == 0 || k.ParentCGroupID == 0 || ev.ParentPID == 0 {
		return
	}
	parent := imagecache.ProcessIdentity{BootID: k.BootID, PID: ev.ParentPID, StartBootNS: k.ParentStartBootNS, CGroupID: k.ParentCGroupID}
	if p.ImageCache != nil {
		x, ok := p.ImageCache.ProcessExecutableAt(parent, k.EventBootNS)
		if !ok {
			// A parent that predates the daemon (e.g. an idle nginx master)
			// may never have had an event of its own bound yet.
			x, ok = p.bootstrapIdentity(context.Background(), parent, k.EventBootNS)
		}
		if ok {
			p.noteForkEvictions(p.unitForks.put(child, x))
			return
		}
	}
	if x, ok := p.unitForks.get(parent); ok {
		p.noteForkEvictions(p.unitForks.put(child, x))
	}
}

func (p *Pipeline) noteForkEvictions(n uint64) {
	if n > 0 && p.UnitBaselineAgg != nil {
		p.UnitBaselineAgg.NoteUnitAttributionLoss(n)
	}
}

// unitFlowContext attaches connstate's per-flow knowledge: direction (from
// the connect/accept that created the row), the DNS name this PID resolved
// for the IP, and SNI.
func (p *Pipeline) unitFlowContext(ev model.Event, obs *baseline.UnitObservation) {
	// Direction comes from the flow_direction the pipeline stamped from the
	// flow's connect/accept origin (netflow.go), NOT from a pid match against
	// the row: a forked child that does I/O on its parent's socket carries the
	// parent's flow, and its destination signals must not be dropped. Only an
	// outbound / bidirectional (outbound-capable) flow is a known destination;
	// unknown stays unknown (the aggregator counts it unattributed, never as an
	// outbound destination).
	switch ev.Tags[tagFlowDirection] {
	case "outbound", "bidirectional":
		obs.FlowKnown, obs.FlowInbound = true, false
	case "inbound":
		obs.FlowKnown, obs.FlowInbound = true, true
	}
	tagged := ev.Tags[tagFlowDirection] != ""
	peerIP, peerPort := flowPeer(ev) // dst_* only on outbound flows; peer_* otherwise
	addr, err := netip.ParseAddr(peerIP)
	if err != nil {
		return
	}
	dport, _ := strconv.ParseUint(peerPort, 10, 16)
	sport, _ := strconv.ParseUint(ev.Tags["src_port"], 10, 16)
	proto := connstate.ProtoTCP
	if ev.Tags["protocol"] == "udp" {
		proto = connstate.ProtoUDP
	}
	tup := connstate.Tuple{Proto: proto, SrcPort: uint16(sport), DstAddr: addr, DstPort: uint16(dport)}
	c, ok := p.ConnTable.Lookup(tup)
	if !ok && ev.Tags["kind"] == "net_connect" && sport != 0 {
		// The syscall-level connect row (src_port 0) carries the DNS hint.
		tup.SrcPort = 0
		c, ok = p.ConnTable.Lookup(tup)
	}
	if !ok {
		return
	}
	if !tagged {
		// Legacy / untagged record (no flow resolution ran): fall back to the
		// row, and keep the old rule that another process's row is not borrowed.
		if c.PID != 0 && c.PID != ev.PID && ev.Tags["kind"] != "net_connect" {
			return
		}
		obs.FlowKnown = c.Direction != connstate.DirUnknown
		obs.FlowInbound = c.Direction == connstate.DirInbound
	}
	if c.PID != 0 && c.PID != ev.PID && ev.Tags["kind"] != "net_connect" {
		// Another process's row (shared / inherited socket): direction above is
		// the flow's; its DNS name / SNI hints are bound to the row owner's
		// process generation and are not borrowed.
		return
	}
	obs.DNSName = c.DNSName
	obs.SNI = c.SNI
	// Phase L3 no-SNI TLS, decided when the outbound TCP flow closes: the
	// same rule as snicheck (TLS port, not allowlisted, bytes were sent, no
	// ClientHello SNI attached by the dpi sniffer). Only when snicheck is on
	// AND the dpi SNI capture is running; otherwise the source is reported
	// unavailable (an unseen SNI is not a missing SNI).
	//
	// "No SNI" is OBSERVED only when the flow was tracked from its connect
	// while the sniffer ran, on a port the sniffer captures; any other
	// watched TLS flow without SNI is recorded as unobserved (the rubric
	// then reports the signal unavailable for that destination).
	if ev.Tags["kind"] == "net_close" && proto == connstate.ProtoTCP && !obs.FlowInbound && c.SNI == "" && c.BytesOut > 0 &&
		p.SNICheck != nil && p.UnitSNICapture && p.SNICheck.Watches(ev.Comm, net.IP(addr.AsSlice()), uint16(dport)) {
		tracked := c.FromConnect && !p.UnitSNICaptureSince.IsZero() && !c.OpenedAt.Before(p.UnitSNICaptureSince)
		if tracked && unitSNICapturePorts[uint16(dport)] {
			obs.Signals |= baseline.UnitSigTLSNoSNI
		} else {
			obs.Signals |= baseline.UnitSigTLSSNIUnobserved
		}
	}
}

// handleDNSCapture consumes one Phase L2.5 kernel DNS capture. The tracker
// accepts a response only when the same socket of the same process
// generation sent the matching query; each accepted A/AAAA answer becomes a
// per-generation (pid, ip) → queried-name hint in connstate with the
// answer's TTL + grace. A hint evicted by the connstate cap is attribution
// loss (a name may now be missing) and blanks dns_attribution.
func (p *Pipeline) handleDNSCapture(ev model.Event) {
	rec, ok := ev.Raw.(*dnscapture.Record)
	if !ok || rec == nil || p.DNSCapture == nil {
		return
	}
	res, _ := p.DNSCapture.Observe(*rec)
	if p.ConnTable == nil {
		return
	}
	for _, r := range res {
		if len(r.IPs) == 0 {
			continue
		}
		ips := make([]string, len(r.IPs))
		for i, ip := range r.IPs {
			ips[i] = ip.String()
		}
		evicted, over := p.ConnTable.RecordDNSAnswerQuota(r.Proc.PID, r.Proc.StartBootNS, r.QName, ips, r.Retention)
		if evicted > 0 {
			p.DNSCapture.NoteLoss(ev.Time)
		}
		if over > 0 {
			// One process generation exceeded its hint quota: invalidate
			// only ITS attribution, never the global loss signal.
			p.DNSCapture.InvalidateProc(r.Proc, ev.Time)
		}
	}
}
