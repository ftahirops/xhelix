package baseline

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/model"
)

// Per-window caps for unit-learning features. Every map is bounded at insert;
// overflow is counted in Window.DroppedFeatures. "Critical" features are the
// ones a later policy keys on — overflowing them marks the window Incomplete
// (it stays visible but never counts as readiness evidence). Non-critical
// overflow is rolled up or counted without invalidating the window.
//
//	feature           cap  critical  overflow handling
//	net_out           256  yes       dropped + incomplete
//	net_out names/sni   4  no        counted (dest_names / dest_snis)
//	net_in            128  no        rolled into "<port>|<class>|*" (+64 rollup slots, then dropped+incomplete)
//	exec              128  yes       dropped + incomplete
//	exec shapes         6  no        counted in ExecStat.ShapesOther
//	exec parents        4  no        counted (exec_parents)
//	file_access        64  yes       dropped + incomplete (op:class pairs; ~50 possible)
//	sensitive_files   128  yes       dropped + incomplete
//	secret_access      64  yes       dropped + incomplete
//	db_ops            128  no        counted
//	exe_paths           8  no        counted
//	listen_ports      unit MaxKeysPerWindow (default 256)  yes
//	syscalls/endpoints unit MaxKeysPerWindow (default 256) syscalls no, endpoints yes
//
// Bytes per key are budgeted against Config.MaxBytes exactly like the legacy
// maps, so a saturated host degrades to visible feature loss, not memory
// growth.
const (
	unitMaxNetOut          = 256
	unitMaxNamesPerDest    = 4
	unitMaxNetIn           = 128
	unitMaxNetInRollups    = 64
	unitMaxExecs           = 128
	unitMaxShapesPerExec   = 6
	unitMaxParentsPerExec  = 4
	unitMaxFileAccess      = 64
	unitMaxSensitiveFiles  = 128
	unitMaxSecretAccess    = 64
	unitMaxDBOps           = 128
	unitMaxExePaths        = 8
	unitMaxPathBytes       = 512
	unitMaxShapeBytes      = 192
	unitMaxShapeTokens     = 16
	unitMaxNameBytes       = 253
	unitMaxReasons         = 16
	unitMaxLossDeltaKeys   = 32
	unitMaxFlowTupleBytes  = 128
	unitDefaultMaxKeys     = 256
	unitDefaultMaxWindows  = 4096
	unitDefaultMaxBytes    = 64 << 20
	unitReserveCounter     = 128
	unitReserveNetOut      = 384
	unitReserveNetIn       = 192
	unitReserveExec        = 512
	unitReserveSensitive   = 256
	unitReserveShapeOrName = 96
)

// NetOutStat is one exact outbound destination (ip, port) of a profile.
// Proto is "tcp" when the kernel tcp_connect probe fired for it, "udp" when a
// byte record said so, and "" when only a connect() syscall was seen (UDP
// connect or a TCP connect that failed before tcp_connect).
type NetOutStat struct {
	IP              string    `json:"ip"`
	Port            uint16    `json:"port"`
	Proto           string    `json:"proto,omitempty"`
	// Transport is the transport identity this record is keyed on:
	// "tcp", "udp" or "unknown" (a record whose transport no event named,
	// e.g. a bare connect() syscall). "" marks a LEGACY record written
	// before transport was part of the key: its bytes may merge TCP and UDP
	// and its Proto may reflect insertion order, so it is never trusted as
	// a protocol (see unit_transport.go).
	Transport       string    `json:"transport,omitempty"`
	Connects        uint64    `json:"connects,omitempty"`         // kernel tcp_connect records
	ConnectSyscalls uint64    `json:"connect_syscalls,omitempty"` // connect() syscall records
	BytesOut        uint64    `json:"bytes_out,omitempty"`
	BytesIn         uint64    `json:"bytes_in,omitempty"`
	Names           []string  `json:"names,omitempty"` // DNS names this process resolved to this IP
	SNIs            []string  `json:"snis,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	// Signals counts L3 detector flags observed on this destination
	// (fixed vocabulary, see unit_signals.go).
	Signals map[string]uint64 `json:"signals,omitempty"`
}

// NetInStat is accepted-connection volume for one (local port, peer bucket).
// Raw public peer IPs are never stored: public v4 peers bucket to /24, v6 to
// /48; private peers to /24 (/64 v6); loopback/link-local collapse to class.
type NetInStat struct {
	Proto     string    `json:"proto"`
	LocalPort uint16    `json:"local_port"`
	PeerClass string    `json:"peer_class"`
	Bucket    string    `json:"bucket"` // "*" = rollup after cap
	Accepts   uint64    `json:"accepts,omitempty"`
	BytesIn   uint64    `json:"bytes_in,omitempty"`
	BytesOut  uint64    `json:"bytes_out,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// ExecStat is one executed image (by digest + path) inside the unit.
type ExecStat struct {
	SHA256      string            `json:"sha256"`
	Path        string            `json:"path"`
	Count       uint64            `json:"count"`
	ParentSHAs  []string          `json:"parent_shas,omitempty"`
	ParentComms []string          `json:"parent_comms,omitempty"`
	Shapes      map[string]uint64 `json:"shapes,omitempty"`
	ShapesOther uint64            `json:"shapes_other,omitempty"`
	// Signals counts L3 detector flags observed on this exec.
	Signals map[string]uint64 `json:"signals,omitempty"`
}

// FileStat is an exact sensitive path access.
type FileStat struct {
	Class  string `json:"class"`
	Reads  uint64 `json:"reads,omitempty"`
	Writes uint64 `json:"writes,omitempty"`
}

// WindowValidity is the clean-window record: whether every telemetry loss
// counter was unchanged across [LossCheckFrom, LossCheckTo], which covers the
// window's whole hour. Absent on legacy windows.
type WindowValidity struct {
	Version       int               `json:"version"`
	Complete      bool              `json:"complete"`
	LossCheckFrom time.Time         `json:"loss_check_from,omitempty"`
	LossCheckTo   time.Time         `json:"loss_check_to,omitempty"`
	LossDelta     map[string]uint64 `json:"loss_delta,omitempty"`
}

// sensitiveUnitClasses get exact paths. Others are class counters only.
var sensitiveUnitClasses = map[string]bool{
	"secret_file": true, "credential_store": true, "persistence_surface": true, "config": true,
}

func (a *Aggregator) unitAdmit(w *Window, curLen, max int, reserve uint64, feature string, critical bool) bool {
	a.observedFeatures++
	if curLen >= max || a.memoryBytes+reserve > uint64(a.cfg.MaxBytes) {
		a.unitDrop(w, feature, critical)
		return false
	}
	w.reservedBytes += reserve
	a.memoryBytes += reserve
	return true
}

func (a *Aggregator) unitDrop(w *Window, feature string, critical bool) {
	if w.DroppedFeatures == nil {
		w.DroppedFeatures = map[string]uint64{}
	}
	w.DroppedFeatures[feature]++
	w.DroppedKeys++
	a.noteFeatureDrop(w)
	if critical {
		w.Incomplete = true
		addReason(w, "overflow:"+feature)
	}
}

func addReason(w *Window, reason string) {
	for _, r := range w.IncompleteReasons {
		if r == reason {
			return
		}
	}
	if len(w.IncompleteReasons) >= unitMaxReasons {
		return
	}
	w.IncompleteReasons = append(w.IncompleteReasons, reason)
}

func (a *Aggregator) unitCount(w *Window, m *map[string]uint64, key, feature string, max int, critical bool) {
	if key == "" {
		return
	}
	if *m == nil {
		*m = map[string]uint64{}
	}
	if _, ok := (*m)[key]; ok {
		(*m)[key]++
		a.observedFeatures++
		return
	}
	if len(key) > 4096 || !a.unitAdmit(w, len(*m), max, uint64(unitReserveCounter+len(key)), feature, critical) {
		if len(key) > 4096 {
			a.unitDrop(w, feature, critical)
		}
		return
	}
	(*m)[key] = 1
}

func appendBounded(list []string, v string, max int) ([]string, bool) {
	if v == "" {
		return list, true
	}
	for _, x := range list {
		if x == v {
			return list, true
		}
	}
	if len(list) >= max {
		return list, false
	}
	return append(list, v), true
}

func normName(s string) string {
	if !cleanKey(s) { // before ToLower, which rewrites invalid bytes to U+FFFD
		return ""
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(s) > unitMaxNameBytes || strings.ContainsAny(s, "\x00\r\n\t ") || !cleanKey(s) {
		return ""
	}
	return s
}

// observeUnitFeatures projects one admitted event onto the L1 feature maps.
// Caller holds a.mu.
func (a *Aggregator) observeUnitFeatures(w *Window, e model.Event, obs UnitObservation) {
	kind := e.Tags["kind"]
	if kind != "" && len(kind) <= 64 && cleanKey(kind) {
		a.unitCount(w, &w.Syscalls, e.Sensor+":"+kind, "syscalls", a.cfg.MaxKeysPerWindow, false)
	}
	if obs.ExePath != "" && len(obs.ExePath) <= unitMaxPathBytes && cleanKey(obs.ExePath) {
		a.unitCount(w, &w.ExePaths, obs.ExePath, "exe_paths", unitMaxExePaths, false)
	}
	if obs.ShaSource != "" {
		a.unitCount(w, &w.ShaSources, obs.ShaSource, "sha_sources", 4, false)
	}
	switch {
	case e.Sensor == "ebpf.net":
		a.observeUnitNet(w, e, obs, kind)
	case isExecEvent(e):
		a.observeUnitExec(w, e, obs)
	case e.Sensor == "ebpf.file" && kind == "file_open":
		a.observeUnitFile(w, e, obs)
	case kind == "db_query" && e.Tags["db_engine"] != "":
		key := e.Tags["db_engine"] + "|" + e.Tags["db_verb"] + "|" + clip(e.Tags["db_object"], 128)
		if !cleanKey(key) {
			a.unitDrop(w, "db_ops_invalid_key", false)
		} else {
			a.unitCount(w, &w.DBOps, key, "db_ops", unitMaxDBOps, false)
		}
	}
	if obs.SecretClass != "" {
		key := obs.SecretClass
		if p := e.Tags["path"]; p != "" && len(p) <= unitMaxPathBytes {
			key += "|" + p
		} else if ip := e.Tags["dst_ip"]; ip != "" {
			key += "|" + ip
		}
		if !cleanKey(key) {
			a.unitDrop(w, "secret_access", true)
		} else {
			a.unitCount(w, &w.SecretAccess, key, "secret_access", unitMaxSecretAccess, true)
		}
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func isExecEvent(e model.Event) bool {
	return e.Sensor == "ebpf.spawn" || e.Sensor == "ebpf.proc" && e.Tags["kind"] == "proc_spawn"
}

func parsePort(s string) (uint16, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	return uint16(n), err == nil
}

func (a *Aggregator) observeUnitNet(w *Window, e model.Event, obs UnitObservation, kind string) {
	// dst_* exists only on outbound-flow records; accepted / unknown-origin
	// flows carry their remote end as peer_* (pipeline netflow.go).
	ipStr, portStr := e.Tags["dst_ip"], e.Tags["dst_port"]
	if ipStr == "" && portStr == "" {
		ipStr, portStr = e.Tags["peer_ip"], e.Tags["peer_port"]
	}
	ip := net.ParseIP(ipStr)
	port, portOK := parsePort(portStr)
	if sig := obs.Signals & unitDestSignals; sig != 0 {
		defer a.flagUnitDest(w, e, obs, kind, ip, port, portOK, sig)
	}
	switch kind {
	case "net_connect":
		if ip == nil || !portOK {
			return
		}
		if ek := EndpointKey(e.Tags["dst_ip"], e.Tags["dst_port"]); ek != "" {
			a.unitCount(w, &w.Endpoints, ek, "endpoints", a.cfg.MaxKeysPerWindow, true)
		}
		d := a.netOut(w, ip.String(), port, unitTransport(e), e.Time, obs.Signals&unitDestSignals != 0)
		if d == nil {
			return
		}
		if e.Tags["src_port"] != "" {
			d.Connects++
		} else {
			d.ConnectSyscalls++
		}
		a.addDestNames(w, d, obs)
	case "net_accept":
		local, ok := parsePort(e.Tags["src_port"])
		if ip == nil || !ok || local == 0 {
			return
		}
		if in := a.netIn(w, "tcp", local, ip, e.Time); in != nil {
			in.Accepts++
		}
	case "net_bytes":
		if ip == nil || !portOK {
			return
		}
		n, err := strconv.ParseUint(e.Tags["bytes"], 10, 64)
		if err != nil || n == 0 {
			return
		}
		out := e.Tags["dir"] != "in"
		if !obs.FlowKnown {
			// Flow origin unknown (connstate never saw connect/accept, or the
			// row was evicted). Never guess: an accepted socket's peer would
			// otherwise appear as an outbound destination.
			w.UnattributedFlowBytes += n
			return
		}
		if obs.FlowInbound {
			local, ok := parsePort(e.Tags["src_port"])
			if !ok || local == 0 {
				w.UnattributedFlowBytes += n
				return
			}
			proto := e.Tags["protocol"]
			if proto == "" {
				proto = "tcp"
			}
			if in := a.netIn(w, proto, local, ip, e.Time); in != nil {
				if out {
					in.BytesOut += n
				} else {
					in.BytesIn += n
				}
			}
			return
		}
		d := a.netOut(w, ip.String(), port, unitTransport(e), e.Time, obs.Signals&unitDestSignals != 0)
		if d == nil {
			return
		}
		if out {
			d.BytesOut += n
		} else {
			d.BytesIn += n
		}
		a.addDestNames(w, d, obs)
	case "net_close", "net_udp_close":
		if obs.FlowKnown && !obs.FlowInbound && ip != nil && portOK {
			if d := w.NetOut[netOutKeyT(ip.String(), port, unitTransport(e))]; d != nil {
				a.addDestNames(w, d, obs)
				d.LastSeen = maxTime(d.LastSeen, e.Time)
			}
		}
	case "net_bind":
		proto := "tcp"
		if p := e.Tags["protocol"]; p != "" {
			proto = p
		}
		// Port 0 is an ephemeral bind, not a listening service (shadowgate
		// ignores it the same way): never learn it as a listener.
		if portOK && port != 0 {
			a.unitCount(w, &w.ListenPorts, proto+":"+strconv.Itoa(int(port)), "listen_ports", a.cfg.MaxKeysPerWindow, true)
		}
	}
}

// flagUnitDest attaches destination flags to the outbound destination of
// this event: a connect is always outbound; a byte/close record only when
// connstate knows the flow is outbound. A flag on an accepted (inbound)
// flow is not a destination of this unit and is counted as
// signal_inbound_ignored; a flag whose flow origin is unknown is counted as
// signal_unattributed (visible in the dossier, never silently dropped).
func (a *Aggregator) flagUnitDest(w *Window, e model.Event, obs UnitObservation, kind string, ip net.IP, port uint16, portOK bool, sig UnitSignal) {
	if obs.FlowKnown && obs.FlowInbound && kind != "net_connect" {
		a.unitDrop(w, "signal_inbound_ignored", false)
		return
	}
	outbound := kind == "net_connect" || (obs.FlowKnown && (kind == "net_bytes" || kind == "net_close" || kind == "net_udp_close"))
	if ip == nil || !portOK || !outbound {
		a.unitDrop(w, "signal_unattributed", false)
		return
	}
	d := a.netOut(w, ip.String(), port, unitTransport(e), e.Time, true)
	if d == nil {
		return // net_out overflow already marks the window incomplete
	}
	a.addUnitSignals(w, &d.Signals, sig)
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func netOutKey(ip string, port uint16) string { return ip + "|" + strconv.Itoa(int(port)) }

func (a *Aggregator) netOut(w *Window, ip string, port uint16, transport string, at time.Time, flagged bool) *NetOutStat {
	key := netOutKeyT(ip, port, transport)
	if w.NetOut == nil {
		w.NetOut = map[string]*NetOutStat{}
	}
	d := w.NetOut[key]
	if d == nil {
		max := unitMaxNetOut
		if flagged {
			max += unitFlaggedReserve
		}
		if !a.unitAdmit(w, len(w.NetOut), max, uint64(unitReserveNetOut+len(key)), "net_out", true) {
			return nil
		}
		d = &NetOutStat{IP: ip, Port: port, Transport: transport, FirstSeen: at, LastSeen: at}
		if transport == TransportTCP || transport == TransportUDP {
			d.Proto = transport
		}
		w.NetOut[key] = d
	} else {
		a.observedFeatures++
	}
	if at.Before(d.FirstSeen) {
		d.FirstSeen = at
	}
	d.LastSeen = maxTime(d.LastSeen, at)
	return d
}

func (a *Aggregator) addDestNames(w *Window, d *NetOutStat, obs UnitObservation) {
	add := func(list *[]string, v, feature string) {
		v = normName(v)
		if v == "" {
			return
		}
		before := len(*list)
		next, ok := appendBounded(*list, v, unitMaxNamesPerDest)
		if !ok {
			a.unitDrop(w, feature, false)
			return
		}
		if len(next) != before {
			if a.memoryBytes+unitReserveShapeOrName > uint64(a.cfg.MaxBytes) {
				a.unitDrop(w, feature, false)
				return
			}
			w.reservedBytes += unitReserveShapeOrName
			a.memoryBytes += unitReserveShapeOrName
		}
		*list = next
	}
	add(&d.Names, obs.DNSName, "dest_names")
	add(&d.SNIs, obs.SNI, "dest_snis")
}

// PeerBucket classifies an inbound peer without retaining the raw address.
func PeerBucket(ip net.IP) (class, bucket string) {
	if ip == nil {
		return "unknown", "unknown"
	}
	switch {
	case ip.IsLoopback():
		return "loopback", "loopback"
	case ip.IsLinkLocalUnicast():
		return "link_local", "link_local"
	case ip.IsUnspecified():
		return "unknown", "unspecified"
	}
	class = "public"
	if ip.IsPrivate() || isCGNAT(ip) {
		class = "private"
	}
	if v4 := ip.To4(); v4 != nil {
		m := net.CIDRMask(24, 32)
		return class, (&net.IPNet{IP: v4.Mask(m), Mask: m}).String()
	}
	bits := 48
	if class == "private" {
		bits = 64
	}
	m := net.CIDRMask(bits, 128)
	return class, (&net.IPNet{IP: ip.Mask(m), Mask: m}).String()
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64
}

func (a *Aggregator) netIn(w *Window, proto string, local uint16, peer net.IP, at time.Time) *NetInStat {
	class, bucket := PeerBucket(peer)
	prefix := proto + ":" + strconv.Itoa(int(local)) + "|" + class + "|"
	if w.NetIn == nil {
		w.NetIn = map[string]*NetInStat{}
	}
	key := prefix + bucket
	s := w.NetIn[key]
	if s == nil {
		if len(w.NetIn) >= unitMaxNetIn {
			// Keep class-level counts exact; only the /24 detail is lost.
			if w.DroppedFeatures == nil {
				w.DroppedFeatures = map[string]uint64{}
			}
			w.DroppedFeatures["net_in_bucket"]++
			key, bucket = prefix+"*", "*"
			s = w.NetIn[key]
		}
		if s == nil {
			if !a.unitAdmit(w, len(w.NetIn), unitMaxNetIn+unitMaxNetInRollups, uint64(unitReserveNetIn+len(key)), "net_in", true) {
				return nil
			}
			s = &NetInStat{Proto: proto, LocalPort: local, PeerClass: class, Bucket: bucket, FirstSeen: at, LastSeen: at}
			w.NetIn[key] = s
		}
	}
	if at.Before(s.FirstSeen) {
		s.FirstSeen = at
	}
	s.LastSeen = maxTime(s.LastSeen, at)
	return s
}

func (a *Aggregator) observeUnitExec(w *Window, e model.Event, obs UnitObservation) {
	path := e.Image
	if path == "" {
		path = e.Tags["path"]
	}
	if obs.ExeSHA256 == "" || path == "" || len(path) > unitMaxPathBytes || !cleanKey(path) {
		a.unitDrop(w, "exec", true)
		return
	}
	key := obs.ExeSHA256 + "|" + path
	if w.Execs == nil {
		w.Execs = map[string]*ExecStat{}
	}
	x := w.Execs[key]
	sig := obs.Signals & unitExecSignals
	if x == nil {
		max := unitMaxExecs
		if sig != 0 {
			max += unitFlaggedReserve
		}
		if !a.unitAdmit(w, len(w.Execs), max, uint64(unitReserveExec+len(key)), "exec", true) {
			return
		}
		x = &ExecStat{SHA256: obs.ExeSHA256, Path: path}
		w.Execs[key] = x
	}
	x.Count++
	a.addUnitSignals(w, &x.Signals, sig)
	var ok bool
	if x.ParentSHAs, ok = appendBounded(x.ParentSHAs, obs.ParentSHA256, unitMaxParentsPerExec); !ok {
		a.unitDrop(w, "exec_parents", false)
	}
	parentComm := clip(obs.ParentComm, 32)
	if !cleanKey(parentComm) {
		parentComm = "<invalid>" // comm is process-controlled (prctl)
	}
	if x.ParentComms, ok = appendBounded(x.ParentComms, parentComm, unitMaxParentsPerExec); !ok {
		a.unitDrop(w, "exec_parents", false)
	}
	shape := NormalizeArgv(e.Tags["argv"])
	if shape == "" {
		return
	}
	if x.Shapes == nil {
		x.Shapes = map[string]uint64{}
	}
	if _, exists := x.Shapes[shape]; exists {
		x.Shapes[shape]++
		return
	}
	if len(x.Shapes) >= unitMaxShapesPerExec || a.memoryBytes+uint64(unitReserveShapeOrName+len(shape)) > uint64(a.cfg.MaxBytes) {
		x.ShapesOther++
		a.unitDrop(w, "exec_shape", false)
		return
	}
	x.Shapes[shape] = 1
	w.reservedBytes += uint64(unitReserveShapeOrName + len(shape))
	a.memoryBytes += uint64(unitReserveShapeOrName + len(shape))
}

// FileOpenIsWrite reports whether ebpf.file open flags request write access
// (O_WRONLY/O_RDWR/O_CREAT/O_TRUNC/O_APPEND).
func FileOpenIsWrite(flags string) bool {
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(flags), "0x"), 16, 32)
	if err != nil {
		return false
	}
	return n&0x3 != 0 || n&(0x40|0x200|0x400) != 0
}

func (a *Aggregator) observeUnitFile(w *Window, e model.Event, obs UnitObservation) {
	path := e.Tags["path"]
	if path == "" {
		return
	}
	op := "read"
	if FileOpenIsWrite(e.Tags["flags"]) {
		op = "write"
	}
	class := obs.AssetClass
	if class == "" {
		class = "unclassified"
	}
	a.unitCount(w, &w.FileAccess, op+":"+class, "file_access", unitMaxFileAccess, true)
	if !sensitiveUnitClasses[class] {
		return
	}
	if len(path) > unitMaxPathBytes || !cleanKey(path) {
		a.unitDrop(w, "sensitive_files", true)
		return
	}
	if w.SensitiveFiles == nil {
		w.SensitiveFiles = map[string]*FileStat{}
	}
	f := w.SensitiveFiles[path]
	if f == nil {
		if !a.unitAdmit(w, len(w.SensitiveFiles), unitMaxSensitiveFiles, uint64(unitReserveSensitive+len(path)), "sensitive_files", true) {
			return
		}
		f = &FileStat{Class: class}
		w.SensitiveFiles[path] = f
	}
	if op == "write" {
		f.Writes++
	} else {
		f.Reads++
	}
}

var (
	reUUID    = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reIPv4    = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	reHex     = regexp.MustCompile(`(?i)(0x)?[0-9a-f]{8,}`)
	reDigits  = regexp.MustCompile(`\d+`)
	reTmpPath = regexp.MustCompile(`^(/tmp|/var/tmp|/dev/shm|/run/user/\d+)(/|$)`)
	// reOptionName is the only option-name shape kept verbatim.
	reOptionName = regexp.MustCompile(`^--?[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$`)
	// reSensitiveOption: the value following (or attached to) such an
	// option is always replaced, even when it looks like an allowlisted path.
	reSensitiveOption  = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|auth|cred|bearer|cookie|session`)
	reUserinfo         = regexp.MustCompile(`://[^/\s]*@`)
	reWholePlaceholder = regexp.MustCompile(`^(\d+|<n>)$`)
)

// argvPathAllowlist: absolute paths under these prefixes are kept (digits
// and hex runs still become placeholders). Chosen conservatively: system
// binary/library/config/state trees whose names describe software layout,
// not user data. /home, /root, /tmp, /run/user, /proc, /dev and anything
// relative are NOT kept. A kept path must also contain no URL-ish or
// assignment characters (":@?=&%;" or quotes) and no control characters.
var argvPathAllowlist = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/", "/opt/", "/var/lib/", "/var/log/", "/var/www/", "/srv/"}

// argvPasswordShortFlags are short options whose attached value is a
// credential in common tools (mysql/mariadb -pPASS, redis-cli -aPASS,
// ldapsearch -wPASS). Any other attached short-option value is replaced too
// unless the token is letters only (combined flags / single-dash long option).
var argvPasswordShortFlags = map[byte]bool{'p': true, 'a': true, 'w': true}

// argvSingleDashWords are single-dash long options starting with a password
// flag letter that are kept verbatim (find(1) predicates and similar).
var argvSingleDashWords = map[string]bool{
	"-path": true, "-perm": true, "-print": true, "-printf": true, "-prune": true,
	"-amin": true, "-atime": true, "-anewer": true, "-and": true, "-writable": true, "-wholename": true,
}

// NormalizeArgv converts a space-joined argv (as captured from
// /proc/<pid>/cmdline) into a bounded, secret-free shape. Only these survive:
//
//   - argv[0] (URL userinfo redacted; digit/hex runs become placeholders);
//   - option NAMES (-x, --name; a token is cut at '=' and its value
//     replaced), validated against a strict name shape;
//   - absolute paths under argvPathAllowlist, /tmp-like paths as <tmp>,
//     and pure numbers/IPv4/UUID/hex as typed placeholders.
//
// Every other token (including values after options matching
// (?i)pass|pwd|secret|token|key|auth|cred|bearer|cookie|session, attached
// short-option values such as -pSecret, quoted strings and URLs) becomes
// <arg>/<str>. Output is at most 16 tokens and 192 bytes.
func NormalizeArgv(argv string) string {
	argv = strings.TrimSpace(argv)
	if argv == "" {
		return ""
	}
	fields := strings.Fields(argv)
	out := make([]string, 0, unitMaxShapeTokens+1)
	sensitiveNext := false
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		redactValue := sensitiveNext
		sensitiveNext = false
		if q := tok[0]; i > 0 && (q == '"' || q == '\'') {
			// Consume through the token that closes the quote (or the end).
			if !(len(tok) > 1 && tok[len(tok)-1] == q) {
				for i < len(fields)-1 {
					i++
					if f := fields[i]; f[len(f)-1] == q {
						break
					}
				}
			}
			out = append(out, "<str>")
		} else if i == 0 {
			out = append(out, argvZero(tok))
		} else {
			var shape string
			shape, sensitiveNext = argvToken(tok, redactValue)
			out = append(out, shape)
		}
		if len(out) >= unitMaxShapeTokens && i < len(fields)-1 {
			out = append(out, "<+"+strconv.Itoa(len(fields)-1-i)+">")
			break
		}
	}
	shape := strings.Join(out, " ")
	if len(shape) > unitMaxShapeBytes {
		shape = shape[:unitMaxShapeBytes-3] + "..."
	}
	return shape
}

func argvZero(tok string) string {
	if !cleanKey(tok) {
		return "<arg>"
	}
	return normalizeToken(reUserinfo.ReplaceAllString(tok, "://<redacted>@"))
}

// argvToken shapes one non-argv[0] token. sensitiveNext reports whether the
// token is an option whose separate value must be redacted.
func argvToken(tok string, redact bool) (shape string, sensitiveNext bool) {
	if !cleanKey(tok) {
		return "<arg>", false
	}
	if tok == "-" || tok == "--" {
		return tok, false
	}
	if strings.HasPrefix(tok, "-") && !redact {
		name, value, hasValue := strings.Cut(tok, "=")
		if !strings.HasPrefix(name, "--") && len(name) > 2 {
			// Single dash + more than one char: an attached short-option
			// value (-pSecret, -Dk=v, -uroot), combined boolean flags
			// (-xzvf) or a single-dash long option (-resize, -name).
			// Password flags always redact their attachment (except a few
			// common single-dash words); other tokens are kept only when
			// letters-only and either <=4 letters or all lowercase.
			// Residual: a lowercase-only secret attached to an unknown
			// non-password short flag is kept.
			flag := name[1]
			if !hasValue && reOptionName.MatchString(name) && isLetters(name[1:]) &&
				(len(name) <= 5 || strings.ToLower(name) == name) &&
				(!argvPasswordShortFlags[flag] || argvSingleDashWords[name]) {
				return name, reSensitiveOption.MatchString(name)
			}
			if !reOptionName.MatchString(name[:2]) {
				return "<arg>", false
			}
			return name[:2] + "<arg>", false
		}
		if !reOptionName.MatchString(name) {
			return "<arg>", false
		}
		sensitive := reSensitiveOption.MatchString(name)
		if !hasValue {
			return name, sensitive
		}
		if sensitive {
			return name + "=<arg>", false
		}
		return name + "=" + argvValue(value), false
	}
	if redact {
		return "<arg>", false
	}
	return argvValue(tok), false
}

func argvValue(v string) string {
	switch {
	case v == "":
		return ""
	case reTmpPath.MatchString(v):
		return "<tmp>"
	case reWholePlaceholder.MatchString(v):
		return "<n>"
	case reIPv4.MatchString(v) && reIPv4.FindString(v) == v:
		return "<ip>"
	case reUUID.MatchString(v) && reUUID.FindString(v) == v:
		return "<uuid>"
	case allowlistedArgPath(v):
		return normalizeToken(v)
	}
	if n := normalizeToken(v); n == "<hex>" || n == "0x<hex>" {
		return "<hex>"
	}
	return "<arg>"
}

func allowlistedArgPath(v string) bool {
	if strings.ContainsAny(v, ":@?=&%;\"'`$") || strings.Contains(v, "/../") || strings.HasSuffix(v, "/..") {
		return false
	}
	for _, p := range argvPathAllowlist {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

func isLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// cleanKey reports whether s is valid UTF-8 without C0/DEL/C1 control
// characters. Keys that fail are never stored: they are process-controlled
// and could carry terminal escape sequences into operator output.
func cleanKey(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return false
		}
	}
	return true
}

func normalizeToken(tok string) string {
	tok = reUUID.ReplaceAllString(tok, "<uuid>")
	tok = reIPv4.ReplaceAllString(tok, "<ip>")
	tok = reHex.ReplaceAllStringFunc(tok, func(m string) string {
		// A hex run must mix digits and a-f letters; pure digit runs are
		// numbers (<n>) and pure-letter runs are words.
		body := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(m, "0x"), "0X"))
		if strings.IndexAny(body, "0123456789") >= 0 && strings.IndexAny(body, "abcdef") >= 0 {
			return "<hex>"
		}
		return m
	})
	return reDigits.ReplaceAllString(tok, "<n>")
}
