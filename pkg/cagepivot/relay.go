package cagepivot

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Loopback relay pivot. The cage restricts the workload's own connect(2); a
// local service the workload is allowed to reach (127.0.0.1:5432) is not
// caged, and if it forwards to a denied address the workload has that
// address. What this does, with no kernel change and no collection of the
// uncaged side's events:
//
//  1. When a caged workload connects to a loopback port, find who LISTENs
//     there (the socket inode of the port, matched to /proc/<pid>/fd) and
//     whether that process is inside a cage. A listener outside any cage is
//     reported as such (a weak signal: a database is the benign case).
//  2. For a short window, watch ONLY that listener (and its forked children)
//     for NEW established outbound sockets to a non-local destination that
//     the workload's policy does not allow. That is the relay.
//
// Limits (also in docs): polling, not events, so a relay connection that
// opens and closes between polls is missed; a connection the relay already
// held before the caged connect (a pool, keepalive) is not "new"; TCP only; a
// listener that exits at once is gone before it can be read; a relay that
// dials from an unrelated process (not the listener, not its child) is not
// attributed. In scoped collection the uncaged side's connect events do not
// exist, which is why this reads /proc instead of waiting for them.

// RelayConfig tunes the relay detector; zero values select the defaults.
type RelayConfig struct {
	Root     string                             // proc mount; default /proc
	Polls    []time.Duration                    // delays between polls; default 0.2s,0.8s,2s,5s,12s
	CacheTTL time.Duration                      // one lookup per workload+port per this long; default 30s
	Allowed  func(workload string, d Dest) bool // nil: nothing is allowed
	MaxPIDs  int                                // processes scanned for a listener; default 4096
	MaxWatch int                                // concurrent watches; default 4
	// Lookup shedding (pipeline protection): queue length, lookups per second
	// over all workloads, lookups per workload per minute.
	MaxPending       int // distinct (workload, port) lookups waiting; default 512
	MaxLookupsPerSec int // listener lookups per second; default 5
	WorkloadBudget   int // listener lookups per workload per minute; default 30
	// OnShed is called at most once per workload per minute when its lookups
	// had to be deferred (a loopback port sweep, or just a very busy workload).
	OnShed func(workload string, deferred int)
}

// Listener is the process that LISTENs on the loopback port a caged workload
// connected to, when it is not itself caged.
type Listener struct {
	PID        int
	Comm       string
	UID        uint32
	CgroupPath string
	Port       uint16
}

// RelayFinding: a new outbound connection by the uncaged listener, after a
// caged workload connected to it, to a destination the cage does not allow.
type RelayFinding struct {
	Workload     string
	CagedPID     int
	LocalPort    uint16
	ListenerPID  int
	ListenerComm string
	DialerPID    int
	Remote       netip.AddrPort
	At           time.Time
}

// relayKey names a lookup: the workload, the loopback port, and the network
// namespace the connecting process was in (empty when it could not be read),
// so a result for one namespace is never applied to another.
type relayKey struct {
	workload string
	port     uint16
	ns       string
}

type relayVal struct {
	at time.Time
	l  *Listener
}

// Relay is the detector. CagedConnect is safe to call from the pipeline
// goroutine; findings arrive on emit from the watch goroutine.
type Relay struct {
	cfg    RelayConfig
	inCage func(cgroupPath string) (workload string, ok bool)
	emit   func(RelayFinding)

	// Go and Sleep are replaceable so tests run the watch synchronously.
	Go    func(func())
	Sleep func(time.Duration)
	Now   func() time.Time

	mu      sync.Mutex
	cache   map[relayKey]relayVal
	active  int
	lookups int
	dropped int

	queue       []relayJob
	pending     map[relayKey]bool
	draining    bool
	dropLookups int
	retry       []relayJob
	lastShed    map[string]time.Time
	sheds       int
	unknown     int
	pids4       map[string][]int
	budget      map[string]relayBudget
}

// NewRelay builds the detector. inCage maps a cgroup path to the registered
// workload whose cage slice contains it.
func NewRelay(cfg RelayConfig, inCage func(string) (string, bool), emit func(RelayFinding)) *Relay {
	if cfg.Root == "" {
		cfg.Root = "/proc"
	}
	if len(cfg.Polls) == 0 {
		cfg.Polls = []time.Duration{200 * time.Millisecond, 800 * time.Millisecond, 2 * time.Second, 5 * time.Second, 12 * time.Second}
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 30 * time.Second
	}
	if cfg.MaxPIDs <= 0 {
		cfg.MaxPIDs = 4096
	}
	if cfg.MaxWatch <= 0 {
		cfg.MaxWatch = 4
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 512
	}
	if cfg.MaxLookupsPerSec <= 0 {
		cfg.MaxLookupsPerSec = 5
	}
	if cfg.WorkloadBudget <= 0 {
		cfg.WorkloadBudget = 30
	}
	return &Relay{cfg: cfg, inCage: inCage, emit: emit, cache: map[relayKey]relayVal{}, pending: map[relayKey]bool{}, budget: map[string]relayBudget{}, lastShed: map[string]time.Time{}, pids4: map[string][]int{}, Now: time.Now,
		Go: func(f func()) { go f() }, Sleep: time.Sleep}
}

// Dropped counts watches not started because MaxWatch were running.
func (r *Relay) Dropped() int { r.mu.Lock(); defer r.mu.Unlock(); return r.dropped }

// CagedConnect is called for a connect by a caged workload process, on the
// pipeline goroutine, so it NEVER scans /proc itself. It returns the uncaged
// loopback listener when an earlier lookup for this workload+port is cached
// (nil when the destination is not loopback, nothing listens, the listener is
// itself caged, or the lookup has not finished yet), and queues the lookup
// (which starts the relay watch) when it is not. The first connect to a port
// is therefore answered by the next connect: the relay watch still starts,
// only the weak "uncaged listener" tag is one connect late.
//
// Shedding never favours the sweeper: a connect to a port with no listener is
// settled from one read of the LISTEN table per batch and costs nothing; only
// ports that really have a listener spend the workload's budget
// (WorkloadBudget per minute) and the global rate (MaxLookupsPerSec). A port
// over either is deferred and retried in a later window, and the workload
// gets ONE OnShed finding per window (a loopback port sweep is also what an
// attacker does to exhaust the detector). Only an overflow of MaxPending
// distinct pending ports is dropped, and counted.
func (r *Relay) CagedConnect(workload string, cagedPID int, dst netip.Addr, port uint16, at time.Time) *Listener {
	if LocalKind(dst) != "loopback" || port == 0 {
		return nil
	}
	k := relayKey{workload, port, r.netnsOf(cagedPID)}
	r.mu.Lock()
	if v, ok := r.cache[k]; ok && at.Sub(v.at) < r.cfg.CacheTTL && at.After(v.at.Add(-r.cfg.CacheTTL)) {
		r.mu.Unlock()
		return v.l
	}
	if r.pending[k] {
		r.mu.Unlock()
		return nil
	}
	if len(r.pending) >= r.cfg.MaxPending {
		r.dropLookups++
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	r.notePID(workload, cagedPID)
	r.mu.Lock()
	r.queue = append(r.queue, relayJob{k: k, cagedPID: cagedPID, at: at})
	r.pending[k] = true
	spawn := !r.draining
	r.draining = true
	r.mu.Unlock()
	if spawn {
		r.Go(r.drain)
	}
	// With a synchronous Go (tests) the lookup is already done.
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.cache[k]; ok {
		return v.l
	}
	return nil
}

type relayJob struct {
	k        relayKey
	cagedPID int
	at       time.Time
	tries    int
}

type relayBudget struct {
	start time.Time
	n     int
}

// maxRetries x RetryEvery must cover one budget window (a minute).
const (
	retryEvery = time.Second
	maxRetries = 75
)

// listenPorts reads the LISTEN table of the caged process's network
// namespace: the loopback/any-address ports something listens on. ok is false
// when the table could not be read (the process exited, EACCES): that is
// UNKNOWN, never "nothing listens". net/tcp6 may be absent (IPv6 disabled).
func (r *Relay) listenPorts(pid int) (ports map[uint16]bool, ok bool) {
	out := map[uint16]bool{}
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		rows, err := readTCPErr(filepath.Join(r.cfg.Root, strconv.Itoa(pid), name), strings.HasSuffix(name, "6"))
		if err != nil {
			if name == "net/tcp6" && os.IsNotExist(err) && pidAlive(r.cfg.Root, pid) {
				continue
			}
			return nil, false
		}
		for _, s := range rows {
			if s.state == 0x0A && (s.local.Addr().IsLoopback() || s.local.Addr().IsUnspecified()) {
				out[s.local.Port()] = true
			}
		}
	}
	return out, true
}

func pidAlive(root string, pid int) bool {
	_, err := os.Stat(filepath.Join(root, strconv.Itoa(pid)))
	return err == nil
}

// netnsKey names the network namespace of a process (the inode in
// /proc/<pid>/ns/net), falling back to the pid when it cannot be read.
func (r *Relay) netnsKey(pid int) string {
	if l, err := os.Readlink(filepath.Join(r.cfg.Root, strconv.Itoa(pid), "ns", "net")); err == nil && l != "" {
		return l
	}
	return "pid:" + strconv.Itoa(pid)
}

// notePID remembers recent caged pids of a workload (bounded), to read a
// table through another live pid when one has exited.
func (r *Relay) notePID(workload string, pid int) {
	if pid <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.pids4[workload]
	for _, p := range l {
		if p == pid {
			return
		}
	}
	if len(r.pids4) >= 256 {
		r.pids4 = map[string][]int{}
	}
	l = append(l, pid)
	if len(l) > 4 {
		l = l[len(l)-4:]
	}
	r.pids4[workload] = l
}

// netnsOf is the network namespace of a live process ("" if unreadable).
func (r *Relay) netnsOf(pid int) string {
	l, err := os.Readlink(filepath.Join(r.cfg.Root, strconv.Itoa(pid), "ns", "net"))
	if err != nil {
		return ""
	}
	return l
}

// tableFor finds a readable LISTEN table for the job: its own pid first, then
// other recent pids of the workload THAT ARE IN THE JOB'S NETWORK NAMESPACE
// (a table from another namespace says nothing about this connect). A job
// whose namespace was unreadable at connect time gets its own pid only. No
// table means UNKNOWN. Tables are cached per namespace for the batch; the job's
// pid is replaced by the one that worked.
func (r *Relay) tableFor(j *relayJob, cache map[string]map[uint16]bool) (map[uint16]bool, bool) {
	cands := []int{j.cagedPID}
	if j.k.ns != "" {
		r.mu.Lock()
		for _, p := range r.pids4[j.k.workload] {
			if p != j.cagedPID {
				cands = append(cands, p)
			}
		}
		r.mu.Unlock()
	}
	for _, pid := range cands {
		key := "pid:" + strconv.Itoa(pid)
		if j.k.ns != "" {
			if r.netnsOf(pid) != j.k.ns {
				continue // dead, or another namespace
			}
			key = j.k.ns
		}
		if t, ok := cache[key]; ok {
			j.cagedPID = pid
			return t, true
		}
		if t, ok := r.listenPorts(pid); ok {
			cache[key] = t
			j.cagedPID = pid
			return t, true
		}
	}
	return nil, false
}

// charge spends one lookup of the workload's budget and the batch's rate.
func (r *Relay) charge(workload string, now time.Time, batchN int) bool {
	if batchN >= r.cfg.MaxLookupsPerSec {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.budget[workload]
	if now.Sub(b.start) >= time.Minute || now.Before(b.start) {
		b = relayBudget{start: now}
	}
	if b.n >= r.cfg.WorkloadBudget {
		r.budget[workload] = b
		return false
	}
	b.n++
	if len(r.budget) >= 256 {
		r.budget = map[string]relayBudget{}
	}
	r.budget[workload] = b
	return true
}

// drain runs queued lookups off the pipeline goroutine.
func (r *Relay) drain() {
	for {
		r.mu.Lock()
		jobs := append(r.retry, r.queue...)
		r.retry, r.queue = nil, nil
		if len(jobs) == 0 {
			r.draining = false
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()

		tables := map[string]map[uint16]bool{}
		now := r.Now()
		var rest []relayJob
		over := map[string]int{}
		n := 0
		for _, j := range jobs {
			listen, known := r.tableFor(&j, tables)
			if !known {
				// UNKNOWN is never "no listener": retry, and count it.
				r.mu.Lock()
				r.unknown++
				r.mu.Unlock()
				if j.tries++; j.tries > maxRetries {
					r.mu.Lock()
					delete(r.pending, j.k)
					r.dropLookups++
					r.mu.Unlock()
					continue
				}
				rest = append(rest, j)
				continue
			}
			if !listen[j.k.port] {
				r.finish(j, nil, nil) // a table that was read says nothing listens: free
				continue
			}
			if !r.charge(j.k.workload, now, n) {
				if j.tries++; j.tries > maxRetries {
					r.mu.Lock()
					delete(r.pending, j.k)
					r.dropLookups++
					r.mu.Unlock()
					continue
				}
				rest = append(rest, j)
				over[j.k.workload]++
				continue
			}
			n++
			l, pids := r.findListener(j.cagedPID, j.k.port)
			r.finish(j, l, pids)
		}
		for w, c := range over {
			r.mu.Lock()
			last, seen := r.lastShed[w]
			fire := !seen || now.Sub(last) >= time.Minute || now.Before(last)
			if fire {
				if len(r.lastShed) >= 256 {
					r.lastShed = map[string]time.Time{}
				}
				r.lastShed[w] = now
				r.sheds++
			}
			r.mu.Unlock()
			if fire && r.cfg.OnShed != nil {
				r.cfg.OnShed(w, c)
			}
		}
		r.mu.Lock()
		r.retry = rest
		r.mu.Unlock()
		if len(rest) > 0 {
			r.Sleep(retryEvery)
		}
	}
}

// finish records a lookup's result and starts the relay watch for a listener.
func (r *Relay) finish(j relayJob, l *Listener, pids []int) {
	r.mu.Lock()
	delete(r.pending, j.k)
	if len(r.cache) >= 256 {
		r.cache = map[relayKey]relayVal{}
	}
	r.cache[j.k] = relayVal{at: j.at, l: l}
	if l != nil {
		r.lookups++
	}
	start := l != nil && r.active < r.cfg.MaxWatch
	if l != nil && !start {
		r.dropped++
	}
	if start {
		r.active++
	}
	r.mu.Unlock()
	if start {
		workload, cagedPID := j.k.workload, j.cagedPID
		r.Go(func() {
			defer func() { r.mu.Lock(); r.active--; r.mu.Unlock() }()
			r.watch(workload, cagedPID, l, pids)
		})
	}
}

// RelayStats counts what the detector did and shed.
type RelayStats struct {
	Lookups        int `json:"lookups"`         // listener lookups performed (a port with a listener)
	DroppedLookups int `json:"dropped_lookups"` // pending set overflowed, or a deferred lookup never got budget
	DroppedWatches int `json:"dropped_watches"` // watches not started because MaxWatch were running
	Deferred       int `json:"deferred"`        // lookups waiting for budget or rate
	Sheds          int `json:"shed_findings"`   // shed findings raised
	Unknown        int `json:"unknown_tables"`  // lookups deferred because no LISTEN table could be read
}

// Stats is the metric for shed work.
func (r *Relay) Stats() RelayStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RelayStats{Lookups: r.lookups, DroppedLookups: r.dropLookups, DroppedWatches: r.dropped, Deferred: len(r.retry), Sheds: r.sheds, Unknown: r.unknown}
}

// findListener returns the first uncaged process holding the LISTEN socket of
// port in the caged process's network namespace, and every process holding it.
func (r *Relay) findListener(cagedPID int, port uint16) (*Listener, []int) {
	inodes := map[uint64]bool{}
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		for _, s := range readTCP(filepath.Join(r.cfg.Root, strconv.Itoa(cagedPID), name), strings.HasSuffix(name, "6")) {
			if s.state == 0x0A && s.local.Port() == port && (s.local.Addr().IsLoopback() || s.local.Addr().IsUnspecified()) {
				inodes[s.inode] = true
			}
		}
	}
	if len(inodes) == 0 {
		return nil, nil
	}
	var first *Listener
	var holders []int
	for _, pid := range r.pids() {
		for ino := range socketInodes(r.cfg.Root, pid) {
			if !inodes[ino] {
				continue
			}
			cg := cgroupOf(r.cfg.Root, pid)
			if _, caged := r.inCage(cg); caged {
				break
			}
			holders = append(holders, pid)
			if first == nil {
				first = &Listener{PID: pid, Comm: readFirstLine(filepath.Join(r.cfg.Root, strconv.Itoa(pid), "comm")),
					UID: uidOf(r.cfg.Root, pid), CgroupPath: cg, Port: port}
			}
			break
		}
	}
	return first, holders
}

func (r *Relay) pids() []int {
	ents, err := os.ReadDir(r.cfg.Root)
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil && e.IsDir() {
			out = append(out, n)
			if len(out) >= r.cfg.MaxPIDs {
				break
			}
		}
	}
	return out
}

// watchSet is the listener holders plus their children, two levels down.
func (r *Relay) watchSet(holders []int) []int {
	seen := map[int]bool{}
	var out []int
	var add func(pid, depth int)
	add = func(pid, depth int) {
		if seen[pid] || len(out) >= 64 {
			return
		}
		seen[pid] = true
		out = append(out, pid)
		if depth == 0 {
			return
		}
		for _, k := range childrenOf(r.cfg.Root, pid) {
			add(k, depth-1)
		}
	}
	for _, h := range holders {
		add(h, 2)
	}
	return out
}

func (r *Relay) watch(workload string, cagedPID int, l *Listener, holders []int) {
	// A relay dials the moment it accepts, normally before this runs, so a
	// snapshot alone would call that dial "already there". Socket inodes are
	// handed out in rising order (per CPU, in batches), so a socket created
	// after the one the relay accepted from the caged workload has a larger
	// inode: that is "new" even when it is in the snapshot. Honest limit: the
	// order is only exact within one CPU's batch.
	floor := r.acceptedFloor(cagedPID, holders, l.Port)
	base := map[uint64]bool{}
	reported := map[uint64]bool{}
	scan := func(first bool) {
		for _, d := range r.dials(r.watchSet(holders)) {
			if first {
				base[d.inode] = true
			}
			if reported[d.inode] || (base[d.inode] && !(floor > 0 && d.inode > floor)) {
				continue
			}
			if r.cfg.Allowed != nil && r.cfg.Allowed(workload, Dest{IP: d.remote.Addr(), Port: d.remote.Port(), Proto: "tcp"}) {
				continue
			}
			reported[d.inode] = true
			if r.emit != nil {
				r.emit(RelayFinding{Workload: workload, CagedPID: cagedPID, LocalPort: l.Port, ListenerPID: l.PID, ListenerComm: l.Comm,
					DialerPID: d.pid, Remote: d.remote, At: time.Now()})
			}
		}
	}
	// The first look is the snapshot AND already a verdict: the relay's
	// upstream connection may be gone (rejected by the far end) by the first poll.
	scan(true)
	for _, delay := range r.cfg.Polls {
		r.Sleep(delay)
		scan(false)
	}
}

// acceptedFloor is the smallest inode among the sockets the listener side
// accepted from the caged process's loopback connections to port (0 if none
// can be found: the snapshot alone then decides).
func (r *Relay) acceptedFloor(cagedPID int, holders []int, port uint16) uint64 {
	own := socketInodes(r.cfg.Root, cagedPID)
	clientPorts := map[uint16]bool{}
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		for _, s := range readTCP(filepath.Join(r.cfg.Root, strconv.Itoa(cagedPID), name), strings.HasSuffix(name, "6")) {
			if s.state == 0x01 && own[s.inode] && s.remote.Port() == port && s.remote.Addr().IsLoopback() {
				clientPorts[s.local.Port()] = true
			}
		}
	}
	var floor uint64
	for _, pid := range holders {
		have := socketInodes(r.cfg.Root, pid)
		for _, name := range []string{"net/tcp", "net/tcp6"} {
			for _, s := range readTCP(filepath.Join(r.cfg.Root, strconv.Itoa(pid), name), strings.HasSuffix(name, "6")) {
				if s.state == 0x01 && have[s.inode] && s.local.Port() == port && clientPorts[s.remote.Port()] && (floor == 0 || s.inode < floor) {
					floor = s.inode
				}
			}
		}
	}
	return floor
}

type dial struct {
	pid    int
	inode  uint64
	remote netip.AddrPort
}

// dials lists the established or connecting outbound TCP sockets of pids whose
// peer is not a local address.
func (r *Relay) dials(pids []int) []dial {
	var out []dial
	for _, pid := range pids {
		own := socketInodes(r.cfg.Root, pid)
		if len(own) == 0 {
			continue
		}
		for _, name := range []string{"net/tcp", "net/tcp6"} {
			for _, s := range readTCP(filepath.Join(r.cfg.Root, strconv.Itoa(pid), name), strings.HasSuffix(name, "6")) {
				if (s.state == 0x01 || s.state == 0x02) && own[s.inode] && LocalKind(s.remote.Addr()) == "" && s.remote.Addr().IsValid() {
					out = append(out, dial{pid: pid, inode: s.inode, remote: s.remote})
				}
			}
		}
	}
	return out
}

// ---- /proc readers (bounded) ----

type tcpRow struct {
	local, remote netip.AddrPort
	state         uint8
	inode         uint64
}

const maxTCPRows = 200000

func readTCP(path string, v6 bool) []tcpRow {
	rows, _ := readTCPErr(path, v6)
	return rows
}

// readTCPErr is readTCP that reports a table it could not open.
func readTCPErr(path string, v6 bool) ([]tcpRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []tcpRow
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	sc.Scan() // header
	for sc.Scan() && len(out) < maxTCPRows {
		fl := strings.Fields(sc.Text())
		if len(fl) < 10 {
			continue
		}
		l, ok1 := parseAddr(fl[1], v6)
		rm, ok2 := parseAddr(fl[2], v6)
		st, err1 := strconv.ParseUint(fl[3], 16, 8)
		ino, err2 := strconv.ParseUint(fl[9], 10, 64)
		if !ok1 || !ok2 || err1 != nil || err2 != nil {
			continue
		}
		out = append(out, tcpRow{local: l, remote: rm, state: uint8(st), inode: ino})
	}
	return out, nil
}

// parseAddr reads "0100007F:1538" (v4) or the 32-hex-digit v6 form: each
// 32-bit word is in host (little-endian) byte order.
func parseAddr(s string, v6 bool) (netip.AddrPort, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil {
		return netip.AddrPort{}, false
	}
	var ip netip.Addr
	switch {
	case !v6 && len(raw) == 4:
		ip = netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
	case v6 && len(raw) == 16:
		var b [16]byte
		for w := 0; w < 4; w++ {
			for j := 0; j < 4; j++ {
				b[w*4+j] = raw[w*4+3-j]
			}
		}
		ip = netip.AddrFrom16(b).Unmap()
	default:
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}

func socketInodes(root string, pid int) map[uint64]bool {
	dir := filepath.Join(root, strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := map[uint64]bool{}
	for i, e := range ents {
		if i >= 4096 {
			break
		}
		t, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil || !strings.HasPrefix(t, "socket:[") {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]"), 10, 64); err == nil {
			out[n] = true
		}
	}
	return out
}

func readFirstLine(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if i := strings.IndexByte(string(b), '\n'); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func cgroupOf(root string, pid int) string {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::")
		}
	}
	return ""
}

func uidOf(root string, pid int) uint32 {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			if f := strings.Fields(line); len(f) > 1 {
				n, _ := strconv.ParseUint(f[1], 10, 32)
				return uint32(n)
			}
		}
	}
	return 0
}

func childrenOf(root string, pid int) []int {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "task", strconv.Itoa(pid), "children"))
	if err != nil {
		return nil
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}
