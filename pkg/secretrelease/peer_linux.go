//go:build linux

package secretrelease

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

const maxLivePins = 128

type PeerObserver struct {
	done         chan struct{}
	closeErr     error
	pins         map[*PinnedPeer]struct{}
	mu           sync.RWMutex
	proc, cgroup int
	expected     HostNamespaces
	bootID       string
	closed       bool
	nativeReady  atomic.Bool
}
type PinnedPeer struct {
	mu       sync.Mutex
	observer *PeerObserver
	peer     Peer
	fd       int
	ticks    uint64
	closed   bool
}

func (p *PinnedPeer) ownedBy(o *PeerObserver) bool {
	return p != nil && p.observer != nil && p.observer == o
}

func openPeerRoot(path string, kind int64) (int, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != kind || unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, fmt.Errorf("trusted root-owned kernel filesystem required")
	}
	return fd, nil
}
func NewPeerObserver(expected HostNamespaces) (*PeerObserver, error) {
	if strconv.IntSize != 64 || expected.PID == 0 || expected.Cgroup == 0 || expected.User == 0 || expected.Mount == 0 {
		return nil, fmt.Errorf("explicit 64-bit host namespace authority required")
	}
	proc, err := openPeerRoot("/proc", unix.PROC_SUPER_MAGIC)
	if err != nil {
		return nil, err
	}
	cg, err := openPeerRoot("/sys/fs/cgroup", unix.CGROUP2_SUPER_MAGIC)
	if err != nil {
		unix.Close(proc)
		return nil, err
	}
	o := &PeerObserver{proc: proc, cgroup: cg, expected: expected, pins: map[*PinnedPeer]struct{}{}, done: make(chan struct{})}
	fail := func(err error) (*PeerObserver, error) { o.Close(); return nil, err }
	if err := o.checkNamespaces(); err != nil {
		return fail(err)
	}
	raw, err := readPeerAt(proc, "sys/kernel/random/boot_id", 128)
	if err != nil {
		return fail(err)
	}
	o.bootID = strings.TrimSpace(string(raw))
	if !validBoot(o.bootID) {
		return fail(fmt.Errorf("valid kernel boot identity required"))
	}
	o.nativeReady.Store(true)
	return o, nil
}

// NativeHealth does not acquire observer locks retained during release. Current
// namespace/proc/cgroup identity is still verified by each live peer readback.
func (o *PeerObserver) NativeHealth() (string, bool) {
	if o == nil || !o.nativeReady.Load() {
		return "", false
	}
	return o.bootID, true
}
func (o *PeerObserver) Close() error {
	if o == nil {
		return nil
	}
	o.nativeReady.Store(false)
	o.mu.Lock()
	if o.done == nil {
		o.mu.Unlock()
		return nil
	}
	if o.closed {
		done := o.done
		o.mu.Unlock()
		<-done
		return o.closeErr
	}
	o.closed = true
	first := unix.Close(o.proc)
	if err := unix.Close(o.cgroup); first == nil {
		first = err
	}
	pins := make([]*PinnedPeer, 0, len(o.pins))
	for p := range o.pins {
		pins = append(pins, p)
	}
	o.mu.Unlock()
	// Do not invert pin->observer lock order while draining owned handles.
	for _, p := range pins {
		if err := p.Close(); first == nil {
			first = err
		}
	}
	o.mu.Lock()
	o.closeErr = first
	close(o.done)
	o.mu.Unlock()
	return first
}

func (o *PeerObserver) checkNamespaces() error {
	for _, n := range []struct {
		name     string
		expected uint64
	}{{"pid", o.expected.PID}, {"cgroup", o.expected.Cgroup}, {"user", o.expected.User}, {"mnt", o.expected.Mount}} {
		// These four fixed proc magic links are intentionally followed; arbitrary
		// application paths never reach this namespace-identity read.
		fd, err := unix.Openat(o.proc, "self/ns/"+n.name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		unix.Close(fd)
		if err != nil || st.Ino != n.expected {
			return fmt.Errorf("daemon namespace differs from approved host view")
		}
	}
	return nil
}
func readPeerAt(root int, path string, max int) ([]byte, error) {
	fd, err := unix.Openat2(root, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("regular bounded kernel record required")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, fmt.Errorf("kernel peer record exceeds budget")
	}
	return raw, nil
}
func parsePeerTicks(raw []byte, pid uint32) (uint64, error) {
	text := string(raw)
	first, last := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
	if first < 1 || last < first || strings.TrimSpace(text[:first]) != strconv.FormatUint(uint64(pid), 10) {
		return 0, fmt.Errorf("invalid process stat identity")
	}
	fields := strings.Fields(text[last+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("incomplete process stat")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return 0, fmt.Errorf("invalid process birth ticks")
	}
	return ticks, nil
}
func validatePeerStatus(raw []byte, uid uint32) error {
	if uid == 0 {
		return fmt.Errorf("native application peer must be unprivileged")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		switch name {
		case "Uid:", "NoNewPrivs:", "CapEff:", "CapPrm:", "CapInh:", "CapAmb:":
		default:
			continue
		}
		if seen[name] {
			return fmt.Errorf("ambiguous process credentials")
		}
		seen[name] = true
		switch name {
		case "Uid:":
			if len(fields) != 5 {
				return fmt.Errorf("incomplete process credentials")
			}
			for _, v := range fields[1:] {
				n, err := strconv.ParseUint(v, 10, 32)
				if err != nil || uint32(n) != uid {
					return fmt.Errorf("process credential mismatch")
				}
			}
		case "NoNewPrivs:":
			if len(fields) != 2 || fields[1] != "1" {
				return fmt.Errorf("peer no-new-privileges required")
			}
		default:
			if len(fields) != 2 {
				return fmt.Errorf("incomplete capability record")
			}
			caps, err := strconv.ParseUint(fields[1], 16, 64)
			if err != nil || caps != 0 {
				return fmt.Errorf("peer application capabilities must be empty")
			}
		}
	}
	if len(seen) != 6 {
		return fmt.Errorf("complete process credential evidence required")
	}
	return nil
}
func unifiedPeerPath(raw []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::/") {
		return "", fmt.Errorf("one unified cgroup-v2 path required")
	}
	path := strings.TrimPrefix(lines[0], "0::")
	if strings.ContainsAny(path, "\x00\r\n") || len(path) > 4096 {
		return "", fmt.Errorf("invalid cgroup path")
	}
	if path == "/" {
		return ".", nil
	}
	components := strings.Split(path[1:], "/")
	for _, v := range components {
		if v == "" || v == "." || v == ".." {
			return "", fmt.Errorf("unsafe cgroup path")
		}
	}
	return strings.Join(components, "/"), nil
}
func (o *PeerObserver) cgroupID(path string) (uint64, error) {
	return o.cgroupIDForBoundary(path, false)
}

// Supervisors can live at the real cgroup2 hierarchy root. Its kernel ABI
// omits cgroup.type; application admission intentionally retains the stricter
// ordinary-domain requirement and never takes this supervisor-only branch.
func (o *PeerObserver) supervisorCgroupID(path string) (uint64, error) {
	return o.cgroupIDForBoundary(path, true)
}
func validatePeerCgroupDomain(path, kind string, typeErr error, supervisor bool, proveRoot func() error) error {
	if typeErr == nil && strings.TrimSpace(kind) == "domain" {
		return nil
	}
	if supervisor && path == "." && strings.TrimSpace(kind) == "" && errors.Is(typeErr, unix.ENOENT) && proveRoot != nil {
		return proveRoot()
	}
	return fmt.Errorf("ordinary domain cgroup required")
}
func (o *PeerObserver) cgroupIDForBoundary(path string, supervisor bool) (uint64, error) {
	current, err := duplicatePeerRoot(o.cgroup)
	if err != nil {
		return 0, err
	}
	defer func() { unix.Close(current) }()
	var rootStat unix.Stat_t
	if unix.Fstat(current, &rootStat) != nil || rootStat.Uid != 0 || rootStat.Mode&0022 != 0 {
		return 0, fmt.Errorf("unsafe cgroup root")
	}
	components := strings.Split(path, "/")
	for _, v := range components {
		if v == "." {
			continue
		}
		fd, err := unix.Openat2(current, v, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
		if err != nil {
			return 0, err
		}
		unix.Close(current)
		current = fd
		var st unix.Stat_t
		if unix.Fstat(current, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return 0, fmt.Errorf("delegated or writable cgroup ancestry is unsupported")
		}
	}
	for _, name := range []string{"cgroup.procs", "cgroup.threads"} {
		fd, err := unix.Openat2(current, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
		if err != nil {
			return 0, err
		}
		var control unix.Stat_t
		err = unix.Fstat(fd, &control)
		unix.Close(fd)
		if err != nil || control.Mode&unix.S_IFMT != unix.S_IFREG || control.Uid != 0 || control.Mode&0022 != 0 {
			return 0, fmt.Errorf("trusted root-owned cgroup membership controls required")
		}
	}
	kind, err := readPeerAt(current, "cgroup.type", 64)
	if err := validatePeerCgroupDomain(path, string(kind), err, supervisor, func() error { return o.verifySupervisorHierarchyRoot(current) }); err != nil {
		return 0, err
	}
	var dir unix.Stat_t
	if unix.Fstat(current, &dir) != nil || dir.Ino == 0 || dir.Uid != 0 || dir.Mode&0022 != 0 {
		return 0, fmt.Errorf("trusted cgroup identity required")
	}

	return dir.Ino, nil
}
func duplicatePeerRoot(fd int) (int, error) {
	// dup clears FD_CLOEXEC. Set it atomically with duplication so concurrent
	// fork/exec cannot inherit the trusted host cgroup directory descriptor.
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}
func peerAlive(fd int) error { return peerAlivePoll(fd, unix.Poll) }
func peerAlivePoll(fd int, poll func([]unix.PollFd, int) (int, error)) error {
	polls := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for attempt := 0; attempt < 8; attempt++ {
		polls[0].Revents = 0
		n, err := poll(polls, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n != 0 || polls[0].Revents != 0 {
			return fmt.Errorf("pinned process exited or became unavailable")
		}
		return nil
	}
	return fmt.Errorf("pinned process readiness repeatedly interrupted")
}

// Pin accepts only kernel per-message credentials. The transport must complete
// a fresh challenge with that sender after Pin; queued pre-pin messages alone
// cannot establish that the pinned lifetime sent the request.
func (o *PeerObserver) Pin(pid, uid uint32) (*PinnedPeer, error) {
	if pid <= 1 || pid > 1<<31-1 || uid == 0 {
		return nil, fmt.Errorf("unprivileged live application PID required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.done == nil {
		return nil, fmt.Errorf("peer observer closed")
	}
	if len(o.pins) >= maxLivePins {
		return nil, fmt.Errorf("live peer pin capacity reached")
	}
	if err := o.checkNamespaces(); err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return nil, err
	}
	p := &PinnedPeer{observer: o, peer: Peer{PID: pid, UID: uid}, fd: fd}
	if err := peerAlive(fd); err != nil {
		unix.Close(fd)
		return nil, err
	}
	raw, err := readPeerAt(o.proc, strconv.FormatUint(uint64(pid), 10)+"/stat", 16<<10)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	p.ticks, err = parsePeerTicks(raw, pid)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	p.peer.PinnedAtBootNS, err = runtimecontext.BootNS()
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	if _, err := p.snapshotLocked(); err != nil {
		unix.Close(fd)
		return nil, err
	}
	o.pins[p] = struct{}{}
	return p, nil
}
func (p *PinnedPeer) Peer() Peer { return p.peer }
func (p *PinnedPeer) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.observer == nil {
		return nil
	}
	err := unix.Close(p.fd)
	o := p.observer
	o.mu.Lock()
	delete(o.pins, p)
	o.mu.Unlock()
	return err
}

func (p *PinnedPeer) snapshotLocked() (PeerSnapshot, error) {
	o := p.observer
	if !o.nativeReady.Load() {
		return PeerSnapshot{}, fmt.Errorf("live peer observer closing")
	}
	if err := peerAlive(p.fd); err != nil {
		return PeerSnapshot{}, err
	}
	if err := o.checkNamespaces(); err != nil {
		return PeerSnapshot{}, err
	}
	base := strconv.FormatUint(uint64(p.peer.PID), 10) + "/"
	status, err := readPeerAt(o.proc, base+"status", 32<<10)
	if err != nil {
		return PeerSnapshot{}, err
	}
	if err := validatePeerStatus(status, p.peer.UID); err != nil {
		return PeerSnapshot{}, err
	}
	stat, err := readPeerAt(o.proc, base+"stat", 16<<10)
	if err != nil {
		return PeerSnapshot{}, err
	}
	ticks, err := parsePeerTicks(stat, p.peer.PID)
	if err != nil || ticks != p.ticks {
		return PeerSnapshot{}, fmt.Errorf("process lifetime changed")
	}
	raw, err := readPeerAt(o.proc, base+"cgroup", 16<<10)
	if err != nil {
		return PeerSnapshot{}, err
	}
	path, err := unifiedPeerPath(raw)
	if err != nil {
		return PeerSnapshot{}, err
	}
	cg, err := o.cgroupID(path)
	if err != nil {
		return PeerSnapshot{}, err
	}
	if err := peerAlive(p.fd); err != nil {
		return PeerSnapshot{}, err
	}
	return PeerSnapshot{Peer: p.peer, BootID: o.bootID, StartTicks: ticks, CgroupID: cg}, nil
}
func (p *PinnedPeer) Snapshot() (PeerSnapshot, error) {
	if p == nil || p.observer == nil {
		return PeerSnapshot{}, fmt.Errorf("live peer boundary unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	o := p.observer
	o.mu.RLock()
	defer o.mu.RUnlock()
	if p.closed || o.closed {
		return PeerSnapshot{}, fmt.Errorf("live peer boundary closed")
	}
	return p.snapshotLocked()
}

// Check joins the current proc/cgroup readback to the independently observed
// exact kernel generation. It does not freeze membership or attest all threads;
// the owner/confinement gate must prevent untrusted migration during delivery.
func checkPeerSnapshot(snapshot PeerSnapshot, id workloadidentity.ObservedProcess) error {
	o := id.Observation
	if !id.Workload.Authenticated || id.BootID != snapshot.BootID || o.BootID != snapshot.BootID || o.PID != snapshot.Peer.PID || o.UID != snapshot.Peer.UID || o.CgroupID != snapshot.CgroupID || o.StartBootNS == 0 || o.StartBootNS > o.EventBootNS || o.EventBootNS <= snapshot.Peer.PinnedAtBootNS || o.Ambiguous {
		return fmt.Errorf("live peer differs from post-pin observed identity")
	}
	return nil
}
func (p *PinnedPeer) Check(id workloadidentity.ObservedProcess) error {
	snapshot, err := p.Snapshot()
	if err != nil {
		return err
	}
	return checkPeerSnapshot(snapshot, id)
}

// withBoundary retains the process handle and observer roots until transaction
// return. Rechecks use these same pinned resources before actual delivery.
func (p *PinnedPeer) withBoundary(fn func(Peer, func(workloadidentity.ObservedProcess) error) error) error {
	if p == nil || p.observer == nil || fn == nil {
		return fmt.Errorf("live peer boundary unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	o := p.observer
	o.mu.RLock()
	defer o.mu.RUnlock()
	if p.closed || o.closed {
		return fmt.Errorf("live peer boundary closed")
	}
	return fn(p.peer, func(id workloadidentity.ObservedProcess) error {
		snapshot, err := p.snapshotLocked()
		if err != nil {
			return err
		}
		return checkPeerSnapshot(snapshot, id)
	})
}

func (o *PeerObserver) validateSocketView(boot string) error {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed || o.done == nil || o.bootID != boot {
		return fmt.Errorf("native socket host view unavailable or boot mismatch")
	}
	return o.checkNamespaces()
}
