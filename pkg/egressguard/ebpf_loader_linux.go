//go:build linux

package egressguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const (
	egressObjectPath = "/usr/lib/xhelix/xhelix-egressguard.o"
	egressMapName    = "xh_egress_denies"
	egressProg4Name  = "xh_egress_connect4"
	egressProg6Name  = "xh_egress_connect6"
	egressSend4Name  = "xh_egress_sendmsg4"
	egressSend6Name  = "xh_egress_sendmsg6"
	egressMapLimit   = 32768
	cgroup2Magic     = 0x63677270
)

type ebpfBackend struct {
	mode Mode
	root string

	mu          sync.Mutex
	collection  *ebpf.Collection
	denies      *ebpf.Map
	links       map[uint64][]link.Link
	entryExpiry map[[48]byte]uint64
}

func newEBPFBackend(mode Mode) *ebpfBackend { return newEBPFBackendForRoot(mode, "") }
func newEBPFBackendForRoot(mode Mode, dedicatedRoot string) *ebpfBackend {
	return &ebpfBackend{mode: mode, root: dedicatedRoot, links: make(map[uint64][]link.Link), entryExpiry: make(map[[48]byte]uint64)}
}
func (e *ebpfBackend) Name() string   { return "ebpf-cgroup-connect" }
func (e *ebpfBackend) Mode() Mode     { return e.mode }
func (e *ebpfBackend) SetMode(m Mode) { e.mode = m }

// Available is deliberately a read-only preflight. It never loads BPF or
// attaches a hook. The configured root is an explicit operator assertion that
// its cgroups are reserved for Xhelix connect enforcement.
func (e *ebpfBackend) Available() error {
	if e.mode != ModeEnforce {
		return ErrEnforcementBackendUnavailable
	}
	root, err := cleanDedicatedRoot(e.root)
	if err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		return fmt.Errorf("egressguard: stat dedicated cgroup root: %w", err)
	}
	if uint64(fs.Type) != cgroup2Magic {
		return errors.New("egressguard: dedicated root is not on cgroup v2")
	}
	if err := rejectCgroupMountRoot(root); err != nil {
		return err
	}
	if _, err := os.Stat(egressObjectPath); err != nil {
		return fmt.Errorf("egressguard: BPF object unavailable: %w", err)
	}
	return nil
}

func cleanDedicatedRoot(root string) (string, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || strings.ContainsAny(root, "\x00\r\n") {
		return "", errors.New("egressguard: dedicated_cgroup_root must be an explicit absolute clean path")
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("egressguard: resolve dedicated cgroup root: %w", err)
	}
	if real != root {
		return "", errors.New("egressguard: dedicated cgroup root must not contain symlinks")
	}
	return root, nil
}

func (e *ebpfBackend) Push(cgroupID uint64, endpoint Endpoint, ttl time.Duration) error {
	if e.mode != ModeEnforce {
		return nil
	}
	if cgroupID == 0 {
		return errors.New("egressguard: nonzero cgroup ID required")
	}
	if err := endpoint.Validate(); err != nil {
		return err
	}
	if ttl <= 0 {
		return errors.New("egressguard: deny TTL must be positive")
	}
	if ttl > 24*time.Hour {
		return errors.New("egressguard: deny TTL exceeds one day")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return err
	}
	key, err := encodeEndpointKey(cgroupID, endpoint)
	if err != nil {
		return err
	}
	now, err := monotonicNanos()
	if err != nil {
		return err
	}
	if err := e.pruneExpiredLocked(now); err != nil {
		return err
	}
	if _, exists := e.entryExpiry[key]; !exists && len(e.entryExpiry) >= egressMapLimit {
		return errors.New("egressguard: deny map capacity exhausted after expired-entry cleanup")
	}
	if err := e.ensureAttachedLocked(cgroupID); err != nil {
		return err
	}
	expires := uint64(now + uint64(ttl))
	if err := e.denies.Put(key, expires); err != nil {
		return fmt.Errorf("egressguard: install scoped deny: %w", err)
	}
	e.entryExpiry[key] = expires
	return nil
}

func (e *ebpfBackend) Remove(cgroupID uint64, endpoint Endpoint) error {
	if e.mode != ModeEnforce {
		return nil
	}
	if cgroupID == 0 {
		return errors.New("egressguard: nonzero cgroup ID required")
	}
	if err := endpoint.Validate(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return err
	}
	key, err := encodeEndpointKey(cgroupID, endpoint)
	if err != nil {
		return err
	}
	if err := e.denies.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	delete(e.entryExpiry, key)
	e.detachIfUnusedLocked(cgroupID)
	return nil
}

func (e *ebpfBackend) ensureLoadedLocked() error {
	if e.denies != nil {
		return nil
	}
	if _, err := cleanDedicatedRoot(e.root); err != nil {
		return err
	}
	spec, err := ebpf.LoadCollectionSpec(egressObjectPath)
	if err != nil {
		return fmt.Errorf("egressguard: read BPF object: %w", err)
	}
	ms := spec.Maps[egressMapName]
	if ms == nil || ms.MaxEntries != egressMapLimit || ms.KeySize != 48 || ms.ValueSize != 8 {
		return errors.New("egressguard: BPF object has unexpected bounded map layout")
	}
	if spec.Programs[egressProg4Name] == nil || spec.Programs[egressProg6Name] == nil || spec.Programs[egressSend4Name] == nil || spec.Programs[egressSend6Name] == nil {
		return errors.New("egressguard: BPF object lacks connect4/connect6/sendmsg4/sendmsg6 programs")
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("egressguard: load BPF collection: %w", err)
	}
	m := coll.Maps[egressMapName]
	if m == nil {
		coll.Close()
		return errors.New("egressguard: deny map missing after load")
	}
	e.collection, e.denies = coll, m
	return nil
}

func (e *ebpfBackend) ensureAttachedLocked(cgroupID uint64) error {
	if len(e.links[cgroupID]) == 4 {
		return nil
	}
	root, err := cleanDedicatedRoot(e.root)
	if err != nil {
		return err
	}
	fd, path, err := openUniqueCgroup(root, cgroupID)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	items := []struct {
		name string
		typ  ebpf.AttachType
	}{
		{egressProg4Name, ebpf.AttachCGroupInet4Connect},
		{egressProg6Name, ebpf.AttachCGroupInet6Connect},
		{egressSend4Name, ebpf.AttachCGroupUDP4Sendmsg},
		{egressSend6Name, ebpf.AttachCGroupUDP6Sendmsg},
	}
	// Query every effective hook before attaching any program. A failure or
	// existing attachment aborts without touching the cgroup.
	for _, item := range items {
		q, err := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: item.typ, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if err != nil {
			return fmt.Errorf("egressguard: cannot prove %s hook is unoccupied for %s: %w", item.name, path, err)
		}
		if len(q.Programs) != 0 {
			return fmt.Errorf("egressguard: refusing to attach to cgroup with existing or inherited %s hook: %s", item.name, path)
		}
	}
	var attached []link.Link
	for _, item := range items {
		prog := e.collection.Programs[item.name]
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: fd, Program: prog, Attach: item.typ})
		if err != nil {
			closeLinks(attached)
			return fmt.Errorf("egressguard: attach %s to dedicated cgroup: %w", item.name, err)
		}
		attached = append(attached, l)
		after, qerr := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: item.typ, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if qerr != nil || len(after.Programs) != 1 {
			closeLinks(attached)
			return fmt.Errorf("egressguard: %s hook ownership changed during attach for %s", item.name, path)
		}
		want, ierr := prog.Info()
		if ierr != nil {
			closeLinks(attached)
			return fmt.Errorf("egressguard: inspect attached program: %w", ierr)
		}
		wantID, ok := want.ID()
		if !ok || after.Programs[0].ID != wantID {
			closeLinks(attached)
			return fmt.Errorf("egressguard: %s hook ownership is ambiguous after attach for %s", item.name, path)
		}
	}
	e.links[cgroupID] = attached
	if len(e.links) > egressMapLimit/8 {
		closeLinks(attached)
		delete(e.links, cgroupID)
		return errors.New("egressguard: attached-cgroup capacity exceeded")
	}
	return nil
}

func closeLinks(ls []link.Link) {
	for _, l := range ls {
		_ = l.Close()
	}
}

func (e *ebpfBackend) pruneExpiredLocked(now uint64) error {
	for key, expiry := range e.entryExpiry {
		if expiry > now {
			continue
		}
		if err := e.denies.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: prune expired deny entry: %w", err)
		}
		delete(e.entryExpiry, key)
	}
	for cgroup := range e.links {
		e.detachIfUnusedLocked(cgroup)
	}
	return nil
}

func (e *ebpfBackend) detachIfUnusedLocked(cgroup uint64) {
	for key := range e.entryExpiry {
		if binary.LittleEndian.Uint64(key[:8]) == cgroup {
			return
		}
	}
	for _, l := range e.links[cgroup] {
		_ = l.Close()
	}
	delete(e.links, cgroup)
}

// Close detaches links and releases maps/programs owned by this backend.
func (e *ebpfBackend) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var first error
	for id, ls := range e.links {
		for _, l := range ls {
			if err := l.Close(); err != nil && first == nil {
				first = err
			}
		}
		delete(e.links, id)
	}
	clear(e.entryExpiry)
	if e.collection != nil {
		e.collection.Close()
		e.collection = nil
		e.denies = nil
	}
	return first
}

func encodeEndpointKey(cgroup uint64, ep Endpoint) ([48]byte, error) {
	var key [48]byte
	if err := ep.Validate(); err != nil {
		return key, err
	}
	binary.LittleEndian.PutUint64(key[0:8], cgroup)
	addr := ep.IP.Unmap()
	if addr.Is4() {
		binary.LittleEndian.PutUint32(key[8:12], uint32(unix.AF_INET))
	} else if addr.Is6() {
		binary.LittleEndian.PutUint32(key[8:12], uint32(unix.AF_INET6))
	} else {
		return key, errors.New("egressguard: unsupported IP address family")
	}
	binary.LittleEndian.PutUint32(key[12:16], uint32(ep.Protocol))
	p := []byte{byte(ep.Port >> 8), byte(ep.Port)}
	copy(key[16:18], p) // sock_addr.user_port is stored in network byte order
	if addr.Is4() {
		a := addr.As4()
		copy(key[24:28], a[:])
	} else {
		a := addr.As16()
		copy(key[24:40], a[:])
	}
	return key, nil
}

func monotonicNanos() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*uint64(time.Second) + uint64(ts.Nsec), nil
}

// openUniqueCgroup resolves the kernel cgroup ID to exactly one directory below
// the configured root. WalkDir does not follow symlinks; openat then rechecks
// each path component with O_NOFOLLOW to reduce path substitution races.
func openUniqueCgroup(root string, id uint64) (int, string, error) {
	matches := 0
	visited := 0
	const maxDepth = 64
	var relFound string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		visited++
		if visited > 65536 {
			return errors.New("egressguard: dedicated cgroup subtree exceeds scan limit")
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if strings.Count(rel, string(filepath.Separator)) >= maxDepth {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("egressguard: cgroup stat identity unavailable")
		}
		if uint64(st.Ino) == id {
			matches++
			relFound, err = filepath.Rel(root, path)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return -1, "", fmt.Errorf("egressguard: scan dedicated cgroup subtree: %w", err)
	}
	if matches != 1 {
		return -1, "", fmt.Errorf("egressguard: cgroup ID resolves to %d directories beneath dedicated root", matches)
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, "", err
	}
	fd := rootFD
	if relFound != "." {
		for _, component := range strings.Split(relFound, string(filepath.Separator)) {
			next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if fd != rootFD {
				_ = unix.Close(fd)
			}
			if openErr != nil {
				_ = unix.Close(rootFD)
				return -1, "", openErr
			}
			fd = next
		}
	}
	if fd == rootFD {
		fd, err = unix.Dup(rootFD)
		_ = unix.Close(rootFD)
		if err != nil {
			return -1, "", err
		}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || uint64(st.Ino) != id {
		_ = unix.Close(fd)
		return -1, "", errors.New("egressguard: cgroup identity changed during resolution")
	}
	return fd, filepath.Join(root, relFound), nil
}

func rejectCgroupMountRoot(root string) error {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("egressguard: read mountinfo: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.Split(line, " - ")
		if len(parts) != 2 {
			continue
		}
		post, pre := strings.Fields(parts[1]), strings.Fields(parts[0])
		if len(post) < 1 || len(pre) < 5 || post[0] != "cgroup2" {
			continue
		}
		mountpoint := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\134", "\\").Replace(pre[4])
		if filepath.Clean(mountpoint) == root {
			return errors.New("egressguard: dedicated cgroup root cannot be the cgroup2 mount root")
		}
	}
	return nil
}
