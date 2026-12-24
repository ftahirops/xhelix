//go:build linux

package egressguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const (
	bpfFSMagic = 0xcafe4a11
	bpffsRoot  = "/sys/fs/bpf"
)

func checkBPFFSMount() error {
	var fs unix.Statfs_t
	if err := unix.Statfs(bpffsRoot, &fs); err != nil {
		return fmt.Errorf("egressguard: inspect bpffs: %w", err)
	}
	if uint64(fs.Type) != bpfFSMagic {
		return errors.New("egressguard: bpffs is not mounted; enforce mode refuses volatile hook custody")
	}
	return nil
}

func checkCustodyLockDirectory() error {
	lockDir, err := os.Lstat("/run/xhelix-runtime")
	if err != nil {
		return fmt.Errorf("egressguard: inspect custody lock directory: %w", err)
	}
	lockDirStat, ok := lockDir.Sys().(*syscall.Stat_t)
	if !ok || !lockDir.IsDir() || lockDir.Mode()&os.ModeSymlink != 0 || lockDirStat.Uid != 0 || lockDir.Mode().Perm()&0022 != 0 {
		return errors.New("egressguard: custody lock directory is not a trusted root-owned directory")
	}
	return nil
}

func validPinnedDenyExpiry(now, expiry uint64) bool {
	return expiry != 0 && expiry <= now+uint64(24*time.Hour)
}

// ensurePinRootLocked establishes same-boot kernel-object custody. The BPF
// filesystem is volatile across reboot; boot scoping prevents stale cgroup
// inode numbers from being mistaken for current workload policy.
func (e *ebpfBackend) ensurePinRootLocked() error {
	if e.pinRoot != "" {
		return nil
	}
	if err := checkBPFFSMount(); err != nil {
		return err
	}
	bootRaw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fmt.Errorf("egressguard: read kernel boot ID: %w", err)
	}
	bootID := strings.TrimSpace(string(bootRaw))
	if len(bootID) != 36 {
		return errors.New("egressguard: malformed kernel boot ID")
	}
	for _, c := range bootID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return errors.New("egressguard: malformed kernel boot ID")
		}
	}
	root := filepath.Join(bpffsRoot, "xhelix", "egressguard", bootID)
	for _, dir := range []string{filepath.Join(bpffsRoot, "xhelix"), filepath.Join(bpffsRoot, "xhelix", "egressguard"), root, filepath.Join(root, "maps"), filepath.Join(root, "links")} {
		if err := securePinDirectory(dir); err != nil {
			return err
		}
	}
	if err := checkCustodyLockDirectory(); err != nil {
		return err
	}
	lockFD, err := unix.Open("/run/xhelix-runtime/egressguard.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("egressguard: open custody lock: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(lockFD, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0077 != 0 {
		_ = unix.Close(lockFD)
		return errors.New("egressguard: custody lock is not a private root-owned regular file")
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(lockFD)
		return fmt.Errorf("egressguard: another daemon owns egress custody: %w", err)
	}
	e.pinLock = os.NewFile(uintptr(lockFD), "egressguard.lock")
	e.pinRoot = root
	return nil
}

func securePinDirectory(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("egressguard: create private bpffs directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || st.Uid != 0 || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("egressguard: bpffs custody directory is not a private root-owned directory: %s", path)
	}
	return nil
}

func (e *ebpfBackend) pinCgroupLinksLocked(cgroupID uint64) error {
	if len(e.links[cgroupID]) != len(egressHooks) {
		return errors.New("cannot pin incomplete hook set")
	}
	if err := e.ensurePinRootLocked(); err != nil {
		return err
	}
	dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(cgroupID, 10))
	if err := securePinDirectory(dir); err != nil {
		return err
	}
	for i, hook := range egressHooks {
		path := filepath.Join(dir, hook.name)
		if _, err := os.Lstat(path); err == nil {
			pinned, loadErr := link.LoadPinnedLink(path, nil)
			if loadErr != nil {
				return fmt.Errorf("unexpected existing link pin %s: %w", path, loadErr)
			}
			want, wantErr := e.links[cgroupID][i].Info()
			got, gotErr := pinned.Info()
			_ = pinned.Close()
			if wantErr != nil || gotErr != nil || want.Program == 0 || got.Program != want.Program {
				return fmt.Errorf("existing link pin %s has a different owner", path)
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := e.links[cgroupID][i].Pin(path); err != nil {
			return fmt.Errorf("pin %s: %w", hook.name, err)
		}
	}
	return nil
}

func (e *ebpfBackend) unpinCgroupLinksLocked(cgroupID uint64) error {
	if len(e.links[cgroupID]) != len(egressHooks) {
		return errors.New("cannot unpin incomplete hook set")
	}
	var first error
	dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(cgroupID, 10))
	for i, owned := range e.links[cgroupID] {
		path := filepath.Join(dir, egressHooks[i].name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if err := owned.Unpin(); err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		return first
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove empty cgroup link-pin directory: %w", err)
	}
	return nil
}

// loadPinnedPolicyStateLocked reconstructs map/link ownership before any
// enforcement operation can proceed. Unknown or incomplete pins are never
// deleted automatically because they may still be enforcing a policy.
func (e *ebpfBackend) loadPinnedPolicyStateLocked() error {
	ids := make(map[uint64]struct{})
	policyRows := make(map[uint64]egressPolicyState)
	policyIter := e.policies.Iterate()
	var cgroupID uint64
	var state egressPolicyState
	for policyIter.Next(&cgroupID, &state) {
		if cgroupID == 0 || state.Generation == 0 || state.Pad != 0 || state.State != egressPolicyClosed && state.State != egressPolicyActive {
			return errors.New("egressguard: malformed pinned policy state; preserving pins and refusing admission")
		}
		ids[cgroupID] = struct{}{}
		policyRows[cgroupID] = state
	}
	if err := policyIter.Err(); err != nil {
		return fmt.Errorf("egressguard: iterate pinned policy map: %w", err)
	}
	if len(policyRows) > egressPolicyLimit {
		return errors.New("egressguard: pinned policy count exceeds supported bound")
	}
	denyIter := e.denies.Iterate()
	var denyKey [48]byte
	var expiry uint64
	now, err := monotonicNanos()
	if err != nil {
		return fmt.Errorf("egressguard: read monotonic clock for pinned deny reconciliation: %w", err)
	}
	for denyIter.Next(&denyKey, &expiry) {
		id := binary.LittleEndian.Uint64(denyKey[:8])
		if id == 0 || !validPinnedDenyExpiry(now, expiry) || !validEncodedEndpointKey(denyKey) {
			return errors.New("egressguard: malformed pinned deny tuple; preserving pins and refusing admission")
		}
		e.entryExpiry[denyKey] = expiry
		ids[id] = struct{}{}
	}
	if err := denyIter.Err(); err != nil {
		return fmt.Errorf("egressguard: iterate pinned deny map: %w", err)
	}
	if len(e.entryExpiry) > egressMapLimit || len(ids) > egressMapLimit/8 {
		return errors.New("egressguard: pinned egress state exceeds supported cgroup or tuple bounds")
	}
	allowIter := e.allows.Iterate()
	var key [48]byte
	var allow egressAllowValue
	var staleAllows [][48]byte
	for allowIter.Next(&key, &allow) {
		id := binary.LittleEndian.Uint64(key[:8])
		state, exists := policyRows[id]
		if !exists || allow.Generation == 0 || !validEncodedEndpointKey(baseAllowKey(key)) || !allowKeyGenerationMatches(key, allow.Generation) {
			return errors.New("egressguard: orphaned or malformed pinned allow tuple (or an allow map from an older egressguard ABI); preserving state and refusing admission")
		}
		if allow.Generation != state.Generation {
			// Under an ACTIVE policy a tuple of another generation is the debris of
			// a replacement that crashed (staged, never switched) or whose cleanup
			// failed (superseded). The kernel never reads it. A CLOSED policy has no
			// such excuse: an interrupted install must stay exactly as it was.
			if state.State != egressPolicyActive {
				return errors.New("egressguard: orphaned or mismatched pinned allow tuple; preserving state and refusing admission")
			}
			staleAllows = append(staleAllows, key)
			continue
		}
		e.allowKeys[key] = allow.Generation
	}
	if err := allowIter.Err(); err != nil {
		return fmt.Errorf("egressguard: iterate pinned allow map: %w", err)
	}
	for _, stale := range staleAllows {
		if err := e.allows.Delete(stale); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: prune unreachable allow generation: %w", err)
		}
		slog.Warn("egressguard: pruned an unreachable allow tuple of a superseded or uncommitted generation", "cgroup_id", binary.LittleEndian.Uint64(stale[:8]))
	}
	if err := e.loadPinnedInboundLocked(ids); err != nil {
		return err
	}
	for id, state := range policyRows {
		e.policyState[id] = state
		count, err := e.countAllowEntriesLocked(id, state.Generation)
		if err != nil {
			return err
		}
		if count > egressPerPolicyLimit {
			return errors.New("egressguard: pinned policy allowlist exceeds per-workload bound")
		}
		if state.State == egressPolicyClosed && count != 0 {
			// Staged tuples from an interrupted activation remain closed.
		}
	}
	var vanished []uint64
	for id := range ids {
		fd, _, err := openUniqueCgroup(e.root, id)
		if errors.Is(err, errCgroupGone) {
			vanished = append(vanished, id)
			continue
		}
		if err != nil {
			return fmt.Errorf("egressguard: pinned cgroup %d cannot be reconciled: %w", id, err)
		}
		_ = unix.Close(fd)
		linksForGroup, err := e.loadPinnedCgroupLinksLocked(id)
		if err != nil {
			return err
		}
		e.links[id] = linksForGroup
		if err := e.loadPinnedInboundLinksLocked(id); err != nil {
			return err
		}
	}
	// Custody of a cgroup that no longer exists. Before this was handled, one
	// deleted caged slice made Reconcile fail on every start, and the daemon
	// (which refuses readiness when custody cannot be reconciled) crash-looped
	// until the host rebooted.
	if len(vanished) > 0 {
		if err := requireCgroup2(e.root); err != nil {
			return err
		}
	}
	for _, id := range vanished {
		// Prove the cgroup is gone EVERYWHERE before deleting the pins and
		// rows of what may be a live cage (misconfigured dedicated root).
		if err := vanishedForSure(systemCgroupRoot, id); err != nil {
			return err
		}
		if err := e.pruneVanishedCgroupLocked(id); err != nil {
			return fmt.Errorf("egressguard: prune custody of vanished cgroup %d: %w", id, err)
		}
		delete(ids, id)
		slog.Warn("egressguard: pruned custody of a cgroup that no longer exists", "cgroup_id", id)
	}
	linksDir := filepath.Join(e.pinRoot, "links")
	entries, err := os.ReadDir(linksDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			return errors.New("egressguard: unexpected file in link custody directory")
		}
		id, err := strconv.ParseUint(entry.Name(), 10, 64)
		if err != nil {
			return errors.New("egressguard: unexpected name in link custody directory")
		}
		if _, exists := ids[id]; !exists {
			return fmt.Errorf("egressguard: orphaned pinned links for cgroup %d; preserving and refusing admission", id)
		}
	}
	return nil
}

// pruneVanishedCgroupLocked removes every kernel row and pin held for a cgroup
// that does not exist: its policy row, allow and deny tuples, and its pinned
// hook links. Only entries of the exact shape the backend itself creates are
// removed; anything else under the link-pin directory is an error and nothing
// further is touched.
func (e *ebpfBackend) pruneVanishedCgroupLocked(id uint64) error {
	dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(id, 10))
	var pins []string
	if entries, err := os.ReadDir(dir); err == nil {
		known := map[string]bool{}
		for _, hook := range egressHooks {
			known[hook.name] = true
		}
		for _, hook := range inboundHooks {
			known[hook.name] = true
		}
		for _, entry := range entries {
			if entry.IsDir() || !known[entry.Name()] {
				return fmt.Errorf("unexpected entry %q in the link pins of a vanished cgroup", entry.Name())
			}
			pins = append(pins, filepath.Join(dir, entry.Name()))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := e.pruneVanishedInboundLocked(id); err != nil {
		return err
	}
	if err := e.policies.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete policy row: %w", err)
	}
	for key := range e.allowKeys {
		if binary.LittleEndian.Uint64(key[:8]) != id {
			continue
		}
		if err := e.allows.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete allow tuple: %w", err)
		}
		delete(e.allowKeys, key)
	}
	for key := range e.entryExpiry {
		if binary.LittleEndian.Uint64(key[:8]) != id {
			continue
		}
		if err := e.denies.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete deny tuple: %w", err)
		}
		delete(e.entryExpiry, key)
	}
	delete(e.policyState, id)
	delete(e.links, id)
	for _, pin := range pins {
		if err := os.Remove(pin); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove link pin: %w", err)
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove link-pin directory: %w", err)
	}
	return nil
}

func validEncodedEndpointKey(key [48]byte) bool {
	if binary.LittleEndian.Uint64(key[:8]) == 0 {
		return false
	}
	family := binary.LittleEndian.Uint32(key[8:12])
	protocol := binary.LittleEndian.Uint32(key[12:16])
	port := binary.BigEndian.Uint16(key[16:18])
	for _, b := range key[18:24] {
		if b != 0 {
			return false
		}
	}
	for _, b := range key[44:48] {
		if b != 0 {
			return false
		}
	}
	if protocol != 6 && protocol != 17 || port == 0 {
		return false
	}
	var addr netip.Addr
	switch family {
	case unix.AF_INET:
		for _, b := range key[28:44] {
			if b != 0 {
				return false
			}
		}
		var raw [4]byte
		copy(raw[:], key[24:28])
		addr = netip.AddrFrom4(raw)
	case unix.AF_INET6:
		var raw [16]byte
		copy(raw[:], key[28:44])
		addr = netip.AddrFrom16(raw)
	default:
		return false
	}
	return (Endpoint{IP: addr, Protocol: uint8(protocol), Port: port}).Validate() == nil
}

func (e *ebpfBackend) loadPinnedCgroupLinksLocked(cgroupID uint64) ([]link.Link, error) {
	dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(cgroupID, 10))
	if err := secureExistingPinDirectory(dir); err != nil {
		return nil, fmt.Errorf("egressguard: active policy link pins unavailable: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	baseEntries := 0
	for _, entry := range entries {
		if !isBindPinName(entry.Name()) {
			baseEntries++
		}
	}
	if baseEntries != len(egressHooks) {
		return nil, errors.New("egressguard: incomplete pinned hook set; preserving pins and refusing admission")
	}
	loaded := make([]link.Link, 0, len(egressHooks))
	cleanup := func() {
		for _, owned := range loaded {
			_ = owned.Close()
		}
	}
	for _, hook := range egressHooks {
		path := filepath.Join(dir, hook.name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			cleanup()
			return nil, fmt.Errorf("egressguard: expected pinned hook %s unavailable", hook.name)
		}
		owned, err := link.LoadPinnedLink(path, nil)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("egressguard: reopen pinned hook %s: %w", hook.name, err)
		}
		loaded = append(loaded, owned)
	}
	fd, _, err := openUniqueCgroup(e.root, cgroupID)
	if err != nil {
		cleanup()
		return nil, err
	}
	defer unix.Close(fd)
	var want [HookCount]uint32
	for i, owned := range loaded {
		info, err := owned.Info()
		if err != nil || info.Program == 0 {
			cleanup()
			return nil, fmt.Errorf("egressguard: pinned hook metadata unavailable")
		}
		want[i] = uint32(info.Program)
	}
	var observed [HookCount]uint32
	for i, hook := range egressHooks {
		query, err := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if err != nil || len(query.Programs) != 1 || uint32(query.Programs[0].ID) != want[i] {
			cleanup()
			return nil, fmt.Errorf("egressguard: effective %s hook does not match pinned owner", hook.name)
		}
		observed[i] = uint32(query.Programs[0].ID)
	}
	if want != observed {
		cleanup()
		return nil, errors.New("egressguard: pinned hook set failed ownership reconciliation")
	}
	return loaded, nil
}

func secureExistingPinDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || st.Uid != 0 || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe pin directory %s", path)
	}
	return nil
}
