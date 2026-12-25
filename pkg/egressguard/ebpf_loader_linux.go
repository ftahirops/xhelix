//go:build linux

package egressguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const (
	egressObjectPath     = "/usr/lib/xhelix/xhelix-egressguard.o"
	egressMapName        = "xh_egress_denies"
	egressPolicyName     = "xh_egress_policies"
	egressAllowName      = "xh_egress_allows"
	egressProg4Name      = "xh_egress_connect4"
	egressProg6Name      = "xh_egress_connect6"
	egressSend4Name      = "xh_egress_sendmsg4"
	egressSend6Name      = "xh_egress_sendmsg6"
	egressSKBName        = "xh_egress_skb"
	egressSockOpsName    = "xh_egress_sockops"
	egressInboundName    = "xh_egress_inbound"
	bindPoliciesName     = "xh_bind_policies"
	bindPortsName        = "xh_bind_ports"
	bindProg4Name        = "xh_egress_bind4"
	bindProg6Name        = "xh_egress_bind6"
	bindPolicyLimit      = 4096
	bindPortLimit        = 16384
	egressMapLimit       = 32768
	egressPolicyLimit    = 4096
	egressAllowLimit     = 32768
	egressPerPolicyLimit = 2048
	egressPolicyClosed   = uint32(1)
	egressPolicyActive   = uint32(2)
	cgroup2Magic         = 0x63677270
)

type egressPolicyState struct {
	Generation uint64
	State      uint32
	Pad        uint32
}

type egressAllowValue struct {
	Generation uint64
}

type ebpfBackend struct {
	mode Mode
	root string

	mu          sync.Mutex
	collection  *ebpf.Collection
	denies      *ebpf.Map
	policies    *ebpf.Map
	allows      *ebpf.Map
	bindPols    *ebpf.Map // inbound (bind) policy rows, see inbound_linux.go
	bindPorts   *ebpf.Map
	peerRules   *ebpf.Map // inbound TCP peer rules (xh_peer_rules)
	inLinks     map[uint64][]link.Link
	inState     map[uint64]egressPolicyState
	links       map[uint64][]link.Link
	entryExpiry map[[48]byte]uint64
	allowKeys   map[[48]byte]uint64
	policyState map[uint64]egressPolicyState
	pinRoot     string
	pinLock     *os.File
}

type egressHookSpec struct {
	name   string
	attach ebpf.AttachType
}

// The sockops hook marks passively established TCP sockets so caged servers
// can answer inbound clients; it must be owned with the same exclusivity as
// the enforcement hooks or a foreign sockops program could be displaced.
var egressHooks = [HookCount]egressHookSpec{
	{name: egressProg4Name, attach: ebpf.AttachCGroupInet4Connect},
	{name: egressProg6Name, attach: ebpf.AttachCGroupInet6Connect},
	{name: egressSend4Name, attach: ebpf.AttachCGroupUDP4Sendmsg},
	{name: egressSend6Name, attach: ebpf.AttachCGroupUDP6Sendmsg},
	{name: egressSKBName, attach: ebpf.AttachCGroupInetEgress},
	{name: egressSockOpsName, attach: ebpf.AttachCGroupSockOps},
}

func newEBPFBackend(mode Mode) *ebpfBackend { return newEBPFBackendForRoot(mode, "") }
func newEBPFBackendForRoot(mode Mode, dedicatedRoot string) *ebpfBackend {
	return &ebpfBackend{mode: mode, root: dedicatedRoot, links: make(map[uint64][]link.Link), inLinks: make(map[uint64][]link.Link), inState: make(map[uint64]egressPolicyState), entryExpiry: make(map[[48]byte]uint64), allowKeys: make(map[[48]byte]uint64), policyState: make(map[uint64]egressPolicyState)}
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
	if err := checkBPFFSMount(); err != nil {
		return err
	}
	if err := checkCustodyLockDirectory(); err != nil {
		return err
	}
	if _, err := os.Stat(egressObjectPath); err != nil {
		return fmt.Errorf("egressguard: BPF object unavailable: %w", err)
	}
	return nil
}

// Reconcile opens pinned maps and links and proves their ownership before an
// enforcing daemon can publish readiness.
func (e *ebpfBackend) Reconcile() error {
	if e.mode != ModeEnforce {
		return ErrEnforcementBackendUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return err
	}
	now, err := monotonicNanos()
	if err != nil {
		return err
	}
	return e.pruneExpiredLocked(now)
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
	if err := e.pinCgroupLinksLocked(cgroupID); err != nil {
		return fmt.Errorf("egressguard: persist scoped deny hook custody: %w", err)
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

// InstallDefaultDenyPolicy arms an exact tuple allowlist before a workload is
// exposed in the target cgroup. The cgroup must be empty and reserved by the
// caller. A CLOSED policy row is published before hooks are attached; allow
// tuples are populated and checked before one map update activates the
// generation. Any failure after the CLOSED row is installed leaves the
// policy closed and returns an error.
func (e *ebpfBackend) InstallDefaultDenyPolicy(cgroupID uint64, allowed []Endpoint) (DefaultDenyPolicyReceipt, error) {
	var receipt DefaultDenyPolicyReceipt
	if e.mode != ModeEnforce {
		return receipt, ErrEnforcementBackendUnavailable
	}
	if cgroupID == 0 || len(allowed) > egressPerPolicyLimit {
		return receipt, errors.New("egressguard: invalid cgroup or oversized default-deny allowlist")
	}
	keys := make([][48]byte, 0, len(allowed))
	seen := make(map[[48]byte]struct{}, len(allowed))
	for _, endpoint := range allowed {
		key, err := encodeEndpointKey(cgroupID, endpoint)
		if err != nil {
			return receipt, err
		}
		if _, ok := seen[key]; ok {
			return receipt, errors.New("egressguard: duplicate endpoint in default-deny allowlist")
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return string(keys[i][:]) < string(keys[j][:]) })
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return receipt, err
	}
	fd, _, err := openUniqueCgroup(e.root, cgroupID)
	if err != nil {
		return receipt, err
	}
	if err := requireEmptyCgroup(fd); err != nil {
		unix.Close(fd)
		return receipt, err
	}
	defer unix.Close(fd)
	if len(e.policyState) >= egressPolicyLimit {
		if _, alreadyTracked := e.policyState[cgroupID]; !alreadyTracked {
			return receipt, errors.New("egressguard: default-deny policy capacity exhausted")
		}
	}
	var current egressPolicyState
	var existing bool
	if err := e.policies.Lookup(cgroupID, &current); err == nil {
		if current.Pad != 0 || current.Generation == 0 || current.State != egressPolicyClosed && current.State != egressPolicyActive {
			return receipt, errors.New("egressguard: existing default-deny policy is malformed")
		}
		if current.State == egressPolicyActive {
			return e.verifyExistingDefaultDenyLocked(cgroupID, current, keys)
		}
		existing = true
	} else if !errors.Is(err, ebpf.ErrKeyNotExist) {
		return receipt, fmt.Errorf("egressguard: inspect existing policy: %w", err)
	}
	gen := current.Generation
	closed := current
	if !existing {
		gen, err = monotonicNanos()
		if err != nil {
			return receipt, err
		}
		if gen == 0 {
			gen = 1
		}
		closed = egressPolicyState{Generation: gen, State: egressPolicyClosed}
	}
	missingKeys := 0
	for _, key := range keys {
		if _, found := e.allowKeys[allowKeyFor(key, gen)]; !found {
			missingKeys++
		}
	}
	if existing {
		count, countErr := e.countAllowEntriesLocked(cgroupID, current.Generation)
		if countErr != nil || count > len(keys) {
			return receipt, errors.New("egressguard: closed policy has unexpected staged tuples")
		}
		for key, generation := range e.allowKeys {
			if binary.LittleEndian.Uint64(key[:8]) != cgroupID {
				continue
			}
			if generation != current.Generation {
				return receipt, errors.New("egressguard: closed policy contains a different generation")
			}
			if _, requested := seen[baseAllowKey(key)]; !requested {
				return receipt, errors.New("egressguard: closed policy contains an unexpected staged tuple")
			}
		}
	}
	if len(e.allowKeys)+missingKeys > egressAllowLimit {
		return receipt, errors.New("egressguard: default-deny allow map capacity exhausted")
	}
	if err := e.policies.Put(cgroupID, closed); err != nil {
		return receipt, fmt.Errorf("egressguard: install closed policy state: %w", err)
	}
	e.policyState[cgroupID] = closed
	if err := e.ensureAttachedLocked(cgroupID); err != nil {
		return receipt, err
	}
	if err := e.pinCgroupLinksLocked(cgroupID); err != nil {
		return receipt, fmt.Errorf("egressguard: persist default-deny hook custody: %w", err)
	}
	inserted := make([][48]byte, 0, len(keys))
	rollback := func(cause error) (DefaultDenyPolicyReceipt, error) {
		if err := e.policies.Put(cgroupID, closed); err != nil {
			return DefaultDenyPolicyReceipt{}, fmt.Errorf("%w; failed to restore CLOSED policy state: %v", cause, err)
		}
		e.policyState[cgroupID] = closed
		var cleanupErr error
		for _, key := range inserted {
			if err := e.allows.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && cleanupErr == nil {
				cleanupErr = err
			}
			delete(e.allowKeys, key)
		}
		if cleanupErr != nil {
			return DefaultDenyPolicyReceipt{}, fmt.Errorf("%w; stale generation allow cleanup failed while policy remains CLOSED: %v", cause, cleanupErr)
		}
		return DefaultDenyPolicyReceipt{}, cause
	}
	for _, base := range keys {
		key := allowKeyFor(base, gen)
		if generation, staged := e.allowKeys[key]; staged && generation == gen {
			var observed egressAllowValue
			if err := e.allows.Lookup(key, &observed); err != nil || observed.Generation != gen {
				if err == nil {
					err = errors.New("generation mismatch")
				}
				return rollback(fmt.Errorf("egressguard: verify recovered staged allow tuple: %w", err))
			}
			continue
		}
		value := egressAllowValue{Generation: gen}
		if err := e.allows.Put(key, value); err != nil {
			return rollback(fmt.Errorf("egressguard: stage allow tuple: %w", err))
		}
		inserted = append(inserted, key)
		e.allowKeys[key] = gen
		var observed egressAllowValue
		if err := e.allows.Lookup(key, &observed); err != nil || observed.Generation != gen {
			if err == nil {
				err = errors.New("generation mismatch")
			}
			return rollback(fmt.Errorf("egressguard: verify staged allow tuple: %w", err))
		}
	}
	active := egressPolicyState{Generation: gen, State: egressPolicyActive}
	if err := e.policies.Put(cgroupID, active); err != nil {
		return rollback(fmt.Errorf("egressguard: activate default-deny generation: %w", err))
	}
	e.policyState[cgroupID] = active
	var observedPolicy egressPolicyState
	if err := e.policies.Lookup(cgroupID, &observedPolicy); err != nil || observedPolicy != active {
		if err == nil {
			err = errors.New("active policy state mismatch")
		}
		return rollback(fmt.Errorf("egressguard: verify active default-deny policy: %w", err))
	}
	expected, err := e.expectedProgramIDsForCgroupLocked(cgroupID)
	if err != nil {
		return rollback(err)
	}
	observed, err := e.observeHookProgramIDsLocked(cgroupID)
	if err != nil {
		return rollback(err)
	}
	if !nonzeroProgramIDs(expected) || expected != observed {
		return rollback(errors.New("egressguard: default-deny hook readback mismatch"))
	}
	// Check each allow tuple one final time after activation. A failed readback
	// closes the policy generation before returning failure.
	for _, base := range keys {
		var value egressAllowValue
		if err := e.allows.Lookup(allowKeyFor(base, gen), &value); err != nil || value.Generation != gen {
			if err == nil {
				err = errors.New("generation mismatch")
			}
			return rollback(fmt.Errorf("egressguard: final allowlist readback: %w", err))
		}
	}
	receipt = DefaultDenyPolicyReceipt{CGroupID: cgroupID, Generation: gen, AllowedEntries: len(keys), AllowSetDigest: allowSetDigest(keys), PolicyActive: true, ExpectedProgramIDs: expected, ObservedProgramIDs: observed}
	if !receipt.Verified() {
		return rollback(errors.New("egressguard: default-deny policy receipt failed validation"))
	}
	return receipt, nil
}

func (e *ebpfBackend) verifyExistingDefaultDenyLocked(cgroupID uint64, state egressPolicyState, keys [][48]byte) (DefaultDenyPolicyReceipt, error) {
	var receipt DefaultDenyPolicyReceipt
	if len(e.links[cgroupID]) != len(egressHooks) {
		return receipt, errors.New("egressguard: existing policy lacks its complete owned hook set")
	}
	want := make(map[[48]byte]struct{}, len(keys))
	for _, key := range keys {
		want[key] = struct{}{}
		var value egressAllowValue
		if err := e.allows.Lookup(allowKeyFor(key, state.Generation), &value); err != nil || value.Generation != state.Generation {
			return receipt, errors.New("egressguard: existing policy differs from requested exact allow tuples")
		}
	}
	count, err := e.countActiveAllowLocked(cgroupID, state.Generation)
	if err != nil {
		return receipt, err
	}
	if count != len(want) {
		return receipt, errors.New("egressguard: existing policy contains additional or missing allow tuples")
	}
	expected, err := e.expectedProgramIDsForCgroupLocked(cgroupID)
	if err != nil {
		return receipt, err
	}
	observed, err := e.observeHookProgramIDsLocked(cgroupID)
	if err != nil {
		return receipt, err
	}
	if !nonzeroProgramIDs(expected) || expected != observed {
		return receipt, errors.New("egressguard: existing policy hook ownership failed readback")
	}
	receipt = DefaultDenyPolicyReceipt{CGroupID: cgroupID, Generation: state.Generation, AllowedEntries: len(want), AllowSetDigest: allowSetDigest(keys), PolicyActive: true, ExpectedProgramIDs: expected, ObservedProgramIDs: observed}
	if !receipt.Verified() {
		return DefaultDenyPolicyReceipt{}, errors.New("egressguard: existing policy receipt failed validation")
	}
	return receipt, nil
}

func requireEmptyCgroup(fd int) error {
	eventsFD, err := unix.Openat(fd, "cgroup.events", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("egressguard: read target cgroup state: %w", err)
	}
	file := os.NewFile(uintptr(eventsFD), "cgroup.events")
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4096))
	if err != nil {
		return fmt.Errorf("egressguard: read target cgroup state: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "populated" {
			continue
		}
		value, err := strconv.Atoi(fields[1])
		if err != nil || value != 0 {
			return errors.New("egressguard: default-deny policy requires an empty reserved cgroup subtree")
		}
		return nil
	}
	return errors.New("egressguard: cgroup.events did not report populated state")
}

// RemoveDefaultDenyPolicy requires the whole cgroup subtree to be empty. It
// first publishes CLOSED, removes generation-scoped allows, and only then
// removes policy state. Removing policy from a live workload would restore
// the legacy default-allow behavior and is therefore refused.
func (e *ebpfBackend) RemoveDefaultDenyPolicy(cgroupID uint64) error {
	return e.removeDefaultDenyPolicy(cgroupID, nil)
}

// RemoveDefaultDenyPolicyWithReceipt refuses to remove a different active
// kernel generation from the one bound to the caller's workload admission.
func (e *ebpfBackend) RemoveDefaultDenyPolicyWithReceipt(receipt WorkloadPolicyReceipt) error {
	if !receipt.Verified() {
		return errors.New("egressguard: valid workload policy receipt required for removal")
	}
	return e.removeDefaultDenyPolicy(receipt.CGroupID, &receipt)
}

// VerifyWorkloadPolicyReceipt independently checks current map state and
// effective hook ownership before an idempotent retry can be trusted.
func (e *ebpfBackend) VerifyWorkloadPolicyReceipt(receipt WorkloadPolicyReceipt) error {
	if !receipt.Verified() {
		return errors.New("egressguard: valid workload policy receipt required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.verifyWorkloadReceiptLocked(receipt)
}

func (e *ebpfBackend) verifyWorkloadReceiptLocked(receipt WorkloadPolicyReceipt) error {
	if err := e.verifyEgressReceiptLocked(receipt); err != nil {
		return err
	}
	return e.verifyInboundReceiptLocked(receipt.CGroupID, receipt.Inbound)
}

// verifyEgressReceiptLocked checks everything the receipt records except the
// inbound policy.
func (e *ebpfBackend) verifyEgressReceiptLocked(receipt WorkloadPolicyReceipt) error {
	if e.policies == nil || e.allows == nil || e.collection == nil || len(e.links[receipt.CGroupID]) != len(egressHooks) {
		return errors.New("egressguard: active owned policy maps and hooks unavailable")
	}
	var current egressPolicyState
	if err := e.policies.Lookup(receipt.CGroupID, &current); err != nil {
		return fmt.Errorf("egressguard: read active policy state: %w", err)
	}
	local, ok := e.policyState[receipt.CGroupID]
	if !ok || local != current || current.State != egressPolicyActive || current.Generation != receipt.Generation {
		return errors.New("egressguard: active policy generation differs from workload receipt")
	}
	count, digest, err := e.activeAllowSetLocked(receipt.CGroupID, receipt.Generation)
	if err != nil {
		return err
	}
	if count != receipt.AllowedEntries {
		return errors.New("egressguard: active allow tuple count differs from workload receipt")
	}
	if receipt.AllowSetDigest != "" && receipt.AllowSetDigest != digest {
		return errors.New("egressguard: active allow tuple set differs from workload receipt")
	}
	expected, err := e.expectedProgramIDsForCgroupLocked(receipt.CGroupID)
	if err != nil {
		return err
	}
	observed, err := e.observeHookProgramIDsLocked(receipt.CGroupID)
	if err != nil {
		return err
	}
	if expected != receipt.ExpectedProgramIDs || observed != receipt.ObservedProgramIDs || expected != observed {
		return errors.New("egressguard: active hook ownership differs from workload receipt")
	}
	return nil
}

func (e *ebpfBackend) removeDefaultDenyPolicy(cgroupID uint64, receipt *WorkloadPolicyReceipt) error {
	if cgroupID == 0 {
		return errors.New("egressguard: nonzero cgroup ID required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.policies == nil || e.allows == nil || e.collection == nil {
		return errors.New("egressguard: no owned default-deny policy maps")
	}
	fd, _, err := openUniqueCgroup(e.root, cgroupID)
	if err != nil {
		return err
	}
	if err := requireEmptyCgroup(fd); err != nil {
		unix.Close(fd)
		return err
	}
	defer unix.Close(fd)
	var current egressPolicyState
	if err := e.policies.Lookup(cgroupID, &current); err != nil {
		if receipt != nil && errors.Is(err, ebpf.ErrKeyNotExist) {
			count, countErr := e.countAllowEntriesLocked(cgroupID, 0)
			if countErr != nil {
				return countErr
			}
			if count != 0 {
				return errors.New("egressguard: policy row absent but generation allow tuples remain")
			}
			if _, stale := e.policyState[cgroupID]; stale {
				return errors.New("egressguard: kernel policy row absent but local active state remains")
			}
			observed, observedErr := e.observeHookProgramIDsLocked(cgroupID)
			if observedErr != nil {
				return observedErr
			}
			if hasDenyEntriesForCgroup(e.entryExpiry, cgroupID) {
				expected, expectedErr := e.expectedProgramIDsForCgroupLocked(cgroupID)
				if expectedErr != nil {
					return expectedErr
				}
				if expected != receipt.ExpectedProgramIDs || observed != receipt.ObservedProgramIDs || observed != expected {
					return errors.New("egressguard: retained deny hook differs from workload receipt")
				}
			} else if observed != [HookCount]uint32{} {
				return errors.New("egressguard: hooks remain after previously completed policy removal")
			}
			return nil
		}
		return fmt.Errorf("egressguard: read default-deny policy before removal: %w", err)
	}
	if receipt != nil {
		if current.State != egressPolicyActive || current.Generation != receipt.Generation {
			return errors.New("egressguard: active policy generation differs from workload receipt")
		}
		count, err := e.countActiveAllowLocked(cgroupID, receipt.Generation)
		if err != nil {
			return err
		}
		if count != receipt.AllowedEntries {
			return errors.New("egressguard: active allow tuple count differs from workload receipt")
		}
		expected, err := e.expectedProgramIDsForCgroupLocked(cgroupID)
		if err != nil {
			return err
		}
		observed, err := e.observeHookProgramIDsLocked(cgroupID)
		if err != nil {
			return err
		}
		if expected != receipt.ExpectedProgramIDs || observed != receipt.ObservedProgramIDs || expected != observed {
			return errors.New("egressguard: active hook ownership differs from workload receipt")
		}
	}
	closed := current
	closed.State = egressPolicyClosed
	if err := e.policies.Put(cgroupID, closed); err != nil {
		return fmt.Errorf("egressguard: close default-deny policy before removal: %w", err)
	}
	e.policyState[cgroupID] = closed
	for key := range e.allowKeys {
		if binary.LittleEndian.Uint64(key[:8]) != cgroupID {
			continue
		}
		if err := e.allows.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: remove default-deny allow tuple: %w", err)
		}
		delete(e.allowKeys, key)
	}
	// The inbound (bind) policy goes with the cage: closed, emptied, detached.
	if err := e.removeInboundLocked(cgroupID); err != nil {
		return err
	}
	if !hasDenyEntriesForCgroup(e.entryExpiry, cgroupID) {
		if err := e.unpinCgroupLinksLocked(cgroupID); err != nil {
			return fmt.Errorf("egressguard: withdraw persistent hook pins: %w", err)
		}
		for _, owned := range e.links[cgroupID] {
			if err := owned.Close(); err != nil {
				return fmt.Errorf("egressguard: detach closed default-deny hook: %w", err)
			}
		}
		delete(e.links, cgroupID)
		observed, err := e.observeHookProgramIDsLocked(cgroupID)
		if err != nil {
			return err
		}
		if observed != [HookCount]uint32{} {
			return errors.New("egressguard: hooks remain after closed policy removal")
		}
	}
	if err := e.policies.Delete(cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("egressguard: remove closed default-deny policy: %w", err)
	}
	delete(e.policyState, cgroupID)
	e.detachIfUnusedLocked(cgroupID)
	return nil
}

func (e *ebpfBackend) countAllowEntriesLocked(cgroupID, generation uint64) (int, error) {
	count := 0
	iterator := e.allows.Iterate()
	var key [48]byte
	var value egressAllowValue
	for iterator.Next(&key, &value) {
		if binary.LittleEndian.Uint64(key[:8]) != cgroupID {
			continue
		}
		if generation != 0 && value.Generation != generation {
			return 0, errors.New("egressguard: allow tuple generation differs from workload receipt")
		}
		count++
	}
	if err := iterator.Err(); err != nil {
		return 0, fmt.Errorf("egressguard: enumerate allow tuples: %w", err)
	}
	return count, nil
}

func hasDenyEntriesForCgroup(entries map[[48]byte]uint64, cgroupID uint64) bool {
	for key := range entries {
		if binary.LittleEndian.Uint64(key[:8]) == cgroupID {
			return true
		}
	}
	return false
}

// PushWithReadback reports the map/link write submission separately from an
// independent readback of the exact map value and effective hook program IDs.
func (e *ebpfBackend) PushWithReadback(cgroupID uint64, endpoint Endpoint, ttl time.Duration) (MutationReport, error) {
	var report MutationReport
	if e.mode != ModeEnforce {
		report.Readback.Status = ReadbackUnavailable
		return report, ErrEnforcementBackendUnavailable
	}
	if err := e.Push(cgroupID, endpoint, ttl); err != nil {
		return report, err
	}
	report.Submitted = true
	readback, err := e.VerifyInstalled(cgroupID, endpoint)
	report.Readback = readback
	if err != nil {
		return report, err
	}
	return report, nil
}

// RemoveWithReadback verifies the exact key is absent and confirms that this
// backend's effective cgroup hooks remain owned, or are detached when the last
// deny for that cgroup is removed.
func (e *ebpfBackend) RemoveWithReadback(cgroupID uint64, endpoint Endpoint) (MutationReport, error) {
	var report MutationReport
	if e.mode != ModeEnforce {
		report.Readback.Status = ReadbackUnavailable
		return report, ErrEnforcementBackendUnavailable
	}
	if err := e.Remove(cgroupID, endpoint); err != nil {
		return report, err
	}
	report.Submitted = true
	readback, err := e.VerifyRemoved(cgroupID, endpoint)
	report.Readback = readback
	if err != nil {
		return report, err
	}
	return report, nil
}

// VerifyInstalled independently reads the live map value and effective
// cgroup hook program IDs. A nil error requires every field to match.
func (e *ebpfBackend) VerifyInstalled(cgroupID uint64, endpoint Endpoint) (KernelReadback, error) {
	if cgroupID == 0 {
		return KernelReadback{Status: ReadbackFailed}, errors.New("egressguard: nonzero cgroup ID required")
	}
	if err := endpoint.Validate(); err != nil {
		return KernelReadback{Status: ReadbackFailed}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	key, err := encodeEndpointKey(cgroupID, endpoint)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed}, err
	}
	if e.denies == nil || e.collection == nil {
		return KernelReadback{Status: ReadbackFailed, Key: key}, errors.New("egressguard: no owned BPF collection available for readback")
	}
	expiry, ok := e.entryExpiry[key]
	if !ok {
		return KernelReadback{Status: ReadbackFailed, Key: key}, errors.New("egressguard: expected deny is not tracked by this backend")
	}
	entry, err := e.observeMapEntryLocked(key)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed, Key: key, ExpectedExpiryNS: expiry}, err
	}
	expected, err := e.expectedProgramIDsForCgroupLocked(cgroupID)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed, Key: key, ExpectedExpiryNS: expiry}, err
	}
	observed, err := e.observeHookProgramIDsLocked(cgroupID)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed, Key: key, ExpectedExpiryNS: expiry}, err
	}
	now, err := monotonicNanos()
	if err != nil {
		return KernelReadback{Status: ReadbackFailed, Key: key, ExpectedExpiryNS: expiry}, err
	}
	report := verifyInstalledReadback(key, expiry, now, entry, expected, observed)
	if !report.Verified() {
		return report, errors.New("egressguard: installed deny failed independent kernel readback")
	}
	return report, nil
}

// VerifyRemoved independently checks exact-key absence and the cgroup's
// effective hook set after removal.
func (e *ebpfBackend) VerifyRemoved(cgroupID uint64, endpoint Endpoint) (KernelReadback, error) {
	if cgroupID == 0 {
		return KernelReadback{Status: ReadbackFailed}, errors.New("egressguard: nonzero cgroup ID required")
	}
	if err := endpoint.Validate(); err != nil {
		return KernelReadback{Status: ReadbackFailed}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	key, err := encodeEndpointKey(cgroupID, endpoint)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed}, err
	}
	if e.denies == nil || e.collection == nil {
		return KernelReadback{Status: ReadbackFailed, Key: key}, errors.New("egressguard: no owned BPF collection available for readback")
	}
	entry, err := e.observeMapEntryLocked(key)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed, Key: key}, err
	}
	expectAttached := false
	for tracked := range e.entryExpiry {
		if binary.LittleEndian.Uint64(tracked[:8]) == cgroupID {
			expectAttached = true
			break
		}
	}
	var expected [HookCount]uint32
	if expectAttached {
		expected, err = e.expectedProgramIDsForCgroupLocked(cgroupID)
		if err != nil {
			return KernelReadback{Status: ReadbackFailed, Key: key}, err
		}
	}
	observed, err := e.observeHookProgramIDsLocked(cgroupID)
	if err != nil {
		return KernelReadback{Status: ReadbackFailed, Key: key}, err
	}
	report := verifyRemovedReadback(key, entry, expectAttached, expected, observed)
	if !report.Verified() {
		return report, errors.New("egressguard: removed deny failed independent kernel readback")
	}
	return report, nil
}

func (e *ebpfBackend) observeMapEntryLocked(key [48]byte) (mapEntryObservation, error) {
	var value uint64
	if err := e.denies.Lookup(key, &value); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return mapEntryObservation{}, nil
		}
		return mapEntryObservation{}, fmt.Errorf("egressguard: read deny map: %w", err)
	}
	return mapEntryObservation{present: true, key: key, expires: value}, nil
}

func (e *ebpfBackend) expectedProgramIDsLocked() ([HookCount]uint32, error) {
	var ids [HookCount]uint32
	for i, hook := range egressHooks {
		prog := e.collection.Programs[hook.name]
		if prog == nil {
			return ids, fmt.Errorf("egressguard: expected program %s missing during readback", hook.name)
		}
		info, err := prog.Info()
		if err != nil {
			return ids, fmt.Errorf("egressguard: inspect program %s for readback: %w", hook.name, err)
		}
		id, ok := info.ID()
		if !ok || id == 0 {
			return ids, fmt.Errorf("egressguard: program %s has no kernel ID for readback", hook.name)
		}
		ids[i] = uint32(id)
	}
	return ids, nil
}

func (e *ebpfBackend) expectedProgramIDsForCgroupLocked(cgroupID uint64) ([HookCount]uint32, error) {
	if len(e.links[cgroupID]) != len(egressHooks) {
		return e.expectedProgramIDsLocked()
	}
	var ids [HookCount]uint32
	for i, owned := range e.links[cgroupID] {
		info, err := owned.Info()
		if err != nil {
			return ids, fmt.Errorf("egressguard: inspect owned hook %s: %w", egressHooks[i].name, err)
		}
		if info.Program == 0 {
			return ids, fmt.Errorf("egressguard: owned hook %s has no program ID", egressHooks[i].name)
		}
		ids[i] = uint32(info.Program)
	}
	return ids, nil
}

func (e *ebpfBackend) observeHookProgramIDsLocked(cgroupID uint64) ([HookCount]uint32, error) {
	var ids [HookCount]uint32
	root, err := cleanDedicatedRoot(e.root)
	if err != nil {
		return ids, err
	}
	fd, path, err := openUniqueCgroup(root, cgroupID)
	if err != nil {
		return ids, err
	}
	defer unix.Close(fd)
	for i, hook := range egressHooks {
		query, err := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if err != nil {
			return ids, fmt.Errorf("egressguard: read effective %s hooks at %s: %w", hook.name, path, err)
		}
		if len(query.Programs) > 1 {
			return ids, fmt.Errorf("egressguard: multiple effective programs for %s at %s", hook.name, path)
		}
		if len(query.Programs) == 1 {
			ids[i] = uint32(query.Programs[0].ID)
		}
	}
	return ids, nil
}

func (e *ebpfBackend) ensureLoadedLocked() error {
	if e.denies != nil {
		return nil
	}
	if err := e.ensurePinRootLocked(); err != nil {
		return err
	}
	if _, err := cleanDedicatedRoot(e.root); err != nil {
		return err
	}
	spec, err := ebpf.LoadCollectionSpec(egressObjectPath)
	if err != nil {
		return fmt.Errorf("egressguard: read BPF object: %w", err)
	}
	ms := spec.Maps[egressMapName]
	ps := spec.Maps[egressPolicyName]
	as := spec.Maps[egressAllowName]
	if ms == nil || ms.MaxEntries != egressMapLimit || ms.KeySize != 48 || ms.ValueSize != 8 ||
		ps == nil || ps.MaxEntries != egressPolicyLimit || ps.KeySize != 8 || ps.ValueSize != 16 ||
		as == nil || as.MaxEntries != egressAllowLimit || as.KeySize != 48 || as.ValueSize != 8 {
		return errors.New("egressguard: BPF object has unexpected bounded map layout")
	}
	if is := spec.Maps[egressInboundName]; is == nil || is.Type != ebpf.SkStorage || is.KeySize != 4 || is.ValueSize != 4 {
		return errors.New("egressguard: BPF object lacks the inbound socket-storage map")
	}
	for _, hook := range egressHooks {
		if spec.Programs[hook.name] == nil {
			return errors.New("egressguard: BPF object lacks connect/sendmsg, cgroup_skb egress or sockops programs")
		}
	}
	// Inbound (bind) enforcement and the generation-scoped allow key arrive
	// together in one object revision. An older object lacks these, and using
	// it would silently drop inbound enforcement or mis-key every allow tuple:
	// reject it whole.
	if err := validateInboundABI(spec); err != nil {
		return err
	}
	// Same for the verdict accounting that marks denials (deny marker).
	if err := validateStatABI(spec); err != nil {
		return err
	}
	// All maps are pinned so reopened programs share exactly the same state.
	// Deny values carry monotonic expiry timestamps and are reconstructed only
	// within this boot-scoped pin namespace.
	for _, name := range []string{egressMapName, egressPolicyName, egressAllowName, egressInboundName, bindPoliciesName, bindPortsName, peerRulesName, statDeniedName, statAllowedName, statTotalName, statLostName} {
		spec.Maps[name].Pinning = ebpf.PinByName
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: filepath.Join(e.pinRoot, "maps")}})
	if err != nil {
		return fmt.Errorf("egressguard: load BPF collection: %w", err)
	}
	m := coll.Maps[egressMapName]
	pm := coll.Maps[egressPolicyName]
	am := coll.Maps[egressAllowName]
	if m == nil || pm == nil || am == nil {
		coll.Close()
		return errors.New("egressguard: required egress policy maps missing after load")
	}
	bpm, bportm := coll.Maps[bindPoliciesName], coll.Maps[bindPortsName]
	if bpm == nil || bportm == nil {
		coll.Close()
		return errors.New("egressguard: required inbound policy maps missing after load")
	}
	e.collection, e.denies, e.policies, e.allows = coll, m, pm, am
	e.bindPols, e.bindPorts = bpm, bportm
	if e.peerRules = coll.Maps[peerRulesName]; e.peerRules == nil {
		coll.Close()
		e.bindPols, e.bindPorts, e.peerRules = nil, nil, nil
		return errors.New("egressguard: required inbound peer rule map missing after load")
	}
	if err := e.loadPinnedPolicyStateLocked(); err != nil {
		for _, ls := range e.links {
			for _, l := range ls {
				_ = l.Close()
			}
		}
		for _, ls := range e.inLinks {
			closeLinks(ls)
		}
		clear(e.links)
		clear(e.inLinks)
		clear(e.inState)
		clear(e.policyState)
		clear(e.entryExpiry)
		clear(e.allowKeys)
		coll.Close()
		e.collection, e.denies, e.policies, e.allows = nil, nil, nil, nil
		e.bindPols, e.bindPorts, e.peerRules = nil, nil, nil
		return err
	}
	return nil
}

func (e *ebpfBackend) ensureAttachedLocked(cgroupID uint64) error {
	if len(e.links[cgroupID]) == len(egressHooks) {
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
	// Query every effective hook before attaching any program. A failure or
	// existing attachment aborts without touching the cgroup.
	for _, hook := range egressHooks {
		q, err := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if err != nil {
			return fmt.Errorf("egressguard: cannot prove %s hook is unoccupied for %s: %w", hook.name, path, err)
		}
		if len(q.Programs) != 0 {
			return fmt.Errorf("egressguard: refusing to attach to cgroup with existing or inherited %s hook: %s", hook.name, path)
		}
	}
	var attached []link.Link
	for _, hook := range egressHooks {
		prog := e.collection.Programs[hook.name]
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: fd, Program: prog, Attach: hook.attach})
		if err != nil {
			closeLinks(attached)
			return fmt.Errorf("egressguard: attach %s to dedicated cgroup: %w", hook.name, err)
		}
		attached = append(attached, l)
		after, qerr := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if qerr != nil || len(after.Programs) != 1 {
			closeLinks(attached)
			return fmt.Errorf("egressguard: %s hook ownership changed during attach for %s", hook.name, path)
		}
		want, ierr := prog.Info()
		if ierr != nil {
			closeLinks(attached)
			return fmt.Errorf("egressguard: inspect attached program: %w", ierr)
		}
		wantID, ok := want.ID()
		if !ok || after.Programs[0].ID != wantID {
			closeLinks(attached)
			return fmt.Errorf("egressguard: %s hook ownership is ambiguous after attach for %s", hook.name, path)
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
	if _, exists := e.policyState[cgroup]; exists {
		return
	}
	if len(e.inLinks[cgroup]) != 0 {
		return
	}
	for key := range e.entryExpiry {
		if binary.LittleEndian.Uint64(key[:8]) == cgroup {
			return
		}
	}
	if err := e.unpinCgroupLinksLocked(cgroup); err != nil {
		return
	}
	for _, l := range e.links[cgroup] {
		_ = l.Close()
	}
	delete(e.links, cgroup)
}

// Close releases daemon file descriptors. Pinned default-deny maps and links
// remain in bpffs so kernel enforcement survives daemon restart.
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
	for id, ls := range e.inLinks {
		closeLinks(ls)
		delete(e.inLinks, id)
	}
	clear(e.inState)
	clear(e.entryExpiry)
	clear(e.allowKeys)
	clear(e.policyState)
	if e.collection != nil {
		e.bindPols, e.bindPorts, e.peerRules = nil, nil, nil
		e.collection.Close()
		e.collection = nil
		e.denies = nil
		e.policies = nil
		e.allows = nil
	}
	if e.pinLock != nil {
		if err := e.pinLock.Close(); err != nil && first == nil {
			first = err
		}
		e.pinLock = nil
		e.pinRoot = ""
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
		copy(key[28:44], a[:])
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
// errCgroupGone: no directory beneath the dedicated root has this cgroup ID.
// A cgroup that does not exist holds no process, so a policy bound to it
// restricts nothing; custody reconciliation may then prune it (see
// pruneVanishedCgroupLocked). More than one match is NOT this error: that is
// ambiguous and stays a hard failure.
var errCgroupGone = errors.New("egressguard: cgroup no longer exists")

func isCgroupGone(err error) bool { return errors.Is(err, errCgroupGone) }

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
	if matches == 0 {
		return -1, "", fmt.Errorf("%w: cgroup ID resolves to 0 directories beneath dedicated root", errCgroupGone)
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
