//go:build linux

package egressguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Inbound enforcement: cgroup/bind4 and cgroup/bind6 programs attached to the
// cage's cgroup deny (EPERM) every bind() whose (protocol, port) is not in the
// cage's ACTIVE generation of xh_bind_ports. The policy row, the CLOSED/ACTIVE
// protocol, the pins and the reconcile rules mirror the egress policy.

// The third hook is the peer filter (cgroup_skb/ingress): it judges the SYN of
// every inbound TCP connection against xh_peer_rules.
var inboundHooks = [3]egressHookSpec{
	{name: bindProg4Name, attach: ebpf.AttachCGroupInet4Bind},
	{name: bindProg6Name, attach: ebpf.AttachCGroupInet6Bind},
	{name: peerProgName, attach: ebpf.AttachCGroupInetIngress},
}

const (
	peerRulesName = "xh_peer_rules"
	peerProgName  = "xh_peer_ingress"
	peerRuleLimit = 16384
)

type peerRuleKey struct {
	CGroupID uint64
	Port     uint32
	Class    uint32
}

func peerKey(cgroupID uint64, r InboundPeerRule) peerRuleKey {
	id, _ := PeerClassID(r.Class)
	return peerRuleKey{CGroupID: cgroupID, Port: uint32(r.Port), Class: id}
}

func peerClassName(id uint32) (string, bool) {
	for _, n := range []string{PeerAny, PeerLoopback, PeerLinkLocal, PeerPrivate, PeerPublic} {
		if v, _ := PeerClassID(n); v == id {
			return n, true
		}
	}
	return "", false
}

type bindPortKey struct {
	CGroupID uint64
	Protocol uint32
	Port     uint32
}

func isBindPinName(name string) bool {
	return name == bindProg4Name || name == bindProg6Name || name == peerProgName
}

// validateInboundABI rejects an object that lacks the inbound maps/programs or
// has a different layout. It runs before anything is loaded or pinned.
func validateInboundABI(spec *ebpf.CollectionSpec) error {
	pm, qm := spec.Maps[bindPoliciesName], spec.Maps[bindPortsName]
	if pm == nil || pm.Type != ebpf.Hash || pm.MaxEntries != bindPolicyLimit || pm.KeySize != 8 || pm.ValueSize != 16 ||
		qm == nil || qm.Type != ebpf.Hash || qm.MaxEntries != bindPortLimit || qm.KeySize != 16 || qm.ValueSize != 8 {
		return errors.New("egressguard: BPF object is stale: it lacks the inbound (bind) policy maps; rebuild and install the matching xhelix-egressguard.o")
	}
	rm := spec.Maps[peerRulesName]
	if rm == nil || rm.Type != ebpf.Hash || rm.MaxEntries != peerRuleLimit || rm.KeySize != 16 || rm.ValueSize != 8 {
		return errors.New("egressguard: BPF object is stale: it lacks the inbound peer rule map; rebuild and install the matching xhelix-egressguard.o")
	}
	for _, hook := range inboundHooks {
		prog := spec.Programs[hook.name]
		wantType := ebpf.CGroupSockAddr
		if hook.name == peerProgName {
			wantType = ebpf.CGroupSKB
		}
		if prog == nil || prog.AttachType != hook.attach || prog.Type != wantType {
			return errors.New("egressguard: BPF object is stale: it lacks the cgroup/bind4 and cgroup/bind6 programs; rebuild and install the matching xhelix-egressguard.o")
		}
	}
	return nil
}

// InstallInboundPolicy arms the bind() policy on an armed, EMPTY cage. The
// egress receipt must verify first (the cage exists and matches the kernel).
// A CLOSED policy row is published before the hooks are attached; ports are
// staged and read back; one map update activates the generation. A failure
// leaves the policy CLOSED (every bind denied) and returns an error; the caller
// then removes the whole cage.
func (e *ebpfBackend) InstallInboundPolicy(receipt WorkloadPolicyReceipt, ports []InboundPort) (InboundReceipt, error) {
	// No explicit peer rules: every TCP listener accepts any peer (the
	// behaviour before peer filtering existed).
	return e.InstallInboundPolicyPeers(receipt, ports, AnyPeerRules(ports))
}

// InstallInboundPolicyPeers is InstallInboundPolicy with explicit TCP peer
// rules. A rule for a port the cage may not bind is rejected.
func (e *ebpfBackend) InstallInboundPolicyPeers(receipt WorkloadPolicyReceipt, ports []InboundPort, peers []InboundPeerRule) (InboundReceipt, error) {
	var out InboundReceipt
	if e.mode != ModeEnforce {
		return out, ErrEnforcementBackendUnavailable
	}
	if !receipt.Verified() {
		return out, errors.New("egressguard: valid workload policy receipt required")
	}
	norm, err := NormalizeInboundPorts(ports)
	if err != nil {
		return out, err
	}
	normPeers, err := NormalizePeerRules(peers)
	if err != nil {
		return out, err
	}
	for _, r := range normPeers {
		if !slices.Contains(norm, InboundPort{Protocol: 6, Port: r.Port}) {
			return out, fmt.Errorf("egressguard: peer rule for port %d without a TCP bind entry", r.Port)
		}
	}
	cgroupID := receipt.CGroupID
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return out, err
	}
	base := receipt
	base.Inbound = nil
	if err := e.verifyEgressReceiptLocked(base); err != nil {
		return out, fmt.Errorf("egressguard: inbound policy needs a verified armed cage: %w", err)
	}
	fd, _, err := openUniqueCgroup(e.root, cgroupID)
	if err != nil {
		return out, err
	}
	empty := requireEmptyCgroup(fd)
	_ = unix.Close(fd)
	if empty != nil {
		return out, empty
	}
	var existing egressPolicyState
	if lerr := e.bindPols.Lookup(cgroupID, &existing); lerr == nil {
		if existing.State == egressPolicyActive {
			// Idempotent retry of an install whose reply was lost.
			rec := &InboundReceipt{Generation: existing.Generation, Ports: norm, Peers: normPeers}
			ids, ierr := e.inboundProgramIDsLocked(cgroupID)
			if ierr != nil {
				return out, ierr
			}
			rec.ProgramIDs = [2]uint32{ids[0], ids[1]}
			rec.PeerProgramID = ids[2]
			if verr := e.verifyInboundReceiptLocked(cgroupID, rec); verr != nil {
				return out, fmt.Errorf("egressguard: a different inbound policy is already active: %w", verr)
			}
			return *rec, nil
		}
		// A CLOSED row is the debris of an interrupted install: start over.
		if rerr := e.removeInboundLocked(cgroupID); rerr != nil {
			return out, fmt.Errorf("egressguard: clear interrupted inbound policy: %w", rerr)
		}
	} else if !errors.Is(lerr, ebpf.ErrKeyNotExist) {
		return out, fmt.Errorf("egressguard: inspect inbound policy: %w", lerr)
	}
	if _, tracked := e.inState[cgroupID]; !tracked && len(e.inState) >= bindPolicyLimit {
		return out, errors.New("egressguard: inbound policy capacity exhausted")
	}
	gen, err := monotonicNanos()
	if err != nil {
		return out, err
	}
	if gen == 0 {
		gen = 1
	}
	closed := egressPolicyState{Generation: gen, State: egressPolicyClosed}
	if err := e.bindPols.Put(cgroupID, closed); err != nil {
		return out, fmt.Errorf("egressguard: install closed inbound policy: %w", err)
	}
	e.inState[cgroupID] = closed
	failClosed := func(cause error) (InboundReceipt, error) {
		// Leave every bind denied; drop what was staged.
		for _, p := range norm {
			_ = e.bindPorts.Delete(bindKey(cgroupID, p))
		}
		for _, r := range normPeers {
			_ = e.peerRules.Delete(peerKey(cgroupID, r))
		}
		if err := e.bindPols.Put(cgroupID, closed); err != nil {
			return InboundReceipt{}, fmt.Errorf("%w; failed to restore CLOSED inbound policy: %v", cause, err)
		}
		return InboundReceipt{}, cause
	}
	if err := e.ensureInboundAttachedLocked(cgroupID); err != nil {
		return failClosed(err)
	}
	if err := e.pinInboundLinksLocked(cgroupID); err != nil {
		return failClosed(fmt.Errorf("egressguard: persist inbound hook custody: %w", err))
	}
	for _, p := range norm {
		key := bindKey(cgroupID, p)
		if err := e.bindPorts.Put(key, egressAllowValue{Generation: gen}); err != nil {
			return failClosed(fmt.Errorf("egressguard: stage inbound port: %w", err))
		}
		var observed egressAllowValue
		if err := e.bindPorts.Lookup(key, &observed); err != nil || observed.Generation != gen {
			if err == nil {
				err = errors.New("generation mismatch")
			}
			return failClosed(fmt.Errorf("egressguard: verify staged inbound port: %w", err))
		}
	}
	for _, r := range normPeers {
		key := peerKey(cgroupID, r)
		if err := e.peerRules.Put(key, egressAllowValue{Generation: gen}); err != nil {
			return failClosed(fmt.Errorf("egressguard: stage inbound peer rule: %w", err))
		}
		var observed egressAllowValue
		if err := e.peerRules.Lookup(key, &observed); err != nil || observed.Generation != gen {
			if err == nil {
				err = errors.New("generation mismatch")
			}
			return failClosed(fmt.Errorf("egressguard: verify staged inbound peer rule: %w", err))
		}
	}
	active := egressPolicyState{Generation: gen, State: egressPolicyActive}
	if err := e.bindPols.Put(cgroupID, active); err != nil {
		return failClosed(fmt.Errorf("egressguard: activate inbound policy: %w", err))
	}
	e.inState[cgroupID] = active
	ids, err := e.inboundProgramIDsLocked(cgroupID)
	if err != nil {
		return failClosed(err)
	}
	rec := InboundReceipt{Generation: gen, Ports: norm, Peers: normPeers, ProgramIDs: [2]uint32{ids[0], ids[1]}, PeerProgramID: ids[2]}
	if err := e.verifyInboundReceiptLocked(cgroupID, &rec); err != nil {
		return failClosed(err)
	}
	if !rec.Valid() {
		return failClosed(errors.New("egressguard: inbound receipt failed validation"))
	}
	return rec, nil
}

func bindKey(cgroupID uint64, p InboundPort) bindPortKey {
	return bindPortKey{CGroupID: cgroupID, Protocol: uint32(p.Protocol), Port: uint32(p.Port)}
}

// inboundProgramIDsLocked returns the program IDs of the owned links, and
// proves they are the effective (only) bind programs of the cgroup.
func (e *ebpfBackend) inboundProgramIDsLocked(cgroupID uint64) ([3]uint32, error) {
	var owned, observed [3]uint32
	// Custody written before peer filtering holds only the two bind hooks
	// (legacy): it keeps its bind-only semantics until the cage is removed.
	if n := len(e.inLinks[cgroupID]); n != len(inboundHooks) && n != len(inboundHooks)-1 {
		return owned, errors.New("egressguard: inbound hooks are not owned for this cgroup")
	}
	for i, l := range e.inLinks[cgroupID] {
		info, err := l.Info()
		if err != nil || info.Program == 0 {
			return owned, fmt.Errorf("egressguard: inspect owned hook %s", inboundHooks[i].name)
		}
		owned[i] = uint32(info.Program)
	}
	var err error
	observed, err = e.observeInboundIDsLocked(cgroupID)
	if err != nil {
		return owned, err
	}
	if owned != observed {
		return owned, errors.New("egressguard: effective inbound hooks differ from the owned links")
	}
	return owned, nil
}

func (e *ebpfBackend) observeInboundIDsLocked(cgroupID uint64) ([3]uint32, error) {
	var ids [3]uint32
	root, err := cleanDedicatedRoot(e.root)
	if err != nil {
		return ids, err
	}
	fd, path, err := openUniqueCgroup(root, cgroupID)
	if err != nil {
		return ids, err
	}
	defer unix.Close(fd)
	for i, hook := range inboundHooks {
		q, err := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if err != nil {
			return ids, fmt.Errorf("egressguard: read effective %s hooks at %s: %w", hook.name, path, err)
		}
		if len(q.Programs) > 1 {
			return ids, fmt.Errorf("egressguard: multiple effective programs for %s at %s", hook.name, path)
		}
		if len(q.Programs) == 1 {
			ids[i] = uint32(q.Programs[0].ID)
		}
	}
	return ids, nil
}

func (e *ebpfBackend) ensureInboundAttachedLocked(cgroupID uint64) error {
	if len(e.inLinks[cgroupID]) == len(inboundHooks) {
		return nil
	}
	fd, path, err := openUniqueCgroup(e.root, cgroupID)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, hook := range inboundHooks {
		q, err := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if err != nil {
			return fmt.Errorf("egressguard: cannot prove %s hook is unoccupied for %s: %w", hook.name, path, err)
		}
		if len(q.Programs) != 0 {
			return fmt.Errorf("egressguard: refusing to attach to cgroup with existing or inherited %s hook: %s", hook.name, path)
		}
	}
	var attached []link.Link
	for _, hook := range inboundHooks {
		prog := e.collection.Programs[hook.name]
		if prog == nil {
			closeLinks(attached)
			return fmt.Errorf("egressguard: program %s missing", hook.name)
		}
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: fd, Program: prog, Attach: hook.attach})
		if err != nil {
			closeLinks(attached)
			return fmt.Errorf("egressguard: attach %s to dedicated cgroup: %w", hook.name, err)
		}
		attached = append(attached, l)
		after, qerr := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		want, ierr := prog.Info()
		wantID, ok := want.ID()
		if qerr != nil || ierr != nil || !ok || len(after.Programs) != 1 || after.Programs[0].ID != wantID {
			closeLinks(attached)
			return fmt.Errorf("egressguard: %s hook ownership is ambiguous after attach for %s", hook.name, path)
		}
	}
	e.inLinks[cgroupID] = attached
	return nil
}

func (e *ebpfBackend) pinInboundLinksLocked(cgroupID uint64) error {
	if len(e.inLinks[cgroupID]) != len(inboundHooks) {
		return errors.New("cannot pin incomplete inbound hook set")
	}
	if err := e.ensurePinRootLocked(); err != nil {
		return err
	}
	dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(cgroupID, 10))
	if err := securePinDirectory(dir); err != nil {
		return err
	}
	for i, hook := range inboundHooks {
		path := filepath.Join(dir, hook.name)
		if _, err := os.Lstat(path); err == nil {
			continue // already pinned by an earlier attempt of the same custody
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := e.inLinks[cgroupID][i].Pin(path); err != nil {
			return fmt.Errorf("pin %s: %w", hook.name, err)
		}
	}
	return nil
}

// verifyInboundReceiptLocked proves the kernel inbound state equals the
// receipt. A nil receipt proves the kernel enforces NO inbound policy (a cage
// whose receipt does not record the policy it runs under is a mismatch).
func (e *ebpfBackend) verifyInboundReceiptLocked(cgroupID uint64, r *InboundReceipt) error {
	var row egressPolicyState
	rowErr := e.bindPols.Lookup(cgroupID, &row)
	if r == nil {
		if rowErr == nil {
			return errors.New("egressguard: kernel enforces an inbound policy that the workload receipt does not record")
		}
		if !errors.Is(rowErr, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: read inbound policy state: %w", rowErr)
		}
		if len(e.inLinks[cgroupID]) != 0 {
			return errors.New("egressguard: inbound hooks are attached without a recorded inbound policy")
		}
		return nil
	}
	if rowErr != nil {
		return fmt.Errorf("egressguard: read inbound policy state: %w", rowErr)
	}
	if local, ok := e.inState[cgroupID]; !ok || local != row || row.State != egressPolicyActive || row.Generation != r.Generation {
		return errors.New("egressguard: inbound policy generation differs from workload receipt")
	}
	got, err := e.inboundPortsLocked(cgroupID, r.Generation)
	if err != nil {
		return err
	}
	if len(got) != len(r.Ports) {
		return errors.New("egressguard: inbound port set differs from workload receipt")
	}
	for i := range got {
		if got[i] != r.Ports[i] {
			return errors.New("egressguard: inbound port set differs from workload receipt")
		}
	}
	got2, err := e.inboundPeersLocked(cgroupID, r.Generation)
	if err != nil {
		return err
	}
	if len(got2) != len(r.Peers) {
		return errors.New("egressguard: inbound peer rules differ from workload receipt")
	}
	for i := range got2 {
		if got2[i] != r.Peers[i] {
			return errors.New("egressguard: inbound peer rules differ from workload receipt")
		}
	}
	ids, err := e.inboundProgramIDsLocked(cgroupID)
	if err != nil {
		return err
	}
	if [2]uint32{ids[0], ids[1]} != r.ProgramIDs || ids[2] != r.PeerProgramID {
		return errors.New("egressguard: inbound hook ownership differs from workload receipt")
	}
	return nil
}

// inboundPortsLocked lists the cgroup's inbound ports, sorted. Any row of a
// different generation is an error (inbound has no staged generations).
func (e *ebpfBackend) inboundPortsLocked(cgroupID, generation uint64) ([]InboundPort, error) {
	var ports []InboundPort
	it := e.bindPorts.Iterate()
	var key bindPortKey
	var value egressAllowValue
	for it.Next(&key, &value) {
		if key.CGroupID != cgroupID {
			continue
		}
		if value.Generation != generation || key.Protocol > 255 || key.Port > 65535 {
			return nil, errors.New("egressguard: inbound port row does not match its generation")
		}
		ports = append(ports, InboundPort{Protocol: uint8(key.Protocol), Port: uint16(key.Port)})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("egressguard: enumerate inbound ports: %w", err)
	}
	norm, err := NormalizeInboundPorts(ports)
	if err != nil {
		return nil, err
	}
	return norm, nil
}

// inboundPeersLocked lists the cgroup's peer rules, sorted. A row of another
// generation is an error.
func (e *ebpfBackend) inboundPeersLocked(cgroupID, generation uint64) ([]InboundPeerRule, error) {
	var rules []InboundPeerRule
	it := e.peerRules.Iterate()
	var key peerRuleKey
	var value egressAllowValue
	for it.Next(&key, &value) {
		if key.CGroupID != cgroupID {
			continue
		}
		name, ok := peerClassName(key.Class)
		if value.Generation != generation || !ok || key.Port == 0 || key.Port > 65535 {
			return nil, errors.New("egressguard: inbound peer rule does not match its generation")
		}
		rules = append(rules, InboundPeerRule{Port: uint16(key.Port), Class: name})
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("egressguard: enumerate inbound peer rules: %w", err)
	}
	return NormalizePeerRules(rules)
}

func (e *ebpfBackend) peerRuleKeysLocked(cgroupID uint64) ([]peerRuleKey, error) {
	var keys []peerRuleKey
	it := e.peerRules.Iterate()
	var key peerRuleKey
	var value egressAllowValue
	for it.Next(&key, &value) {
		if key.CGroupID == cgroupID {
			keys = append(keys, key)
		}
	}
	return keys, it.Err()
}

// removeInboundLocked closes, empties and detaches the cgroup's inbound policy.
// Absent state is success. The caller has proven the cgroup empty.
func (e *ebpfBackend) removeInboundLocked(cgroupID uint64) error {
	var row egressPolicyState
	rowErr := e.bindPols.Lookup(cgroupID, &row)
	hasRow := rowErr == nil
	if rowErr != nil && !errors.Is(rowErr, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("egressguard: read inbound policy before removal: %w", rowErr)
	}
	var ports []bindPortKey
	it := e.bindPorts.Iterate()
	var key bindPortKey
	var value egressAllowValue
	for it.Next(&key, &value) {
		if key.CGroupID == cgroupID {
			ports = append(ports, key)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("egressguard: enumerate inbound ports: %w", err)
	}
	peerKeys, perr := e.peerRuleKeysLocked(cgroupID)
	if perr != nil {
		return fmt.Errorf("egressguard: enumerate inbound peer rules: %w", perr)
	}
	if !hasRow && len(ports) == 0 && len(peerKeys) == 0 && len(e.inLinks[cgroupID]) == 0 {
		return nil
	}
	if hasRow {
		closed := row
		closed.State = egressPolicyClosed
		if err := e.bindPols.Put(cgroupID, closed); err != nil {
			return fmt.Errorf("egressguard: close inbound policy before removal: %w", err)
		}
		e.inState[cgroupID] = closed
	}
	for _, k := range ports {
		if err := e.bindPorts.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: remove inbound port: %w", err)
		}
	}
	for _, k := range peerKeys {
		if err := e.peerRules.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: remove inbound peer rule: %w", err)
		}
	}
	if len(e.inLinks[cgroupID]) != 0 {
		dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(cgroupID, 10))
		for i, owned := range e.inLinks[cgroupID] {
			path := filepath.Join(dir, inboundHooks[i].name)
			if _, err := os.Lstat(path); err == nil {
				if err := owned.Unpin(); err != nil {
					return fmt.Errorf("egressguard: withdraw inbound hook pin: %w", err)
				}
			}
		}
		closeLinks(e.inLinks[cgroupID])
		delete(e.inLinks, cgroupID)
	}
	ids, err := e.observeInboundIDsLocked(cgroupID)
	if err != nil {
		return err
	}
	if ids != [3]uint32{} {
		return errors.New("egressguard: inbound hooks remain after removal")
	}
	if hasRow {
		if err := e.bindPols.Delete(cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("egressguard: remove inbound policy row: %w", err)
		}
	}
	delete(e.inState, cgroupID)
	return nil
}

// loadPinnedInboundLocked reconstructs inbound custody at startup. Called from
// loadPinnedPolicyStateLocked after the egress state is known. Returns the
// cgroup ids that hold inbound state.
func (e *ebpfBackend) loadPinnedInboundLocked(ids map[uint64]struct{}) error {
	rows := make(map[uint64]egressPolicyState)
	it := e.bindPols.Iterate()
	var id uint64
	var state egressPolicyState
	for it.Next(&id, &state) {
		if id == 0 || state.Generation == 0 || state.Pad != 0 || state.State != egressPolicyClosed && state.State != egressPolicyActive {
			return errors.New("egressguard: malformed pinned inbound policy state; preserving pins and refusing admission")
		}
		rows[id] = state
		ids[id] = struct{}{}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("egressguard: iterate pinned inbound policy map: %w", err)
	}
	pit := e.bindPorts.Iterate()
	var key bindPortKey
	var value egressAllowValue
	for pit.Next(&key, &value) {
		row, ok := rows[key.CGroupID]
		if !ok || value.Generation == 0 || value.Generation != row.Generation || key.Protocol > 255 || key.Port == 0 || key.Port > 65535 ||
			(InboundPort{Protocol: uint8(key.Protocol), Port: uint16(key.Port)}).Validate() != nil {
			return errors.New("egressguard: orphaned or mismatched pinned inbound port; preserving state and refusing admission")
		}
	}
	if err := pit.Err(); err != nil {
		return fmt.Errorf("egressguard: iterate pinned inbound ports: %w", err)
	}
	rit := e.peerRules.Iterate()
	var rkey peerRuleKey
	var rvalue egressAllowValue
	for rit.Next(&rkey, &rvalue) {
		row, ok := rows[rkey.CGroupID]
		_, known := peerClassName(rkey.Class)
		if !ok || rvalue.Generation == 0 || rvalue.Generation != row.Generation || rkey.Port == 0 || rkey.Port > 65535 || !known {
			return errors.New("egressguard: orphaned or mismatched pinned inbound peer rule; preserving state and refusing admission")
		}
	}
	if err := rit.Err(); err != nil {
		return fmt.Errorf("egressguard: iterate pinned inbound peer rules: %w", err)
	}
	for cg, row := range rows {
		e.inState[cg] = row
	}
	return nil
}

// loadPinnedInboundLinksLocked reopens the pinned bind links of a cgroup, or
// proves there are none when no inbound row exists. The effective hooks must be
// exactly those pins.
func (e *ebpfBackend) loadPinnedInboundLinksLocked(cgroupID uint64) error {
	dir := filepath.Join(e.pinRoot, "links", strconv.FormatUint(cgroupID, 10))
	_, hasRow := e.inState[cgroupID]
	var present []string
	for _, hook := range inboundHooks {
		if _, err := os.Lstat(filepath.Join(dir, hook.name)); err == nil {
			present = append(present, hook.name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if !hasRow {
		if len(present) != 0 {
			return errors.New("egressguard: pinned inbound hooks without an inbound policy row; preserving pins and refusing admission")
		}
		return nil
	}
	// Complete (bind4, bind6, peer ingress) or legacy (bind4, bind6 only, written
	// before peer filtering existed: kept, bind-only, until the cage is removed).
	legacy := len(present) == len(inboundHooks)-1 && !slices.Contains(present, peerProgName)
	if len(present) != len(inboundHooks) && !legacy {
		return errors.New("egressguard: incomplete pinned inbound hook set; preserving pins and refusing admission")
	}
	fd, _, err := openUniqueCgroup(e.root, cgroupID)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	loaded := make([]link.Link, 0, len(inboundHooks))
	for _, hook := range inboundHooks {
		if legacy && hook.name == peerProgName {
			continue
		}
		owned, err := link.LoadPinnedLink(filepath.Join(dir, hook.name), nil)
		if err != nil {
			closeLinks(loaded)
			return fmt.Errorf("egressguard: reopen pinned hook %s: %w", hook.name, err)
		}
		loaded = append(loaded, owned)
		info, ierr := owned.Info()
		q, qerr := link.QueryPrograms(link.QueryOptions{Target: fd, Attach: hook.attach, QueryFlags: unix.BPF_F_QUERY_EFFECTIVE})
		if ierr != nil || qerr != nil || info.Program == 0 || len(q.Programs) != 1 || uint32(q.Programs[0].ID) != uint32(info.Program) {
			closeLinks(loaded)
			return fmt.Errorf("egressguard: effective %s hook does not match pinned owner", hook.name)
		}
	}
	e.inLinks[cgroupID] = loaded
	return nil
}

// pruneVanishedInboundLocked is the inbound half of pruning a cgroup that no
// longer exists: its row, ports and hook pins.
func (e *ebpfBackend) pruneVanishedInboundLocked(id uint64) error {
	if err := e.bindPols.Delete(id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete inbound policy row: %w", err)
	}
	var ports []bindPortKey
	it := e.bindPorts.Iterate()
	var key bindPortKey
	var value egressAllowValue
	for it.Next(&key, &value) {
		if key.CGroupID == id {
			ports = append(ports, key)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range ports {
		if err := e.bindPorts.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete inbound port: %w", err)
		}
	}
	peerKeys, err := e.peerRuleKeysLocked(id)
	if err != nil {
		return err
	}
	for _, k := range peerKeys {
		if err := e.peerRules.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete inbound peer rule: %w", err)
		}
	}
	delete(e.inState, id)
	delete(e.inLinks, id)
	return nil
}
