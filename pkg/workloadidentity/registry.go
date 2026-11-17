package workloadidentity

import (
	"container/list"
	"context"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

const maxOwners = 16384
const maxScopes = 1024
const maxObserved = 4096
const observationAge = 5 * time.Minute

type Config struct {
	Path, NodeID, BootID string
	Policy               Policy
	// ReplicaTrust is explicit protected migration authority. Nil preserves V1.
	ReplicaTrust *ReplicaTrustPolicy
}
type Entry struct {
	Signed                       SignedManifest `json:"signed"`
	AppliedAt                    time.Time      `json:"applied_at"`
	AppliedBootNS                uint64         `json:"applied_boot_ns"`
	NativeAdmissionTransaction   string         `json:"native_admission_transaction,omitempty"`
	NativeAdmissionBindingDigest string         `json:"native_admission_binding_digest,omitempty"`
}
type Owner struct {
	BootID      string `json:"boot_id"`
	PID         uint32 `json:"pid"`
	StartBootNS uint64 `json:"process_start_boot_ns"`
	Scope       Scope  `json:"scope"`
}
type diskState struct {
	Version           int                                 `json:"version"`
	Revision          uint64                              `json:"revision"`
	Entries           map[string]Entry                    `json:"entries"`
	Owners            []Owner                             `json:"owners"`
	ReplicaModes      map[string]LegacyReplicaModeFenceV2 `json:"replica_modes,omitempty"`
	PendingAdmissions map[string]NativeAdmission          `json:"pending_native_admissions,omitempty"`
	Hash              string                              `json:"hash"`
}
type NativeAdmission struct {
	Signed         SignedManifest `json:"signed"`
	TransactionID  string         `json:"transaction_id"`
	BindingDigest  string         `json:"binding_digest"`
	PreparedAt     time.Time      `json:"prepared_at"`
	PreparedBootNS uint64         `json:"prepared_boot_ns"`
}
type procKey struct {
	Boot  string
	PID   uint32
	Start uint64
}
type observedKey struct {
	PID           uint32
	Start, Cgroup uint64
}
type Observation struct {
	Ambiguous bool   `json:"ambiguous,omitempty"`
	UID       uint32 `json:"uid"`
	ProcessRef
	BootID      string `json:"boot_id"`
	EventBootNS uint64 `json:"event_boot_ns"`
}
type observedItem struct {
	key   observedKey
	value Observation
}

type Registry struct {
	mu                       sync.RWMutex
	cfg                      Config
	state                    diskState
	owners                   map[procKey]Scope
	observed                 map[observedKey]*list.Element
	lru                      *list.List
	closed                   bool
	stateErr                 error
	nativeObservationLoss    bool
	nativeAdmissionIDs       sync.Map
	saveNativeAdmission      func(diskState) error
	nativeObserved           map[uint32]Observation
	ownedPIDs                map[uint32]bool
	unlock                   func()
	now                      func() time.Time
	bootNow                  func() (uint64, error)
	nativeHealth             atomic.Pointer[NativeHealth]
	nativeStopping           atomic.Bool
	shutdownCtx              context.Context
	shutdownCancel           context.CancelFunc
	replicaCustody           *legacyReplicaCustody
	replicaCloseError        error
	replicaCustodyLost       atomic.Bool
	replicaLedger            *ReplicaStore // borrowed; attached only under actual registry custody
	replicaObservationLedger atomic.Pointer[ReplicaStore]
}

func Open(cfg Config) (*Registry, error) {
	return openRegistryWithLock(cfg, lockRegistry)
}

// Private constructor seam permits deterministic cross-writer ordering tests;
// the production entrypoint always acquires the real lifetime file lock.
func openRegistryWithLock(cfg Config, lock func(string) (func(), int, error)) (*Registry, error) {
	if cfg.Path == "" || cfg.NodeID == "" || len(cfg.NodeID) > 128 || !validBootID(cfg.BootID) {
		return nil, fmt.Errorf("persistent identity path, node and boot identity required")
	}
	policy, err := clonePolicy(cfg.Policy)
	if err != nil {
		return nil, err
	}
	cfg.Policy = policy
	if cfg.ReplicaTrust != nil {
		copied, err := cloneReplicaTrustPolicy(*cfg.ReplicaTrust)
		if err != nil {
			return nil, err
		}
		cfg.ReplicaTrust = &copied
	}
	if cfg.ReplicaTrust == nil {
		if err := refuseLegacyReplicaMarkers(cfg.Path); err != nil {
			return nil, err
		}
	}
	unlock, lockFD, err := lock(cfg.Path)
	if err != nil {
		return nil, err
	}
	if cfg.ReplicaTrust == nil {
		if err := refuseLegacyReplicaMarkers(cfg.Path); err != nil {
			unlock()
			return nil, err
		}
	}
	r := &Registry{cfg: cfg, owners: map[procKey]Scope{}, observed: map[observedKey]*list.Element{}, nativeObserved: map[uint32]Observation{}, ownedPIDs: map[uint32]bool{}, lru: list.New(), unlock: unlock, now: time.Now, bootNow: systemBootNS, state: diskState{Version: 1, Entries: map[string]Entry{}}}
	if cfg.ReplicaTrust != nil {
		r.replicaCustody, err = openLegacyReplicaCustody(cfg.Path, lockFD)
		if err != nil {
			unlock()
			return nil, err
		}
	}
	if err := r.load(); err != nil {
		if r.replicaCustody != nil {
			_ = r.replicaCustody.close(false)
		}
		unlock()
		return nil, err
	}
	r.shutdownCtx, r.shutdownCancel = context.WithCancel(context.Background())
	r.publishNativeHealthLocked()
	return r, nil
}

func (r *Registry) Close() error {
	r.nativeStopping.Store(true)
	if r.shutdownCancel != nil {
		r.shutdownCancel()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishNativeHealthLocked()
	if !r.closed {
		r.closed = true
		if r.replicaCustody != nil {
			r.replicaCloseError = r.replicaCustody.close(r.stateErr == nil && !r.replicaCustodyLost.Load())
		}
		r.unlock()
	}
	return r.replicaCloseError
}

// ObserveAndEnrich accepts kernel evidence from the trusted sensor boundary.
// Reserved context is recomputed; a raw tag cannot authenticate a workload.
func (r *Registry) ObserveAndEnrich(e *model.Event) {
	if e.Tags == nil {
		e.Tags = map[string]string{}
	}
	e.Workload = nil
	delete(e.Tags, "workload_identity_verified")
	delete(e.Tags, "request_context_verified") // intent is never a request adapter
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishNativeHealthLocked()
	fail := func(status string) {
		e.Tags["workload_identity_status"] = status
		e.Tags["learning_exclusion"] = "workload identity: " + status
		e.Tags["learnable"] = "false"
		delete(e.Tags, "baseline_known")
	}
	if r.closed || r.stateErr != nil {
		fail("registry_unavailable")
		return
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		fail("replica_custody_unavailable")
		return
	}
	k := e.KernelIdentity
	if k == nil || !k.Observed || k.BootID != r.cfg.BootID || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS || e.PID <= 1 || e.CGroupID == 0 {
		fail("kernel_generation_unavailable")
		return
	}
	boot, err := r.bootNow()
	if err != nil || boot < k.EventBootNS || boot-k.EventBootNS > uint64(observationAge) {
		fail("stale_kernel_evidence")
		return
	}
	r.observe(e, Observation{UID: e.UID, ProcessRef: ProcessRef{PID: e.PID, StartBootNS: k.StartBootNS, CgroupID: e.CGroupID}, BootID: k.BootID, EventBootNS: k.EventBootNS})
	scope, ok := r.owners[procKey{k.BootID, e.PID, k.StartBootNS}]
	if !ok {
		fail("unbound")
		return
	}
	if r.legacyReplicaFencedLocked(scope) {
		fail("legacy_mode_withdrawn")
		return
	}
	entry := r.state.Entries[scope.key()]
	m := entry.Signed.Manifest
	if m.Action != "bind" {
		fail("revoked")
		return
	}
	now := r.now().UTC()
	if now.Before(m.IssuedAt) || !now.Before(m.ExpiresAt) {
		fail("expired")
		return
	}
	if k.EventBootNS < entry.AppliedBootNS {
		fail("event_precedes_binding")
		return
	}
	matched := false
	for _, p := range m.Processes {
		if p.PID == e.PID && p.StartBootNS == k.StartBootNS && p.CgroupID == e.CGroupID {
			matched = true
			break
		}
	}
	if !matched {
		fail("process_removed_or_cgroup_changed")
		return
	}
	e.Workload = &model.WorkloadContext{Authenticated: true, Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application, Generation: m.Generation, DeploymentDigest: m.DeploymentDigest, Role: m.Role, BindingRole: scope.Role, ManifestHash: Hash(entry.Signed), Signer: entry.Signed.Signer}
	applyContext(e)
}

func applyContext(e *model.Event) {
	w := e.Workload
	e.Tags["app_id"], e.Tags["tenant_id"], e.Tags["organization_id"] = w.Application, w.Tenant, w.Organization
	e.Tags["deployment_digest"], e.Tags["service_role"] = w.DeploymentDigest, w.Role
	e.Tags["workload_generation"] = strconv.FormatUint(w.Generation, 10)
	e.Tags["app_identity_source"] = "signed_manifest"
	e.Tags["app_name"] = w.Application
	e.Tags["workload_identity_verified"] = "true"
	e.Tags["workload_identity_status"] = "authenticated_intent"
	e.Tags["workload_manifest_hash"], e.Tags["workload_signer"] = w.ManifestHash, w.Signer
}

func (r *Registry) observe(e *model.Event, o Observation) {
	r.observeNative(o)
	key := observedKey{e.PID, o.StartBootNS, e.CGroupID}
	if el := r.observed[key]; el != nil {
		item := el.Value.(observedItem)
		if o.EventBootNS > item.value.EventBootNS {
			el.Value = observedItem{key, o}
		} else if o.EventBootNS == item.value.EventBootNS && o != item.value {
			item.value.Ambiguous = true
			el.Value = item
		}
		r.lru.MoveToFront(el)
		return
	}
	if r.lru.Len() >= maxObserved {
		el := r.lru.Back()
		delete(r.observed, el.Value.(observedItem).key)
		r.lru.Remove(el)
	}
	r.observed[key] = r.lru.PushFront(observedItem{key, o})
}

func (r *Registry) Apply(s SignedManifest) (Entry, error) {
	return r.apply(s, nil, false)
}

// PrepareNativeAdmission durably records a hidden intent before the paired
// confinement binding is written. Pending intents never enter Entries/Owners.
func (r *Registry) PrepareNativeAdmission(s SignedManifest, bindingDigest string) (NativeAdmission, error) {
	tx := NativeAdmissionTransactionID(Hash(s), bindingDigest)
	if tx == "" {
		return NativeAdmission{}, fmt.Errorf("valid native admission binding digest required")
	}
	pending := &NativeAdmission{Signed: cloneSigned(s), TransactionID: tx, BindingDigest: bindingDigest}
	_, err := r.apply(s, pending, false)
	if err != nil {
		return NativeAdmission{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if pending, ok := r.state.PendingAdmissions[s.Manifest.Scope.key()]; ok {
		return cloneNativeAdmission(pending), nil
	}
	if active, ok := r.state.Entries[s.Manifest.Scope.key()]; ok && active.NativeAdmissionTransaction == tx && active.NativeAdmissionBindingDigest == bindingDigest {
		return NativeAdmission{Signed: cloneSigned(s), TransactionID: tx, BindingDigest: bindingDigest}, nil
	}
	return NativeAdmission{}, fmt.Errorf("native admission disappeared before prepare completed")
}

// CommitNativeAdmission atomically promotes a prepared intent only after its
// exact durable confinement binding has been verified by the caller.
func (r *Registry) CommitNativeAdmission(s SignedManifest, tx, bindingDigest string) (Entry, error) {
	if tx == "" || tx != NativeAdmissionTransactionID(Hash(s), bindingDigest) {
		return Entry{}, fmt.Errorf("native admission transaction mismatch")
	}
	p := &NativeAdmission{Signed: cloneSigned(s), TransactionID: tx, BindingDigest: bindingDigest}
	return r.apply(s, p, true)
}

func cloneNativeAdmission(p NativeAdmission) NativeAdmission {
	p.Signed = cloneSigned(p.Signed)
	return p
}

func (r *Registry) NativeAdmissionCommitted(tx string) bool {
	if tx == "" {
		return false
	}
	_, ok := r.nativeAdmissionIDs.Load(tx)
	return ok
}

func (r *Registry) apply(s SignedManifest, admission *NativeAdmission, commit bool) (Entry, error) {
	s = cloneSigned(s)
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.publishNativeHealthLocked()
	if r.closed || r.stateErr != nil {
		return Entry{}, fmt.Errorf("identity registry unavailable")
	}
	if err := r.checkReplicaCustodyLocked(); err != nil {
		return Entry{}, err
	}
	now := r.now().UTC()
	if err := verify(s, r.cfg.Policy, r.cfg.NodeID, now); err != nil {
		return Entry{}, err
	}
	m := s.Manifest
	if admission == nil && m.EgressPolicySHA256 != "" {
		return Entry{}, fmt.Errorf("signed egress policy identity requires native admission")
	}
	if m.BootID != r.cfg.BootID {
		return Entry{}, fmt.Errorf("manifest targets a different boot")
	}
	key := m.Scope.key()
	if r.legacyReplicaFencedLocked(m.Scope) {
		return Entry{}, ErrLegacyReplicaModeWithdrawn
	}
	old, exists := r.state.Entries[key]
	if exists && Hash(old.Signed) == Hash(s) {
		if admission == nil {
			return cloneEntry(old), nil
		}
		if admission != nil && old.NativeAdmissionTransaction == admission.TransactionID && old.NativeAdmissionBindingDigest == admission.BindingDigest {
			return cloneEntry(old), nil
		}
		if old.NativeAdmissionTransaction != "" || admission.TransactionID == "" || admission.BindingDigest == "" {
			return Entry{}, fmt.Errorf("manifest already active under a different native admission")
		}
		return r.bindExistingNativeEntryLocked(key, old, s, *admission, commit)
	}
	if admission != nil {
		pending, ok := r.state.PendingAdmissions[key]
		if commit && (!ok || pending.TransactionID != admission.TransactionID || pending.BindingDigest != admission.BindingDigest || Hash(pending.Signed) != Hash(s)) {
			return Entry{}, fmt.Errorf("matching prepared native admission required")
		}
		if !commit && ok {
			if pending.TransactionID == admission.TransactionID && pending.BindingDigest == admission.BindingDigest && Hash(pending.Signed) == Hash(s) {
				return Entry{}, nil
			}
			return Entry{}, fmt.Errorf("different native admission already pending for scope")
		}
	} else if _, ok := r.state.PendingAdmissions[key]; ok {
		return Entry{}, fmt.Errorf("native admission pending for scope")
	}
	if !exists && (m.Sequence != 1 || m.Action != "bind") {
		return Entry{}, fmt.Errorf("new workload requires first bind sequence")
	}
	if exists {
		prev := old.Signed.Manifest
		if m.Sequence != prev.Sequence+1 || m.PreviousHash != Hash(old.Signed) {
			return Entry{}, fmt.Errorf("manifest replay, skipped sequence or parent mismatch")
		}
		if m.Generation < prev.Generation || m.Generation == prev.Generation && (m.DeploymentDigest != prev.DeploymentDigest || m.Role != prev.Role) {
			return Entry{}, fmt.Errorf("workload generation/digest rollback or conflict")
		}
		if prev.Action == "revoke" && m.Action == "bind" && m.Generation <= prev.Generation {
			return Entry{}, fmt.Errorf("revoked generation cannot be reactivated")
		}
		if m.Action == "revoke" && (m.Generation != prev.Generation || m.DeploymentDigest != prev.DeploymentDigest) {
			return Entry{}, fmt.Errorf("revoke must name current generation")
		}
	}
	boot, err := r.bootNow()
	if err != nil {
		return Entry{}, err
	}
	next := diskState{Version: r.state.Version, Revision: r.state.Revision + 1, Entries: make(map[string]Entry, len(r.state.Entries)+1), ReplicaModes: cloneLegacyReplicaFences(r.state.ReplicaModes), PendingAdmissions: make(map[string]NativeAdmission, len(r.state.PendingAdmissions))}
	if next.Revision == 0 {
		return Entry{}, fmt.Errorf("identity revision exhausted")
	}
	for k, v := range r.state.Entries {
		next.Entries[k] = v
	}
	for k, v := range r.state.PendingAdmissions {
		next.PendingAdmissions[k] = cloneNativeAdmission(v)
	}
	for _, owner := range r.state.Owners {
		if owner.BootID == r.cfg.BootID {
			next.Owners = append(next.Owners, owner)
		}
	}
	for _, p := range m.Processes {
		pk := procKey{m.BootID, p.PID, p.StartBootNS}
		if owner, ok := r.owners[pk]; ok && owner != m.Scope {
			return Entry{}, fmt.Errorf("process lifetime cannot be reassigned across applications/tenants")
		}
		for pendingKey, pending := range r.state.PendingAdmissions {
			if pendingKey == key {
				continue
			}
			for _, reserved := range pending.Signed.Manifest.Processes {
				if pending.Signed.Manifest.BootID == m.BootID && reserved.PID == p.PID && reserved.StartBootNS == p.StartBootNS {
					return Entry{}, fmt.Errorf("process lifetime reserved by another pending native admission")
				}
			}
		}
		el := r.observed[observedKey{p.PID, p.StartBootNS, p.CgroupID}]
		if el == nil {
			return Entry{}, fmt.Errorf("process requires independently observed kernel generation")
		}
		o := el.Value.(observedItem).value
		if boot < o.EventBootNS || boot-o.EventBootNS > uint64(observationAge) {
			return Entry{}, fmt.Errorf("process observation stale")
		}
		if (admission == nil || commit) && r.owners[pk] == (Scope{}) {
			next.Owners = append(next.Owners, Owner{BootID: m.BootID, PID: p.PID, StartBootNS: p.StartBootNS, Scope: m.Scope})
		}
	}
	if len(next.Owners) > maxOwners || len(next.Entries) > maxScopes {
		return Entry{}, fmt.Errorf("identity scope/process capacity reached")
	}
	entry := Entry{Signed: s, AppliedAt: now, AppliedBootNS: boot}
	if admission != nil && !commit {
		admission.PreparedAt, admission.PreparedBootNS = now, boot
		next.PendingAdmissions[key] = cloneNativeAdmission(*admission)
	} else {
		if admission != nil {
			entry.NativeAdmissionTransaction, entry.NativeAdmissionBindingDigest = admission.TransactionID, admission.BindingDigest
			delete(next.PendingAdmissions, key)
		}
		next.Entries[key] = entry
	}
	next.Hash = stateHash(next)
	save := r.save
	if admission != nil && r.saveNativeAdmission != nil {
		save = r.saveNativeAdmission
	}
	if err := save(next); err != nil {
		r.stateErr = err
		return Entry{}, err
	}
	r.state = next
	r.indexOwners()
	if entry.NativeAdmissionTransaction != "" {
		r.nativeAdmissionIDs.Store(entry.NativeAdmissionTransaction, struct{}{})
	}
	if admission != nil && !commit {
		return Entry{}, nil
	}
	return cloneEntry(entry), nil
}

func (r *Registry) bindExistingNativeEntryLocked(key string, old Entry, signed SignedManifest, admission NativeAdmission, commit bool) (Entry, error) {
	pending, exists := r.state.PendingAdmissions[key]
	if commit {
		if !exists || pending.TransactionID != admission.TransactionID || pending.BindingDigest != admission.BindingDigest || Hash(pending.Signed) != Hash(signed) {
			return Entry{}, fmt.Errorf("matching prepared native admission required")
		}
	} else if exists {
		if pending.TransactionID == admission.TransactionID && pending.BindingDigest == admission.BindingDigest && Hash(pending.Signed) == Hash(signed) {
			return cloneEntry(old), nil
		}
		return Entry{}, fmt.Errorf("different native admission already pending for scope")
	}
	next := cloneRegistryState(r.state, r.cfg.BootID)
	next.Revision++
	if next.Revision == 0 {
		return Entry{}, fmt.Errorf("identity revision exhausted")
	}
	if commit {
		old.NativeAdmissionTransaction = admission.TransactionID
		old.NativeAdmissionBindingDigest = admission.BindingDigest
		next.Entries[key] = old
		delete(next.PendingAdmissions, key)
	} else {
		boot, err := r.bootNow()
		if err != nil {
			return Entry{}, err
		}
		admission.Signed = cloneSigned(signed)
		admission.PreparedAt = r.now().UTC()
		admission.PreparedBootNS = boot
		next.PendingAdmissions[key] = cloneNativeAdmission(admission)
	}
	if err := r.save(next); err != nil {
		r.stateErr = err
		return Entry{}, err
	}
	r.state = next
	if commit {
		r.nativeAdmissionIDs.Store(admission.TransactionID, struct{}{})
		return cloneEntry(old), nil
	}
	return cloneEntry(old), nil
}

func cloneRegistryState(state diskState, bootID string) diskState {
	next := diskState{Version: state.Version, Revision: state.Revision, Entries: make(map[string]Entry, len(state.Entries)), ReplicaModes: cloneLegacyReplicaFences(state.ReplicaModes), PendingAdmissions: make(map[string]NativeAdmission, len(state.PendingAdmissions))}
	for key, entry := range state.Entries {
		next.Entries[key] = cloneEntry(entry)
	}
	for key, pending := range state.PendingAdmissions {
		next.PendingAdmissions[key] = cloneNativeAdmission(pending)
	}
	for _, owner := range state.Owners {
		if owner.BootID == bootID {
			next.Owners = append(next.Owners, owner)
		}
	}
	return next
}

func cloneEntry(e Entry) Entry { e.Signed = cloneSigned(e.Signed); return e }

type Status struct {
	NativeObserved        int           `json:"native_observed"`
	NativeObservationLoss bool          `json:"native_observation_loss"`
	NodeID                string        `json:"node_id"`
	BootID                string        `json:"boot_id"`
	Revision              uint64        `json:"revision"`
	Entries               []Entry       `json:"entries"`
	Observed              []Observation `json:"observed"`
	Error                 string        `json:"error,omitempty"`
}

func (r *Registry) Status() Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := Status{NativeObserved: len(r.nativeObserved), NativeObservationLoss: r.nativeObservationLoss, NodeID: r.cfg.NodeID, BootID: r.cfg.BootID, Revision: r.state.Revision, Entries: []Entry{}, Observed: []Observation{}}
	if r.stateErr != nil {
		s.Error = r.stateErr.Error()
	}
	if r.closed {
		s.Error = "registry closed"
	}
	keys := []string{}
	for key := range r.state.Entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		s.Entries = append(s.Entries, cloneEntry(r.state.Entries[key]))
	}
	for el := r.lru.Front(); el != nil; el = el.Next() {
		s.Observed = append(s.Observed, el.Value.(observedItem).value)
	}
	return s
}

func (r *Registry) indexOwners() {
	r.owners = map[procKey]Scope{}
	r.ownedPIDs = map[uint32]bool{}
	for _, o := range r.state.Owners {
		if o.BootID == r.cfg.BootID {
			r.owners[procKey{o.BootID, o.PID, o.StartBootNS}] = o.Scope
			r.ownedPIDs[o.PID] = true
		}
	}
}
