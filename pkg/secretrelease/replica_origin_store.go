package secretrelease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

const MaxReplicaOriginStoreRecords = 4096
const MaxReplicaOriginStoreLifetimes = 2048
const maxReplicaOriginStoreBytes = 16 << 20
const maxReplicaOriginBorrowedUses = 128

type ReplicaOriginKey struct {
	PublicKey   ed25519.PublicKey `json:"public_key"`
	NotBefore   time.Time         `json:"not_before"`
	NotAfter    time.Time         `json:"not_after"`
	RetiredAt   time.Time         `json:"retired_at,omitempty"`
	MaxValidity time.Duration     `json:"max_validity"`
}
type ReplicaOriginFloor struct {
	Target                   workloadidentity.ReplicaTarget `json:"target"`
	RoleEpoch                uint64                         `json:"role_epoch"`
	Generation               uint64                         `json:"generation"`
	GenerationApprovalDigest string                         `json:"generation_approval_digest"`
	DeploymentDigest         string                         `json:"deployment_digest"`
	ConfinementFloorDigest   string                         `json:"confinement_floor_digest"`
	UID                      uint32                         `json:"uid"`
	GID                      uint32                         `json:"gid"`
	CgroupIDs                []uint64                       `json:"cgroup_ids"`
	HelperSHA256             string                         `json:"helper_sha256"`
	AppSHA256                string                         `json:"app_sha256"`
	HostNamespaces           HostNamespaces                 `json:"host_namespaces"`
	LauncherSigner           string                         `json:"launcher_signer"`
	AdmissionSigner          string                         `json:"admission_signer"`
}
type ReplicaOriginStoreConfig struct {
	Directory     string                      `json:"directory,omitempty"`
	NodeID        string                      `json:"node_id,omitempty"`
	BootID        string                      `json:"boot_id,omitempty"`
	LauncherKeys  map[string]ReplicaOriginKey `json:"launcher_keys"`
	AdmissionKeys map[string]ReplicaOriginKey `json:"admission_keys"`
	Floors        []ReplicaOriginFloor        `json:"floors"`
}
type ReplicaOriginRecord struct {
	Admission           SignedReplicaConfinementAdmissionV3 `json:"admission"`
	Origin              SignedReplicaLaunchOriginV3         `json:"origin"`
	AdmissionAcceptedAt time.Time                           `json:"admission_accepted_at"`
	OriginAcceptedAt    time.Time                           `json:"origin_accepted_at"`
}
type ReplicaOriginStoreEvent struct {
	Revision     uint64          `json:"revision"`
	PreviousHash string          `json:"previous_hash"`
	Hash         string          `json:"hash"`
	Kind         string          `json:"kind"`
	Payload      json.RawMessage `json:"payload"`
	AcceptedAt   time.Time       `json:"accepted_at"`
}
type ReplicaOriginStoreState struct {
	Version  int                       `json:"version"`
	Instance string                    `json:"instance"`
	NodeID   string                    `json:"node_id"`
	BootID   string                    `json:"boot_id"`
	Revision uint64                    `json:"revision"`
	Hash     string                    `json:"hash"`
	Events   []ReplicaOriginStoreEvent `json:"events"`
}
type replicaOriginDisk interface {
	check() error
	write([]byte) error
	initialize() error
	close(bool) error
}
type replicaOriginUse struct {
	cancel   context.CancelFunc
	done     context.Context
	deadline time.Time
}
type ReplicaOriginStore struct {
	mu               sync.Mutex
	cfg              ReplicaOriginStoreConfig
	disk             replicaOriginDisk
	state            ReplicaOriginStoreState
	records          map[string]ReplicaOriginRecord
	owners, sessions map[string]string
	active           map[uint64]replicaOriginUse
	serial           uint64
	changed          chan struct{}
	failed           error
	stopping, closed bool
	observedAt       time.Time
	now              func() time.Time
}

func replicaOriginStateGenesis(s ReplicaOriginStoreState) string {
	raw, _ := json.Marshal(struct {
		Version                  int
		Instance, NodeID, BootID string
	}{s.Version, s.Instance, s.NodeID, s.BootID})
	h := sha256.Sum256(append([]byte("xhelix.replica.origin-store.genesis.v3\x00"), raw...))
	return hex.EncodeToString(h[:])
}
func replicaOriginEventHash(instance string, e ReplicaOriginStoreEvent) string {
	e.Hash = ""
	raw, _ := json.Marshal(e)
	h := sha256.Sum256(append([]byte("xhelix.replica.origin-store.event.v3\x00"+instance+"\x00"), raw...))
	return hex.EncodeToString(h[:])
}
func cloneReplicaOriginConfig(cfg ReplicaOriginStoreConfig) (ReplicaOriginStoreConfig, error) {
	if !nativeGrantV3Text(cfg.NodeID, 128) || !validBoot(cfg.BootID) || len(cfg.LauncherKeys) == 0 || len(cfg.LauncherKeys) > 128 || len(cfg.AdmissionKeys) == 0 || len(cfg.AdmissionKeys) > 128 || len(cfg.Floors) == 0 || len(cfg.Floors) > 1024 {
		return cfg, fmt.Errorf("bounded exact native origin configuration required")
	}
	// Bound typed caller-controlled leaves before allocating canonical JSON.
	if len(cfg.Directory) > 4096 || !utf8.ValidString(cfg.Directory) {
		return cfg, fmt.Errorf("origin directory exceeds bound")
	}
	for _, all := range []map[string]ReplicaOriginKey{cfg.LauncherKeys, cfg.AdmissionKeys} {
		for name, k := range all {
			if !nativeGrantV3Text(name, 128) || len(k.PublicKey) != ed25519.PublicKeySize {
				return cfg, fmt.Errorf("bounded origin key required")
			}
		}
	}
	for _, f := range cfg.Floors {
		if len(f.CgroupIDs) == 0 || len(f.CgroupIDs) > 256 || !nativeGrantV3Text(f.Target.NodeID, 128) || !nativeGrantV3Text(f.Target.Scope.Organization, 256) || !nativeGrantV3Text(f.Target.Scope.Tenant, 256) || !nativeGrantV3Text(f.Target.Scope.Application, 256) || !nativeGrantV3Text(f.Target.Scope.Role, 128) || len(f.Target.BootID) != 36 || !nativeGrantV3Text(f.LauncherSigner, 128) || !nativeGrantV3Text(f.AdmissionSigner, 128) || !hexValue(f.GenerationApprovalDigest, 64) || !hexValue(f.ConfinementFloorDigest, 64) || len(f.DeploymentDigest) != 71 || !hexValue(f.HelperSHA256, 64) || !hexValue(f.AppSHA256, 64) {
			return cfg, fmt.Errorf("bounded origin floor required")
		}
	}
	raw, e := json.Marshal(cfg)
	if e != nil || len(raw) > 4<<20 {
		return cfg, fmt.Errorf("origin trust configuration exceeds budget")
	}
	var out ReplicaOriginStoreConfig
	if e = json.Unmarshal(raw, &out); e != nil {
		return cfg, e
	}
	keys := map[string]int{}
	for group, all := range []map[string]ReplicaOriginKey{out.LauncherKeys, out.AdmissionKeys} {
		for name, k := range all {
			if !nativeGrantV3Text(name, 128) || len(k.PublicKey) != ed25519.PublicKeySize || !replicaOriginKeyTimes(k) || k.MaxValidity <= 0 || k.MaxValidity > MaxReplicaOriginV3Lifetime {
				return cfg, fmt.Errorf("invalid bounded origin authority")
			}
			rawKey := string(k.PublicKey)
			if previous, ok := keys[rawKey]; ok && previous != group {
				return cfg, fmt.Errorf("launcher and admission key material must be independent")
			}
			keys[rawKey] = group
		}
	}
	totalCG := 0
	for _, f := range out.Floors {
		if f.Target.NodeID != cfg.NodeID || f.Target.BootID != cfg.BootID || len(f.CgroupIDs) == 0 || len(f.CgroupIDs) > 256 || !hexValue(f.HelperSHA256, 64) || !hexValue(f.AppSHA256, 64) || f.HostNamespaces.PID == 0 || f.HostNamespaces.Cgroup == 0 || f.HostNamespaces.User == 0 || f.HostNamespaces.Mount == 0 || f.LauncherSigner == f.AdmissionSigner {
			return cfg, fmt.Errorf("exact origin floor required")
		}
		id := ReplicaNativeIdentityV3{Target: f.Target, RoleEpoch: f.RoleEpoch, Generation: f.Generation, GenerationApprovalDigest: f.GenerationApprovalDigest, DeploymentDigest: f.DeploymentDigest, BindingID: fmt.Sprintf("%064d", 1), LifetimeAdmissionDigest: fmt.Sprintf("%064d", 2), Process: workloadidentity.ProcessRef{PID: 2, StartBootNS: 1, CgroupID: f.CgroupIDs[0]}, StartTicks: 1, SessionNonce: fmt.Sprintf("%064d", 3), UID: f.UID, GID: f.GID, ConfinementFloorDigest: f.ConfinementFloorDigest}
		if id.validate() != nil {
			return cfg, fmt.Errorf("invalid origin floor tuple")
		}
		if _, ok := out.LauncherKeys[f.LauncherSigner]; !ok {
			return cfg, fmt.Errorf("unknown floor launcher")
		}
		if _, ok := out.AdmissionKeys[f.AdmissionSigner]; !ok {
			return cfg, fmt.Errorf("unknown floor admission issuer")
		}
		for i, cg := range f.CgroupIDs {
			if cg == 0 || i > 0 && cg <= f.CgroupIDs[i-1] {
				return cfg, fmt.Errorf("canonical bounded origin cgroups required")
			}
		}
		totalCG += len(f.CgroupIDs)
	}
	if totalCG > 16384 {
		return cfg, fmt.Errorf("origin floor cgroup budget exceeded")
	}
	return out, nil
}
func replicaOriginKeyTimes(k ReplicaOriginKey) bool {
	_, a := k.NotBefore.Zone()
	_, b := k.NotAfter.Zone()
	_, c := k.RetiredAt.Zone()
	return !k.NotBefore.IsZero() && !k.NotAfter.IsZero() && a == 0 && b == 0 && k.NotAfter.After(k.NotBefore) && k.NotAfter.Sub(k.NotBefore) <= 366*24*time.Hour && (k.RetiredAt.IsZero() || c == 0 && !k.RetiredAt.Before(k.NotBefore) && !k.RetiredAt.After(k.NotAfter))
}
func replicaOriginKeyActive(k ReplicaOriginKey, at time.Time) bool {
	return !at.Before(k.NotBefore) && at.Before(k.NotAfter) && (k.RetiredAt.IsZero() || at.Before(k.RetiredAt))
}
func (s *ReplicaOriginStore) floor(id ReplicaNativeIdentityV3) (ReplicaOriginFloor, error) {
	for _, f := range s.cfg.Floors {
		if f.Target == id.Target && f.RoleEpoch == id.RoleEpoch && f.Generation == id.Generation && f.GenerationApprovalDigest == id.GenerationApprovalDigest && f.DeploymentDigest == id.DeploymentDigest && f.ConfinementFloorDigest == id.ConfinementFloorDigest && f.UID == id.UID && f.GID == id.GID {
			n := sort.Search(len(f.CgroupIDs), func(i int) bool { return f.CgroupIDs[i] >= id.Process.CgroupID })
			if n < len(f.CgroupIDs) && f.CgroupIDs[n] == id.Process.CgroupID {
				return f, nil
			}
		}
	}
	return ReplicaOriginFloor{}, fmt.Errorf("origin tuple exceeds exact protected floor")
}
func (s *ReplicaOriginStore) verifyAdmission(a SignedReplicaConfinementAdmissionV3, at time.Time) error {
	f, e := s.floor(a.Admission.Identity)
	if e != nil {
		return e
	}
	k, ok := s.cfg.AdmissionKeys[a.Signer]
	if !ok || a.Signer != f.AdmissionSigner || !replicaOriginKeyActive(k, at) || a.Admission.IssuedAt.Before(k.NotBefore) || a.Admission.ExpiresAt.Sub(a.Admission.IssuedAt) > k.MaxValidity {
		return fmt.Errorf("origin admission authority inactive or out of delegation")
	}
	return VerifyReplicaConfinementAdmissionV3(a, k.PublicKey, at)
}
func (s *ReplicaOriginStore) verifyOrigin(o SignedReplicaLaunchOriginV3, record ReplicaOriginRecord, at time.Time) error {
	f, e := s.floor(o.Origin.Identity)
	if e != nil {
		return e
	}
	k, ok := s.cfg.LauncherKeys[o.Signer]
	if !ok || o.Signer != f.LauncherSigner || !replicaOriginKeyActive(k, at) || o.Origin.IssuedAt.Before(k.NotBefore) || o.Origin.ExpiresAt.Sub(o.Origin.IssuedAt) > k.MaxValidity {
		return fmt.Errorf("launcher authority inactive or out of delegation")
	}
	if o.Origin.Evidence.HelperSHA256 != f.HelperSHA256 || o.Origin.Evidence.AppSHA256 != f.AppSHA256 || o.Origin.Evidence.HostNamespaces != f.HostNamespaces {
		return fmt.Errorf("launcher evidence differs from protected floor")
	}
	if e = VerifyReplicaLaunchOriginV3(o, k.PublicKey, at); e != nil {
		return e
	}
	if e = s.verifyAdmission(record.Admission, record.AdmissionAcceptedAt); e != nil {
		return e
	}
	if e = MatchReplicaOriginAdmissionV3(o, record.Admission); e != nil {
		return e
	}
	// Both independent signatures must be current when first admitting origin.
	ak := s.cfg.AdmissionKeys[record.Admission.Signer]
	if !replicaOriginKeyActive(ak, at) {
		return fmt.Errorf("original admission authority retired before origin acceptance")
	}
	return nil
}
func (s *ReplicaOriginStore) lock(ctx context.Context) error {
	if s == nil || ctx == nil {
		return fmt.Errorf("actual origin store and context required")
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		if s.mu.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
func (s *ReplicaOriginStore) fail(e error) {
	if s.failed == nil {
		s.failed = e
	}
	for _, use := range s.active {
		use.cancel()
	}
}
func (s *ReplicaOriginStore) usable() error {
	if s.closed || s.stopping || s.failed != nil {
		return fmt.Errorf("origin store unavailable: %v", s.failed)
	}
	if e := s.disk.check(); e != nil {
		s.fail(e)
		return e
	}
	now := s.now().UTC()
	for _, use := range s.active {
		if use.done.Err() == context.DeadlineExceeded && use.deadline.After(s.observedAt) {
			s.observedAt = use.deadline
		}
	}
	if now.Before(s.observedAt) {
		e := fmt.Errorf("origin clock precedes retained high-water")
		s.fail(e)
		return e
	}
	s.observedAt = now
	return nil
}
func OpenReplicaOriginStore(cfg ReplicaOriginStoreConfig) (*ReplicaOriginStore, error) {
	cfg, e := cloneReplicaOriginConfig(cfg)
	if e != nil {
		return nil, e
	}
	disk, raw, fresh, e := openReplicaOriginDisk(cfg.Directory)
	if e != nil {
		return nil, e
	}
	s := &ReplicaOriginStore{cfg: cfg, disk: disk, records: map[string]ReplicaOriginRecord{}, owners: map[string]string{}, sessions: map[string]string{}, active: map[uint64]replicaOriginUse{}, changed: make(chan struct{}), now: time.Now}
	success := false
	defer func() {
		if !success {
			_ = disk.close(false)
		}
	}()
	if fresh {
		var instance [32]byte
		if _, e = rand.Read(instance[:]); e != nil {
			return nil, e
		}
		s.state = ReplicaOriginStoreState{Version: 3, Instance: hex.EncodeToString(instance[:]), NodeID: cfg.NodeID, BootID: cfg.BootID, Revision: 1, Events: []ReplicaOriginStoreEvent{}}
		s.state.Hash = replicaOriginStateGenesis(s.state)
		encoded, _ := json.Marshal(s.state)
		if e = disk.write(encoded); e != nil {
			return nil, e
		}
		if e = disk.initialize(); e != nil {
			return nil, e
		}
	} else {
		if e = s.replay(raw); e != nil {
			return nil, e
		}
	}
	success = true
	return s, nil
}
func (s *ReplicaOriginStore) Identity() (string, string) {
	if s == nil {
		return "", ""
	}
	return s.cfg.NodeID, s.cfg.BootID
}
func (s *ReplicaOriginStore) CheckContext(ctx context.Context) error {
	if e := s.lock(ctx); e != nil {
		return e
	}
	defer s.mu.Unlock()
	return s.usable()
}
func (s *ReplicaOriginStore) StateContext(ctx context.Context) (ReplicaOriginStoreState, error) {
	if e := s.lock(ctx); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	raw, _ := json.Marshal(s.state)
	var out ReplicaOriginStoreState
	e := json.Unmarshal(raw, &out)
	return out, e
}
func (s *ReplicaOriginStore) replay(raw []byte) error {
	if len(raw) == 0 || len(raw) > maxReplicaOriginStoreBytes || !utf8.Valid(raw) {
		return fmt.Errorf("bounded UTF8 origin checkpoint required")
	}
	var saved ReplicaOriginStoreState
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&saved); e != nil {
		return e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing origin checkpoint data")
	}
	canonical, _ := json.Marshal(saved)
	if !bytes.Equal(canonical, raw) || saved.Version != 3 || !hexValue(saved.Instance, 64) || saved.NodeID != s.cfg.NodeID || saved.BootID != s.cfg.BootID || saved.Events == nil || len(saved.Events) > MaxReplicaOriginStoreRecords {
		return fmt.Errorf("canonical affine native origin checkpoint required")
	}
	s.state = ReplicaOriginStoreState{Version: 3, Instance: saved.Instance, NodeID: saved.NodeID, BootID: saved.BootID, Revision: 1, Events: []ReplicaOriginStoreEvent{}}
	s.state.Hash = replicaOriginStateGenesis(s.state)
	for _, event := range saved.Events {
		_, zone := event.AcceptedAt.Zone()
		if zone != 0 || event.Revision != s.state.Revision+1 || event.PreviousHash != s.state.Hash || event.Hash != replicaOriginEventHash(s.state.Instance, event) || event.AcceptedAt.IsZero() || event.AcceptedAt.Before(s.observedAt) {
			return fmt.Errorf("origin history chain/time invalid")
		}
		if e := s.transition(event); e != nil {
			return e
		}
		s.state.Events = append(s.state.Events, event)
		s.state.Revision = event.Revision
		s.state.Hash = event.Hash
		s.observedAt = event.AcceptedAt
	}
	if s.observedAt.After(s.now().UTC()) {
		return fmt.Errorf("origin checkpoint clock is in the future")
	}
	if s.state.Revision != saved.Revision || s.state.Hash != saved.Hash {
		return fmt.Errorf("origin checkpoint lacks exact signed history")
	}
	return nil
}
func (s *ReplicaOriginStore) transition(e ReplicaOriginStoreEvent) error {
	switch e.Kind {
	case "admission":
		a, err := DecodeReplicaConfinementAdmissionV3(e.Payload)
		if err != nil {
			return err
		}
		if err = s.verifyAdmission(a, e.AcceptedAt); err != nil {
			return err
		}
		p := a.Admission
		if p.Fence.StoreInstance != s.state.Instance || p.Fence.ExpectedRevision != s.state.Revision || p.Fence.ExpectedHash != s.state.Hash {
			return fmt.Errorf("origin admission head changed")
		}
		id := p.Identity
		birth := fmt.Sprintf("%s/%d/%d", id.Target.BootID, id.Process.PID, id.Process.StartBootNS)
		if _, ok := s.records[id.BindingID]; ok {
			return fmt.Errorf("origin binding ID already retained")
		}
		if _, ok := s.owners[birth]; ok {
			return fmt.Errorf("origin lifetime already retained")
		}
		if _, ok := s.sessions[id.SessionNonce]; ok {
			return fmt.Errorf("origin session already retained")
		}
		if len(s.records) >= MaxReplicaOriginStoreLifetimes {
			return fmt.Errorf("origin lifetime capacity exhausted")
		}
		s.records[id.BindingID] = ReplicaOriginRecord{Admission: a, AdmissionAcceptedAt: e.AcceptedAt}
		s.owners[birth] = id.BindingID
		s.sessions[id.SessionNonce] = id.BindingID
	case "origin":
		o, err := DecodeReplicaLaunchOriginV3(e.Payload)
		if err != nil {
			return err
		}
		id := o.Origin.Identity
		record, ok := s.records[id.BindingID]
		if !ok || record.Origin.Origin.Version != 0 {
			return fmt.Errorf("origin missing prior admission or already retained")
		}
		if err = s.verifyOrigin(o, record, e.AcceptedAt); err != nil {
			return err
		}
		record.Origin = o
		record.OriginAcceptedAt = e.AcceptedAt
		s.records[id.BindingID] = record
	case "clock":
		var at time.Time
		if err := json.Unmarshal(e.Payload, &at); err != nil || !at.Equal(e.AcceptedAt) {
			return fmt.Errorf("invalid retained origin clock")
		}
	default:
		return fmt.Errorf("unknown origin history event")
	}
	return nil
}
func (s *ReplicaOriginStore) append(kind string, payload []byte) error {
	if len(s.state.Events) >= MaxReplicaOriginStoreRecords || s.state.Revision == ^uint64(0) {
		return fmt.Errorf("origin history capacity exhausted")
	}
	event := ReplicaOriginStoreEvent{Revision: s.state.Revision + 1, PreviousHash: s.state.Hash, Kind: kind, Payload: payload, AcceptedAt: s.observedAt}
	event.Hash = replicaOriginEventHash(s.state.Instance, event)
	// Validate on a private copy before any actual state or custody mutation.
	next := ReplicaOriginStore{cfg: s.cfg, state: s.state}
	next.records = make(map[string]ReplicaOriginRecord, len(s.records))
	for k, v := range s.records {
		next.records[k] = v
	}
	next.owners = make(map[string]string, len(s.owners))
	for k, v := range s.owners {
		next.owners[k] = v
	}
	next.sessions = make(map[string]string, len(s.sessions))
	for k, v := range s.sessions {
		next.sessions[k] = v
	}
	if e := next.transition(event); e != nil {
		return e
	}
	next.state = s.state
	next.state.Events = append(append([]ReplicaOriginStoreEvent(nil), s.state.Events...), event)
	next.state.Revision = event.Revision
	next.state.Hash = event.Hash
	raw, e := json.Marshal(next.state)
	if e != nil || len(raw) > maxReplicaOriginStoreBytes {
		return fmt.Errorf("origin durable byte budget exceeded")
	}
	if e = s.disk.write(raw); e != nil {
		s.fail(e)
		return e
	}
	s.state = next.state
	s.records = next.records
	s.owners = next.owners
	s.sessions = next.sessions
	return nil
}
func (s *ReplicaOriginStore) ApplyAdmission(ctx context.Context, a SignedReplicaConfinementAdmissionV3) (ReplicaOriginStoreState, error) {
	if e := a.Admission.validate(a.Admission.IssuedAt); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	if !nativeGrantV3Text(a.Signer, 128) || len(a.Signature) != 88 {
		return ReplicaOriginStoreState{}, fmt.Errorf("bounded admission envelope required")
	}
	raw, e := json.Marshal(a)
	if e != nil {
		return ReplicaOriginStoreState{}, e
	}
	a, e = DecodeReplicaConfinementAdmissionV3(raw)
	if e != nil {
		return ReplicaOriginStoreState{}, e
	}
	if e = s.lock(ctx); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	defer s.mu.Unlock()
	if e = s.usable(); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	if record, ok := s.records[a.Admission.Identity.BindingID]; ok {
		left, _ := json.Marshal(record.Admission)
		if bytes.Equal(left, raw) {
			return s.cloneState(), nil
		}
		return ReplicaOriginStoreState{}, fmt.Errorf("different admission cannot replace retained identity")
	}
	if e = s.append("admission", raw); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	return s.cloneState(), nil
}
func (s *ReplicaOriginStore) ApplyOrigin(ctx context.Context, o SignedReplicaLaunchOriginV3) (ReplicaOriginStoreState, error) {
	if e := o.Origin.validate(o.Origin.IssuedAt); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	if !nativeGrantV3Text(o.Signer, 128) || len(o.Signature) != 88 {
		return ReplicaOriginStoreState{}, fmt.Errorf("bounded origin envelope required")
	}
	raw, e := json.Marshal(o)
	if e != nil {
		return ReplicaOriginStoreState{}, e
	}
	o, e = DecodeReplicaLaunchOriginV3(raw)
	if e != nil {
		return ReplicaOriginStoreState{}, e
	}
	if e = s.lock(ctx); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	defer s.mu.Unlock()
	if e = s.usable(); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	if record, ok := s.records[o.Origin.Identity.BindingID]; ok && record.Origin.Origin.Version != 0 {
		left, _ := json.Marshal(record.Origin)
		if bytes.Equal(left, raw) {
			return s.cloneState(), nil
		}
		return ReplicaOriginStoreState{}, fmt.Errorf("different origin cannot replace retained evidence")
	}
	if e = s.append("origin", raw); e != nil {
		return ReplicaOriginStoreState{}, e
	}
	return s.cloneState(), nil
}
func (s *ReplicaOriginStore) cloneState() ReplicaOriginStoreState {
	raw, _ := json.Marshal(s.state)
	var out ReplicaOriginStoreState
	_ = json.Unmarshal(raw, &out)
	return out
}
func (s *ReplicaOriginStore) currentRecord(record ReplicaOriginRecord, at time.Time) (time.Time, error) {
	if record.Origin.Origin.Version != 3 {
		return time.Time{}, fmt.Errorf("accepted native origin missing")
	}
	f, e := s.floor(record.Origin.Origin.Identity)
	if e != nil {
		return time.Time{}, e
	}
	if record.Admission.Signer != f.AdmissionSigner || record.Origin.Signer != f.LauncherSigner {
		return time.Time{}, fmt.Errorf("current origin floor authority differs")
	}
	deadline := time.Time{}
	for _, k := range []ReplicaOriginKey{s.cfg.AdmissionKeys[record.Admission.Signer], s.cfg.LauncherKeys[record.Origin.Signer]} {
		if !replicaOriginKeyActive(k, at) {
			return time.Time{}, fmt.Errorf("required origin authority retired or expired")
		}
		if deadline.IsZero() || k.NotAfter.Before(deadline) {
			deadline = k.NotAfter
		}
		if !k.RetiredAt.IsZero() && k.RetiredAt.Before(deadline) {
			deadline = k.RetiredAt
		}
	}
	return deadline, nil
}
func (s *ReplicaOriginStore) withOrigin(ctx context.Context, binding, digest string, action func(context.Context, ReplicaOriginRecord) error) error {
	if !hexValue(binding, 64) || !hexValue(digest, 64) || action == nil {
		return fmt.Errorf("exact origin borrow and callback required")
	}
	if e := s.lock(ctx); e != nil {
		return e
	}
	if e := s.usable(); e != nil {
		s.mu.Unlock()
		return e
	}
	record, ok := s.records[binding]
	if !ok || HashReplicaLaunchOriginV3(record.Origin) != digest {
		s.mu.Unlock()
		return fmt.Errorf("accepted origin differs from current lease")
	}
	deadline, e := s.currentRecord(record, s.observedAt)
	if e != nil {
		s.mu.Unlock()
		return e
	}
	if len(s.active) >= maxReplicaOriginBorrowedUses || s.serial == ^uint64(0) {
		s.mu.Unlock()
		return fmt.Errorf("origin joined-use capacity exhausted")
	}
	child, cancel := context.WithDeadline(ctx, deadline)
	s.serial++
	serial := s.serial
	actualDeadline, _ := child.Deadline()
	s.active[serial] = replicaOriginUse{cancel: cancel, done: child, deadline: actualDeadline}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if !time.Now().Before(actualDeadline) && actualDeadline.After(s.observedAt) {
			s.observedAt = actualDeadline
		}
		cancel()
		delete(s.active, serial)
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
	}()
	record.Origin.Origin.Evidence.SupplementaryGroups = append([]uint32{}, record.Origin.Origin.Evidence.SupplementaryGroups...)
	stable := replicaOriginBorrowContext{Context: child, caller: ctx, store: s, serial: serial, binding: binding, digest: digest}
	if e = stable.Err(); e != nil {
		return e
	}
	if e = action(stable, record); e != nil {
		return e
	}
	return stable.Err()
}

type replicaOriginBorrowContext struct {
	context.Context
	caller          context.Context
	store           *ReplicaOriginStore
	serial          uint64
	binding, digest string
}

func (c replicaOriginBorrowContext) Err() error {
	if e := c.caller.Err(); e != nil {
		return e
	}
	if deadline, ok := c.Context.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if e := c.Context.Err(); e != nil {
		return e
	}
	if c.store == nil {
		return fmt.Errorf("actual joined origin owner required")
	}
	// The child and caller are original pre-physical contexts: neither invokes
	// this checker recursively. Active membership fences escaped callback uses.
	s := c.store
	if e := s.lock(c.Context); e != nil {
		return e
	}
	defer s.mu.Unlock()
	if e := s.usable(); e != nil {
		return e
	}
	if _, ok := s.active[c.serial]; !ok {
		return fmt.Errorf("origin callback has joined")
	}
	record, ok := s.records[c.binding]
	if !ok || HashReplicaLaunchOriginV3(record.Origin) != c.digest {
		return fmt.Errorf("retained origin changed")
	}
	if _, e := s.currentRecord(record, s.observedAt); e != nil {
		return e
	}
	if e := c.caller.Err(); e != nil {
		return e
	}
	if deadline, ok := c.Context.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}

func (s *ReplicaOriginStore) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if e := s.lock(ctx); e != nil {
		return e
	}
	for {
		if s.closed {
			e := s.failed
			s.mu.Unlock()
			return e
		}
		s.stopping = true
		for _, use := range s.active {
			use.cancel()
		}
		if len(s.active) == 0 {
			break
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
		if e := s.lock(ctx); e != nil {
			return e
		}
	}
	defer s.mu.Unlock()
	if s.failed == nil {
		if e := s.disk.check(); e != nil {
			s.fail(e)
		} else {
			now := s.now().UTC()
			if now.Before(s.observedAt) {
				s.fail(fmt.Errorf("origin close clock precedes observed high-water"))
			} else if now.After(s.observedAt) || len(s.state.Events) == 0 || now.After(s.state.Events[len(s.state.Events)-1].AcceptedAt) {
				s.observedAt = now
				raw, _ := json.Marshal(now)
				if e = s.append("clock", raw); e != nil {
					s.fail(e)
				}
			}
		}
	}
	e := s.disk.close(s.failed == nil)
	s.closed = true
	s.failed = errors.Join(s.failed, e)
	return s.failed
}
