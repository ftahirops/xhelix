package workloadidentity

// This ledger authenticates signed intent only. It neither selects identity
// mode nor grants native access, kernel provenance or baseline learnability.
// Migration and the common registry/confinement fence are separate prerequisites.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const MaxReplicaStoreRecords = 8192
const MaxReplicaStoreBindings = 16384
const MaxReplicaStoreRoles = 1024
const MaxActiveReplicasPerRole = 64

type ReplicaStoreConfig struct {
	Directory, NodeID, BootID string
	Policy                    ReplicaTrustPolicy
}
type ReplicaStoreRecord struct {
	Revision     uint64          `json:"revision"`
	PreviousHash string          `json:"previous_hash"`
	Kind         string          `json:"kind"`
	Payload      json.RawMessage `json:"payload"`
	AppliedAt    time.Time       `json:"applied_at"`
	Hash         string          `json:"hash"`
}
type ReplicaStoreSnapshot struct {
	Version  int                  `json:"version"`
	Instance string               `json:"instance"`
	NodeID   string               `json:"node_id"`
	BootID   string               `json:"boot_id"`
	Revision uint64               `json:"revision"`
	Hash     string               `json:"hash"`
	Records  []ReplicaStoreRecord `json:"records"`
}
type replicaRoleEntry struct {
	InitialEpoch uint64
	Current      SignedRoleStateV2
	Removed      map[uint64]bool
	Lease        *SignedRoleAuthorizationLeaseV2
}
type replicaBindingEntry struct {
	Initial, Current SignedLifetimeBindingV2
	OriginRole       SignedRoleStateV2
	Lease            *SignedReplicaAuthorizationLeaseV3
}
type replicaStoreView struct {
	roles            map[string]replicaRoleEntry
	generations      map[string]SignedGenerationApprovalV2
	bindings         map[string]replicaBindingEntry
	owners, sessions map[string]string
	migrations       map[string]replicaMigrationEntry
}
type replicaIntent struct {
	ctx              context.Context
	deadline         time.Time
	target           ReplicaTarget
	binding          string
	cancel           context.CancelFunc
	lease, roleLease string
}
type ReplicaStore struct {
	mu               sync.Mutex
	cfg              ReplicaStoreConfig
	disk             *replicaDisk
	state            ReplicaStoreSnapshot
	view             replicaStoreView
	failed           error
	stopping, closed bool
	active           map[uint64]replicaIntent
	nextIntent       uint64
	borrowed         map[uint64]context.CancelFunc
	borrowedChanged  chan struct{}
	observation      atomic.Pointer[replicaObservationProjection]
	// now is an internal test clock, never a caller supplied assertion.
	observedAt time.Time
	now        func() time.Time
}

func newReplicaView() replicaStoreView {
	return replicaStoreView{roles: map[string]replicaRoleEntry{}, generations: map[string]SignedGenerationApprovalV2{}, bindings: map[string]replicaBindingEntry{}, owners: map[string]string{}, sessions: map[string]string{}, migrations: map[string]replicaMigrationEntry{}}
}
func (v replicaStoreView) clone() replicaStoreView {
	return replicaStoreView{maps.Clone(v.roles), maps.Clone(v.generations), maps.Clone(v.bindings), maps.Clone(v.owners), maps.Clone(v.sessions), maps.Clone(v.migrations)}
}
func replicaTargetKey(t ReplicaTarget) string {
	return t.NodeID + "\x00" + t.BootID + "\x00" + t.Scope.key()
}
func replicaOwnerKey(t ReplicaTarget, p ProcessRef) string {
	return fmt.Sprintf("%s/%d/%d", t.BootID, p.PID, p.StartBootNS)
}
func replicaStoreHash(s ReplicaStoreSnapshot) string {
	raw, _ := json.Marshal(struct {
		Version                  int
		Instance, NodeID, BootID string
	}{s.Version, s.Instance, s.NodeID, s.BootID})
	sum := sha256.Sum256(append([]byte("xhelix.replica.store.genesis.v2\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func replicaRecordHash(instance string, r ReplicaStoreRecord) string {
	r.Hash = ""
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(append([]byte("xhelix.replica.store.record.v2\x00"+instance+"\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func replicaStoreDecode(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > replicaStoreByteLimit || !utf8.Valid(raw) {
		return fmt.Errorf("replica ledger JSON bounds")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var scan func(int) error
	scan = func(depth int) error {
		if depth > 48 {
			return fmt.Errorf("replica ledger nesting limit")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					k, e := d.Token()
					if e != nil {
						return e
					}
					key, ok := k.(string)
					if !ok || seen[key] {
						return fmt.Errorf("replica ledger duplicate field")
					}
					seen[key] = true
					if e = scan(depth + 1); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return fmt.Errorf("replica ledger object")
				}
			case '[':
				for d.More() {
					if e := scan(depth + 1); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return fmt.Errorf("replica ledger array")
				}
			default:
				return fmt.Errorf("replica ledger delimiter")
			}
		}
		return nil
	}
	if e := scan(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return fmt.Errorf("replica ledger trailing data")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("replica ledger trailing data")
	}
	// Canonical round trip rejects case-insensitive aliases, duplicate spellings,
	// noncanonical numbers, and omitted checkpoint authority fields.
	canonical, e := json.Marshal(out)
	if e != nil {
		return e
	}
	var compact bytes.Buffer
	if e = json.Compact(&compact, raw); e != nil {
		return e
	}
	if !bytes.Equal(canonical, compact.Bytes()) {
		return fmt.Errorf("replica ledger noncanonical schema")
	}
	return nil
}
func OpenReplicaStore(cfg ReplicaStoreConfig) (*ReplicaStore, error) {
	if !replicaProtocolText(cfg.NodeID, 128) || !validBootID(cfg.BootID) {
		return nil, fmt.Errorf("replica store node/boot required")
	}
	policy, e := cloneReplicaTrustPolicy(cfg.Policy)
	if e != nil {
		return nil, e
	}
	cfg.Policy = policy
	d, raw, e := openReplicaDisk(cfg.Directory)
	if e != nil {
		return nil, e
	}
	r := &ReplicaStore{cfg: cfg, disk: d, view: newReplicaView(), active: map[uint64]replicaIntent{}, borrowed: map[uint64]context.CancelFunc{}, borrowedChanged: make(chan struct{}), now: time.Now}
	fail := func(e error) (*ReplicaStore, error) { d.failed = true; d.release(); return nil, e }
	if len(raw) == 0 {
		var nonce [32]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return fail(e)
		}
		r.state = ReplicaStoreSnapshot{Version: 2, Instance: hex.EncodeToString(nonce[:]), NodeID: cfg.NodeID, BootID: cfg.BootID, Revision: 1, Records: []ReplicaStoreRecord{}}
		r.state.Hash = replicaStoreHash(r.state)
		encoded, _ := json.Marshal(r.state)
		if e = d.write(encoded); e != nil {
			return fail(e)
		}
	} else {
		var stored ReplicaStoreSnapshot
		if e = replicaStoreDecode(raw, &stored); e != nil {
			return fail(e)
		}
		if stored.Version != 2 || stored.NodeID != cfg.NodeID || stored.BootID != cfg.BootID || !replicaStoreHex(stored.Instance) || len(stored.Records) > MaxReplicaStoreRecords {
			return fail(fmt.Errorf("replica store target/version/bounds mismatch"))
		}
		r.state = ReplicaStoreSnapshot{Version: 2, Instance: stored.Instance, NodeID: stored.NodeID, BootID: stored.BootID, Revision: 1, Records: []ReplicaStoreRecord{}}
		r.state.Hash = replicaStoreHash(r.state)
		for _, record := range stored.Records {
			if record.Revision != r.state.Revision+1 || record.PreviousHash != r.state.Hash || record.Hash != replicaRecordHash(stored.Instance, record) || record.AppliedAt.IsZero() || record.AppliedAt.After(r.now().UTC()) || (!r.lastTime().IsZero() && record.AppliedAt.Before(r.lastTime())) {
				return fail(fmt.Errorf("replica store history chain/time invalid"))
			}
			if e = r.transition(&r.view, record.Kind, record.Payload, record.AppliedAt); e != nil {
				return fail(fmt.Errorf("replica signed history invalid: %w", e))
			}
			r.state.Revision = record.Revision
			r.state.Hash = record.Hash
			r.state.Records = append(r.state.Records, record)
		}
		if r.state.Revision != stored.Revision || r.state.Hash != stored.Hash {
			return fail(fmt.Errorf("replica checkpoint head mismatch"))
		}
	}
	r.publishReplicaObservation()
	return r, nil
}
func replicaStoreHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (r *ReplicaStore) lastTime() time.Time {
	if len(r.state.Records) == 0 {
		return time.Time{}
	}
	return r.state.Records[len(r.state.Records)-1].AppliedAt
}
func (r *ReplicaStore) lock(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("replica context required")
	}
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		if r.mu.TryLock() {
			if e := ctx.Err(); e != nil {
				r.mu.Unlock()
				return e
			}
			return nil
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
func (r *ReplicaStore) usable() error {
	if r.closed || r.stopping || r.failed != nil {
		return fmt.Errorf("replica ledger unavailable")
	}
	if e := r.disk.check(); e != nil {
		r.fail(e)
		return e
	}
	r.observeIntentDeadlines()
	now := r.now().UTC()
	if now.Before(r.lastTime()) || now.Before(r.observedAt) {
		e := fmt.Errorf("replica clock precedes observed high-water")
		r.fail(e)
		return e
	}
	r.observedAt = now
	return nil
}
func (r *ReplicaStore) fail(e error) {
	r.failed = e
	r.disk.failed = true
	r.publishReplicaObservation()
	for id, entry := range r.active {
		entry.cancel()
		delete(r.active, id)
	}
}
func (r *ReplicaStore) snapshot() ReplicaStoreSnapshot {
	raw, _ := json.Marshal(r.state)
	var out ReplicaStoreSnapshot
	_ = json.Unmarshal(raw, &out)
	return out
}
func (r *ReplicaStore) Snapshot(ctx context.Context) (ReplicaStoreSnapshot, error) {
	if e := r.lock(ctx); e != nil {
		return ReplicaStoreSnapshot{}, e
	}
	defer r.mu.Unlock()
	if e := r.usable(); e != nil {
		return ReplicaStoreSnapshot{}, e
	}
	r.cancelInvalid(r.observedAt)
	return r.snapshot(), nil
}
func (r *ReplicaStore) apply(ctx context.Context, kind string, input any) (ReplicaStoreSnapshot, error) {
	if e := r.lock(ctx); e != nil {
		return ReplicaStoreSnapshot{}, e
	}
	defer r.mu.Unlock()
	if e := r.usable(); e != nil {
		return ReplicaStoreSnapshot{}, e
	}
	now := r.observedAt
	// Verify and bound typed input before serializing or cloning caller slices.
	if e := r.verifyInput(kind, input, now); e != nil {
		return ReplicaStoreSnapshot{}, e
	}
	raw, e := json.Marshal(input)
	if e != nil || len(raw) > MaxReplicaProtocolBytes {
		return ReplicaStoreSnapshot{}, fmt.Errorf("replica transition exceeds protocol budget")
	}
	// Exact retries are explicit idempotent intent acknowledgements, never a new
	// admission. A retired binding stays retired even when its bind is retried.
	for _, record := range r.state.Records {
		if record.Kind == kind && bytes.Equal(record.Payload, raw) {
			return r.snapshot(), nil
		}
	}
	if len(r.state.Records) >= MaxReplicaStoreRecords || r.state.Revision == math.MaxUint64 {
		return ReplicaStoreSnapshot{}, fmt.Errorf("replica history capacity exhausted")
	}
	view := r.view.clone()
	if e = r.transition(&view, kind, raw, now); e != nil {
		return ReplicaStoreSnapshot{}, e
	}
	record := ReplicaStoreRecord{Revision: r.state.Revision + 1, PreviousHash: r.state.Hash, Kind: kind, Payload: append(json.RawMessage(nil), raw...), AppliedAt: now}
	record.Hash = replicaRecordHash(r.state.Instance, record)
	next := r.state
	next.Revision = record.Revision
	next.Hash = record.Hash
	next.Records = append(append([]ReplicaStoreRecord(nil), r.state.Records...), record)
	encoded, e := json.Marshal(next)
	if e != nil || len(encoded) > replicaStoreByteLimit {
		return ReplicaStoreSnapshot{}, fmt.Errorf("replica byte capacity exhausted")
	}
	// Withdraw old contexts before any durable acknowledgement/publication. An
	// uncertain write faults the entire session and leaves its marker intact.
	r.cancelAgainst(view, now)
	if e = r.disk.write(encoded); e != nil {
		r.fail(e)
		return ReplicaStoreSnapshot{}, e
	}
	r.view = view
	r.state = next
	r.publishReplicaObservation()
	return r.snapshot(), nil
}
func (r *ReplicaStore) ApplyGeneration(ctx context.Context, s SignedGenerationApprovalV2) (ReplicaStoreSnapshot, error) {
	return r.apply(ctx, "generation", s)
}
func (r *ReplicaStore) ApplyRole(ctx context.Context, s SignedRoleStateV2) (ReplicaStoreSnapshot, error) {
	return r.apply(ctx, "role", s)
}
func (r *ReplicaStore) ApplyBinding(ctx context.Context, s SignedLifetimeBindingV2) (ReplicaStoreSnapshot, error) {
	return r.apply(ctx, "binding", s)
}
func (r *ReplicaStore) ApplyReplicaLease(ctx context.Context, s SignedReplicaAuthorizationLeaseV3) (ReplicaStoreSnapshot, error) {
	return r.apply(ctx, "replica_lease", s)
}
func (r *ReplicaStore) ApplyRoleLease(ctx context.Context, s SignedRoleAuthorizationLeaseV2) (ReplicaStoreSnapshot, error) {
	return r.apply(ctx, "role_lease", s)
}
func (r *ReplicaStore) Close(ctx context.Context) error {
	if e := r.lock(ctx); e != nil {
		return e
	}
	held := true
	defer func() {
		if held {
			r.mu.Unlock()
		}
	}()
	if r.closed {
		return r.failed
	}
	if !r.stopping {
		// Faults still retain writer custody until all already borrowed callbacks
		// join. Cancellation is not proof that a callback returned.
		if r.failed == nil {
			_ = r.usable()
		}
		r.observeIntentDeadlines()
		r.stopping = true
		r.publishReplicaObservation()
		for id, entry := range r.active {
			entry.cancel()
			delete(r.active, id)
		}
		for _, cancel := range r.borrowed {
			cancel()
		}
	}
	for len(r.borrowed) > 0 {
		changed := r.borrowedChanged
		r.mu.Unlock()
		held = false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
		if e := r.lock(ctx); e != nil {
			return e
		}
		held = true
		if r.closed {
			return r.failed
		}
	}
	// Persist clock high-water only after use drain. A timed-out close above
	// retains its descriptors, actual writer lock, active marker and stopping
	// state; a later Close resumes this join without reopening admissions.
	if r.failed == nil {
		if e := r.disk.check(); e != nil {
			r.fail(e)
		} else {
			now := r.now().UTC()
			if now.Before(r.lastTime()) || now.Before(r.observedAt) {
				r.fail(fmt.Errorf("replica close clock precedes observed high-water"))
			} else {
				r.observedAt = now
				r.checkpointClockLocked()
			}
		}
	}
	closeErr := r.disk.closeClean()
	r.closed = true
	if closeErr != nil {
		r.failed = errors.Join(r.failed, closeErr)
	}
	r.publishReplicaObservation()
	return r.failed
}
func (r *ReplicaStore) checkpointClockLocked() {
	at := r.observedAt
	if !at.After(r.lastTime()) {
		return
	}
	clock := replicaClockObservation{At: at}
	raw, _ := json.Marshal(clock)
	record := ReplicaStoreRecord{Revision: r.state.Revision + 1, PreviousHash: r.state.Hash, Kind: "clock", Payload: raw, AppliedAt: at}
	record.Hash = replicaRecordHash(r.state.Instance, record)
	next := r.state
	next.Revision = record.Revision
	next.Hash = record.Hash
	next.Records = append(append([]ReplicaStoreRecord(nil), r.state.Records...), record)
	encoded, e := json.Marshal(next)
	if e != nil || len(encoded) > replicaStoreByteLimit || len(next.Records) > MaxReplicaStoreRecords || r.state.Revision == math.MaxUint64 {
		r.fail(fmt.Errorf("replica close high-water checkpoint capacity exhausted"))
	} else if e = r.disk.write(encoded); e != nil {
		r.fail(e)
	} else {
		r.state = next
	}
}

type replicaClockObservation struct {
	At time.Time `json:"at"`
}

func (r *ReplicaStore) observeIntentDeadlines() {
	for _, entry := range r.active {
		if entry.ctx != nil && entry.ctx.Err() == context.DeadlineExceeded && entry.deadline.After(r.observedAt) {
			r.observedAt = entry.deadline
		}
	}
}
