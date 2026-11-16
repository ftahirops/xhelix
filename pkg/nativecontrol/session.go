package nativecontrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"time"
)

const maxSessionRecoveries = 128
const sessionHoldActor = "native.session-recovery"
const sessionHoldReason = "Unclean native authority session: independent hold recovery and fresh ownership approval required"

type Session struct {
	Version      int       `json:"version"`
	Target       string    `json:"target"`
	BootID       string    `json:"boot_id,omitempty"`
	Nonce        string    `json:"nonce,omitempty"`
	StartingHash string    `json:"starting_hash,omitempty"`
	StartedAt    time.Time `json:"started_at,omitempty"`
}

// SessionAuthorization repairs a specific unclean session. It does not release
// any hold or authorize resource ownership. The separate signature domain binds
// the reviewed state and exact session bytes to the intended resumed boot.
type SessionAuthorization struct {
	Version          int       `json:"version"`
	Target           string    `json:"target"`
	ResumeBootID     string    `json:"resume_boot_id"`
	SessionHash      string    `json:"session_hash"`
	ExpectedRevision uint64    `json:"expected_revision"`
	ExpectedHash     string    `json:"expected_hash"`
	Reason           string    `json:"reason"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Signer           string    `json:"signer"`
	Signature        string    `json:"signature"`
}
type SessionReceipt struct {
	ID            string               `json:"id"`
	Authorization SessionAuthorization `json:"authorization"`
	AcceptedAt    time.Time            `json:"accepted_at"`
	Epoch         uint64               `json:"epoch"`
	Revision      uint64               `json:"revision"`
	HoldID        string               `json:"hold_id"`
}
type SessionInspection struct {
	State       State    `json:"state"`
	Session     *Session `json:"session,omitempty"`
	SessionHash string   `json:"session_hash,omitempty"`
}
type sessionCustody interface {
	custody
	readExisting() ([]byte, error)
	inspectSession() (*Session, string, error)
	clearSession(string) error
}

func sessionBody(a SessionAuthorization) []byte {
	a.Signature = ""
	raw, _ := json.Marshal(a)
	return append([]byte("xhelix.native-control.session-recovery.v1\x00"), raw...)
}
func sessionID(a SessionAuthorization) string {
	hash := sha256.Sum256(sessionBody(a))
	return hex.EncodeToString(hash[:])
}
func sessionHash(raw []byte) string {
	hash := sha256.Sum256(append([]byte("xhelix.native-control.session-file.v1\x00"), raw...))
	return hex.EncodeToString(hash[:])
}
func (a SessionAuthorization) valid(at time.Time) bool {
	return a.Version == 1 && text(a.Target, 128) && bootID(a.ResumeBootID) && hexString(a.SessionHash, 64) && a.ExpectedRevision > 0 && a.ExpectedRevision < math.MaxUint64 && hexString(a.ExpectedHash, 64) && text(a.Reason, 1024) && text(a.Signer, 128) && window(a.IssuedAt, a.ExpiresAt, at, 15*time.Minute)
}
func SignSessionRecovery(a SessionAuthorization, key ed25519.PrivateKey) (SessionAuthorization, error) {
	a.Version = 1
	if !a.valid(a.IssuedAt) || len(key) != ed25519.PrivateKeySize {
		return SessionAuthorization{}, fmt.Errorf("invalid session recovery approval")
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, sessionBody(a)))
	return a, nil
}
func (s *Store) verifySession(a SessionAuthorization, at time.Time) bool {
	return a.Target == s.cfg.Target && a.valid(at) && verify(s.cfg.RecoveryKeys[a.Signer], a.Signature, sessionBody(a))
}
func newSession(cfg Config, hash string, at time.Time) (Session, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Session{}, err
	}
	return Session{Version: 1, Target: cfg.Target, BootID: cfg.BootID, Nonce: hex.EncodeToString(nonce[:]), StartingHash: hash, StartedAt: at.UTC()}, nil
}
func decodeOne(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return fmt.Errorf("trailing native authority JSON")
	}
	return nil
}
func (s *Store) decodeState(raw []byte) error {
	if err := decodeOne(raw, &s.state); err != nil {
		return err
	}
	return s.validateState()
}
func (s *Store) validateSessions() error {
	if len(s.state.SessionRecoveries) > maxSessionRecoveries || s.state.Epoch != uint64(len(s.state.SessionRecoveries)) {
		return fmt.Errorf("invalid native recovery epoch/history")
	}
	byID := map[string]Hold{}
	for _, h := range s.state.Holds {
		byID[h.ID] = h
	}
	var revision uint64
	for i, r := range s.state.SessionRecoveries {
		a := r.Authorization
		h, exists := byID[r.HoldID]
		if !s.verifySession(a, r.AcceptedAt) || r.ID != sessionID(a) || r.Revision != a.ExpectedRevision+1 || r.Revision > s.state.Revision || r.Revision <= revision || r.Epoch != uint64(i+1) || r.HoldID != r.ID[:32] || r.AcceptedAt.After(s.state.CheckedAt) || !exists || h.Scope != (Scope{Kind: "host"}) || h.Actor != sessionHoldActor || h.Reason != sessionHoldReason || h.EvidenceID != "native.session:"+r.ID || !h.OpenedAt.Equal(r.AcceptedAt) {
			return fmt.Errorf("invalid native session recovery receipt or hold")
		}
		revision = r.Revision
	}
	return nil
}

func openSessionReview(cfg Config) (*Store, sessionCustody, *Session, string, error) {
	cfg, err := copyConfig(cfg)
	if err != nil {
		return nil, nil, nil, "", err
	}
	disk, err := openSessionCustody(cfg.Directory, cfg.Target)
	if err != nil {
		return nil, nil, nil, "", err
	}
	fail := func(err error) (*Store, sessionCustody, *Session, string, error) {
		_ = disk.close(false)
		return nil, nil, nil, "", err
	}
	raw, err := disk.readExisting()
	if err != nil {
		return fail(err)
	}
	s := &Store{cfg: cfg, disk: disk, now: time.Now, active: map[*activeRelease]struct{}{}}
	if err = s.decodeState(raw); err != nil {
		return fail(err)
	}
	s.lastWall = s.state.CheckedAt
	if s.now().UTC().Before(s.lastWall) {
		return fail(fmt.Errorf("native authority clock precedes durable checkpoint"))
	}
	session, hash, err := disk.inspectSession()
	if err != nil {
		return fail(err)
	}
	if session != nil && session.Version == 1 && s.now().UTC().Before(session.StartedAt) {
		return fail(fmt.Errorf("native authority clock precedes session start"))
	}
	if err = disk.check(); err != nil {
		return fail(err)
	}
	return s, disk, session, hash, nil
}

// InspectSession is offline and read-only: it refuses a live writer and never
// initializes missing state or creates an active-session marker.
func InspectSession(cfg Config) (SessionInspection, error) {
	s, disk, session, hash, err := openSessionReview(cfg)
	if err != nil {
		return SessionInspection{}, err
	}
	defer disk.close(false)
	return SessionInspection{State: cloneState(s.state), Session: session, SessionHash: hash}, nil
}

// RecoverSession requires exclusive offline custody. It durably appends the
// signed receipt and a new host hold, advances the ownership epoch, and only
// then clears the exact reviewed session marker. A retry after lost confirmation
// may finish that same committed repair; it cannot start a second recovery.
func RecoverSession(cfg Config, a SessionAuthorization) (SessionReceipt, error) {
	s, disk, session, hash, err := openSessionReview(cfg)
	if err != nil {
		return SessionReceipt{}, err
	}
	defer disk.close(false)
	return recoverSession(s, disk, session, hash, a)
}

func recoverSession(s *Store, disk sessionCustody, session *Session, hash string, a SessionAuthorization) (SessionReceipt, error) {
	var err error
	if a.ResumeBootID != s.cfg.BootID || !s.verifySession(a, s.now().UTC()) {
		return SessionReceipt{}, fmt.Errorf("invalid, expired or wrong-boot session recovery")
	}
	id := sessionID(a)
	if n := len(s.state.SessionRecoveries); n > 0 {
		r := s.state.SessionRecoveries[n-1]
		if r.ID == id && r.Revision == s.state.Revision && r.Epoch == s.state.Epoch {
			if session != nil {
				if hash != a.SessionHash {
					return SessionReceipt{}, fmt.Errorf("session changed after committed recovery")
				}
				if err = disk.clearSession(hash); err != nil {
					return SessionReceipt{}, err
				}
			}
			return r, nil
		}
	}
	if session == nil || hash != a.SessionHash || s.state.Revision != a.ExpectedRevision || s.state.Hash != a.ExpectedHash {
		return SessionReceipt{}, fmt.Errorf("reviewed session or state changed")
	}
	if len(s.state.Holds) >= maxHolds || len(s.state.SessionRecoveries) >= maxSessionRecoveries || s.state.Epoch == math.MaxUint64 {
		return SessionReceipt{}, fmt.Errorf("recovery history full; audited migration required")
	}
	for _, h := range s.state.Holds {
		if h.ID == id[:32] || h.EvidenceID == "native.session:"+id {
			return SessionReceipt{}, fmt.Errorf("recovery hold identity conflict")
		}
	}
	now := s.now().UTC()
	next := cloneState(s.state)
	next.Epoch++
	r := SessionReceipt{ID: id, Authorization: a, AcceptedAt: now, Epoch: next.Epoch, Revision: next.Revision + 1, HoldID: id[:32]}
	next.Holds = append(next.Holds, Hold{ID: r.HoldID, Scope: Scope{Kind: "host"}, Actor: sessionHoldActor, Reason: sessionHoldReason, EvidenceID: "native.session:" + id, OpenedAt: now})
	next.SessionRecoveries = append(next.SessionRecoveries, r)
	if err = s.commitLocked(next); err != nil {
		return SessionReceipt{}, err
	}
	if err = disk.clearSession(hash); err != nil {
		return SessionReceipt{}, err
	}
	return r, nil
}
