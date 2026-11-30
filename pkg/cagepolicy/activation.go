package cagepolicy

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
)

// Action is what an activation record does to a (unit, sha).
type Action string

const (
	ActionActivate   Action = "activate"   // make a NEW version live (needs a passing gate)
	ActionRollback   Action = "rollback"   // make an OLDER version live (no new gate if previously live)
	ActionDeactivate Action = "deactivate" // no policy is live (default posture of the engine)
)

// ActivationFormat identifies an activation document.
const ActivationFormat = "xhelix.cage.activation"

// ActivationWindow is the lifetime of a prepared activation: the operator
// signature is accepted only for an activation prepared this recently.
const ActivationWindow = 15 * time.Minute

// clockSkew tolerated between prepare and commit (and in offline verify).
const clockSkew = time.Minute

// Activation is one signed activation record. Rollback is a record that
// activates an older version; files are never mutated. Hash covers every
// field except Hash and Signature; Signature is Ed25519 over a
// domain-separated payload of that hash.
type Activation struct {
	Format        string `json:"format"`
	FormatVersion int    `json:"format_version"`

	Unit          string `json:"unit"`
	SHA256        string `json:"sha256"`
	PolicyVersion int    `json:"policy_version"` // the version made live (deactivate: the version being turned off)
	PolicyHash    string `json:"policy_hash"`
	Action        Action `json:"action"`
	Reason        string `json:"reason"`
	// GateReportHash binds the shadow-gate report this activation relied on
	// (empty only for deactivate and for rollback to a version that was
	// previously live).
	GateReportHash string `json:"gate_report_hash,omitempty"`

	MachineID  string    `json:"machine_id"`
	PreparedAt time.Time `json:"prepared_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Signer     string    `json:"signer"`
	// PreviousHash is the hash of the previous activation of the same
	// (unit, sha): it orders activations and makes a signature unreplayable
	// once another activation landed.
	PreviousHash string `json:"previous_hash,omitempty"`

	Hash      string `json:"hash"`
	Signature string `json:"signature,omitempty"`
}

func (a Activation) canonical() ([]byte, error) {
	a.Hash, a.Signature = "", ""
	return json.Marshal(a)
}

// ComputeHash is the activation hash ("" when it cannot be encoded).
func (a Activation) ComputeHash() string {
	raw, err := a.canonical()
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(append([]byte("xhelix.cage.activation.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// SigningPayload is what the operator key signs.
func (a Activation) SigningPayload() []byte {
	return []byte("xhelix.cage.activation.signature.v1\x00" + a.Hash)
}

// Sign sets Hash and Signature. The private key lives only in the
// operator's process; the daemon never sees it.
func (a *Activation) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key")
	}
	a.Hash = a.ComputeHash()
	if a.Hash == "" {
		return fmt.Errorf("activation cannot be encoded: refusing to sign")
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, a.SigningPayload()))
	return nil
}

// VerifyHash checks structure and hash.
func (a Activation) VerifyHash() error {
	if a.Format != ActivationFormat || a.FormatVersion != FormatVersion {
		return fmt.Errorf("not a v%d %s document", FormatVersion, ActivationFormat)
	}
	if a.Hash == "" || a.Hash != a.ComputeHash() {
		return fmt.Errorf("activation hash mismatch (modified)")
	}
	return nil
}

// VerifySignature checks hash and Ed25519 signature.
func (a Activation) VerifySignature(pub ed25519.PublicKey) error {
	if err := a.VerifyHash(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key")
	}
	sig, err := base64.StdEncoding.DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature encoding")
	}
	if !ed25519.Verify(pub, a.SigningPayload(), sig) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// ValidateReason requires a visible, bounded, sanitised reason.
func ValidateReason(s string) error {
	if len(s) > MaxReasonBytes {
		return fmt.Errorf("reason longer than %d bytes", MaxReasonBytes)
	}
	if review.CleanText(s, 0) != s {
		return fmt.Errorf("reason contains control, bidi or invalid characters")
	}
	return review.ValidateRequiredReason(s)
}

// Validate checks the structure of an activation (used by the operator CLI
// before it signs a record a daemon prepared).
func (a Activation) Validate() error {
	if a.Format != ActivationFormat || a.FormatVersion != FormatVersion {
		return fmt.Errorf("not a v%d %s document", FormatVersion, ActivationFormat)
	}
	return a.validateShape()
}

func (a Activation) validateShape() error {
	if !review.ValidUnitName(a.Unit) || !review.ValidSHA256(a.SHA256) {
		return fmt.Errorf("invalid unit or sha256")
	}
	if !review.ValidSignerID(a.Signer) {
		return fmt.Errorf("invalid signer id")
	}
	if a.PolicyVersion < 1 || len(a.PolicyHash) != 64 {
		return fmt.Errorf("invalid policy version or hash")
	}
	switch a.Action {
	case ActionActivate:
		if a.GateReportHash == "" {
			return fmt.Errorf("activate without a gate report hash")
		}
	case ActionRollback, ActionDeactivate:
	default:
		return fmt.Errorf("unknown action %q", review.CleanText(string(a.Action), 16))
	}
	if a.Action == ActionDeactivate && a.GateReportHash != "" {
		return fmt.Errorf("deactivate carries a gate report")
	}
	if err := ValidateReason(a.Reason); err != nil {
		return err
	}
	if a.MachineID == "" {
		return fmt.Errorf("no machine id")
	}
	if a.ExpiresAt.Sub(a.PreparedAt) != ActivationWindow {
		return fmt.Errorf("activation window is not %s", ActivationWindow)
	}
	return nil
}

// ---------------------------------------------------------------- the log

// The activation log is append-only, hash-chained JSONL:
//
//	activations.jsonl   one record per line
//	activations.head    {"seq","hash"}, written when the log is first opened
//
// A missing head with a log present FAILS verification; a torn tail is
// preserved in a sidecar before truncation by the daemon (never by offline
// verify, which only reports it); the log is bounded and a full log refuses
// appends (nothing is ever pruned: pruning activations would erase history).
// Honest limit: the chain is not anchored outside the host. A root writer
// can drop the newest records AND the head consistently (an older state then
// looks current); the signatures stop forgery, not truncation. The head is
// returned by policy.active so an operator or a mirror can pin it.

const (
	logFile        = "activations.jsonl"
	logHeadFile    = "activations.head"
	maxLogRecBytes = 16 << 10
	// MaxLogBytes bounds the activation log; a full log refuses appends.
	MaxLogBytes = 16 << 20
)

// LogRec is one log line.
type LogRec struct {
	V        int        `json:"v"`
	Seq      uint64     `json:"seq"`
	Time     time.Time  `json:"time"` // commit time
	PrevHash string     `json:"prev_hash"`
	Act      Activation `json:"activation"`
	Hash     string     `json:"hash"`
}

func recHash(r LogRec) string {
	r.Hash = ""
	raw, err := json.Marshal(r)
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

type logHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// ActiveState is the replayed state of one (unit, sha).
type ActiveState struct {
	Unit          string    `json:"unit"`
	SHA256        string    `json:"sha256"`
	Active        bool      `json:"active"`
	State         string    `json:"state"` // "active" | "deactivated"
	PolicyVersion int       `json:"policy_version,omitempty"`
	PolicyHash    string    `json:"policy_hash,omitempty"`
	Since         time.Time `json:"since,omitempty"`
	ActivationSeq uint64    `json:"activation_seq,omitempty"`
	LastHash      string    `json:"last_activation_hash"` // previous_hash of the next activation
	Signer        string    `json:"signer,omitempty"`
	Records       int       `json:"records"`
	// Ever maps a version to the policy hash that was once live.
	Ever map[int]string `json:"-"`
}

// LogReport is the result of verifying the log.
type LogReport struct {
	Dir     string        `json:"dir"`
	OK      bool          `json:"ok"`
	Records uint64        `json:"records"`
	LastSeq uint64        `json:"last_seq"`
	Head    string        `json:"head_hash,omitempty"`
	BadSeq  uint64        `json:"bad_seq,omitempty"`
	Error   string        `json:"error,omitempty"`
	States  []ActiveState `json:"states,omitempty"`
}

// VerifyCtx are the optional cross-checks of a log verification. A nil
// function skips that check (structure-only verification).
type VerifyCtx struct {
	// KeyFor returns the trusted public key of a signer (nil: not trusted).
	KeyFor func(signer string) ed25519.PublicKey
	// PolicyHash returns the verified hash of (unit, sha, version).
	PolicyHash func(unit, sha string, version int) (string, error)
	// Machine, when set, must equal every record's machine id.
	Machine string
	// GateDir, when set, is the directory of persisted gate reports
	// (<hash>.json): every activation that names a gate report must resolve
	// to a stored report that passes the same shape checks the live gate
	// applies (relative to the record's commit time).
	GateDir string
	// GateAttest, when set, must accept every stored gate report (the
	// daemon attestation check; `policy verify --gate-pub` supplies it).
	GateAttest func(GateReport) error
	// Pin, when set, is a previously recorded (count, head hash): the log
	// must contain at least Pin.Seq records and the record Pin.Seq must have
	// hash Pin.Hash (Seq 0: some record must have that hash). A log that
	// regressed past, or forked away from, a pin fails closed.
	Pin *LogPin
}

// LogPin is a recorded point of the activation log: how many records it had
// and the hash of the last one. It is DETECTION by a copy kept elsewhere:
// a root writer who also controls the pin can still rewrite both.
type LogPin struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// LoadPin reads a pin file; (nil, nil) when it does not exist. An unreadable
// or malformed pin is an error (fail closed).
func LoadPin(path string) (*LogPin, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p LogPin
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("pin file %s: %w", filepath.Base(path), err)
	}
	if p.Hash != "" && len(p.Hash) != 64 {
		return nil, fmt.Errorf("pin file %s: bad hash", filepath.Base(path))
	}
	return &p, nil
}

// stateKey is the replay key.
func stateKey(unit, sha string) string { return unit + "\x00" + sha }

// applyRec validates one record against the replayed state and updates it.
func applyRec(states map[string]*ActiveState, r LogRec, vc VerifyCtx) error {
	a := r.Act
	if err := a.validateShape(); err != nil {
		return err
	}
	if err := a.VerifyHash(); err != nil {
		return err
	}
	if vc.Machine != "" && a.MachineID != vc.Machine {
		return fmt.Errorf("activation is bound to machine %s", review.CleanText(a.MachineID, 80))
	}
	if r.Time.Before(a.PreparedAt.Add(-clockSkew)) || r.Time.After(a.ExpiresAt.Add(clockSkew)) {
		return fmt.Errorf("activation committed outside its signature window")
	}
	if vc.GateDir != "" && a.GateReportHash != "" {
		if err := checkStoredGate(vc.GateDir, a, r.Time, vc.GateAttest); err != nil {
			return err
		}
	}
	if vc.KeyFor != nil {
		pub := vc.KeyFor(a.Signer)
		if pub == nil {
			return fmt.Errorf("signer %s is not a trusted key", review.CleanText(a.Signer, 64))
		}
		if err := a.VerifySignature(pub); err != nil {
			return err
		}
	}
	k := stateKey(a.Unit, a.SHA256)
	st := states[k]
	if st == nil {
		st = &ActiveState{Unit: a.Unit, SHA256: a.SHA256, Ever: map[int]string{}}
		states[k] = st
	}
	if a.PreviousHash != st.LastHash {
		return fmt.Errorf("previous_hash does not link to the previous activation of this unit and binary")
	}
	if vc.PolicyHash != nil {
		h, err := vc.PolicyHash(a.Unit, a.SHA256, a.PolicyVersion)
		if err != nil {
			return fmt.Errorf("policy v%d: %v", a.PolicyVersion, err)
		}
		if h != a.PolicyHash {
			return fmt.Errorf("policy v%d hash differs from the activated hash (policy file replaced)", a.PolicyVersion)
		}
	}
	switch a.Action {
	case ActionActivate:
		if st.Active && a.PolicyVersion <= st.PolicyVersion {
			return fmt.Errorf("activate v%d is not newer than the active v%d (use rollback)", a.PolicyVersion, st.PolicyVersion)
		}
	case ActionRollback:
		if !st.Active || a.PolicyVersion >= st.PolicyVersion {
			return fmt.Errorf("rollback to v%d needs an active NEWER version", a.PolicyVersion)
		}
		if h, ok := st.Ever[a.PolicyVersion]; !ok || h != a.PolicyHash {
			if a.GateReportHash == "" {
				return fmt.Errorf("rollback to v%d which was never live needs a gate report", a.PolicyVersion)
			}
		}
	case ActionDeactivate:
		if !st.Active || a.PolicyVersion != st.PolicyVersion || a.PolicyHash != st.PolicyHash {
			return fmt.Errorf("deactivate must name the active version")
		}
	}
	st.Records++
	st.LastHash = a.Hash
	st.Since, st.ActivationSeq, st.Signer = r.Time, r.Seq, a.Signer
	if a.Action == ActionDeactivate {
		st.Active, st.State, st.PolicyVersion, st.PolicyHash = false, "deactivated", 0, ""
		return nil
	}
	st.Active, st.State, st.PolicyVersion, st.PolicyHash = true, "active", a.PolicyVersion, a.PolicyHash
	st.Ever[a.PolicyVersion] = a.PolicyHash
	return nil
}

// gateFile is the stored report of hash h under dir.
func gateFile(dir, h string) string { return filepath.Join(dir, h+".json") }

func readGate(dir, h string) (GateReport, error) {
	if len(h) != 64 || !review.ValidSHA256(h) {
		return GateReport{}, fmt.Errorf("gate report hash is not a sha256")
	}
	raw, err := os.ReadFile(gateFile(dir, h))
	if err != nil {
		return GateReport{}, fmt.Errorf("gate report %s: %w", h[:12], err)
	}
	if len(raw) > maxLogRecBytes*4 {
		return GateReport{}, fmt.Errorf("gate report %s exceeds the size cap", h[:12])
	}
	if err := review.RejectDuplicateKeys(raw); err != nil {
		return GateReport{}, fmt.Errorf("gate report %s: %v", h[:12], err)
	}
	var g GateReport
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return GateReport{}, fmt.Errorf("gate report %s: %v", h[:12], err)
	}
	return g, nil
}

// checkStoredGate requires the gate report an activation relied on to exist
// on disk, to be the report it names and to pass the shape checks.
func checkStoredGate(dir string, a Activation, at time.Time, attest func(GateReport) error) error {
	g, err := readGate(dir, a.GateReportHash)
	if err != nil {
		return fmt.Errorf("the gate report this activation relied on is missing or unreadable: %v", err)
	}
	if g.Hash != a.GateReportHash {
		return fmt.Errorf("stored gate report does not carry the hash the activation names")
	}
	if bad := gateShape(g, a.Unit, a.SHA256, a.PolicyVersion, a.PolicyHash, at); len(bad) > 0 {
		return fmt.Errorf("stored gate report does not pass: %s", review.CleanText(strings.Join(bad, "; "), 300))
	}
	if attest != nil {
		if err := attest(g); err != nil {
			return fmt.Errorf("stored gate report is not validly attested: %s", review.CleanText(err.Error(), 200))
		}
		if g.MachineID != a.MachineID {
			return fmt.Errorf("stored gate report is bound to a different machine than the activation")
		}
	}
	return nil
}

// storeGate persists the full gate report an activation relied on
// (immutable, 0400, content addressed). An identical existing file is fine.
func storeGate(dir string, g GateReport) error {
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if old, err := os.ReadFile(gateFile(dir, g.Hash)); err == nil {
		if bytes.Equal(old, raw) {
			return nil
		}
		return fmt.Errorf("a different gate report is already stored under %s", g.Hash[:12])
	}
	return writeImmutable(dir, g.Hash+".json", raw)
}

// The initialisation sentinel proves the log was once created: with it
// present, a missing log AND head is a deletion, not a fresh install.
const sentinelFile = "activations.init"

type sentinel struct {
	V       int    `json:"v"`
	Genesis string `json:"genesis"`
	Created string `json:"created"`
}

func genesisHash() string {
	h := sha256.Sum256([]byte("xhelix.cage.activation.genesis.v1"))
	return hex.EncodeToString(h[:])
}

func readSentinel(dir string) (present bool, err error) {
	raw, rerr := os.ReadFile(filepath.Join(dir, sentinelFile))
	if errors.Is(rerr, os.ErrNotExist) {
		return false, nil
	}
	if rerr != nil {
		return true, rerr
	}
	var sn sentinel
	if err := json.Unmarshal(raw, &sn); err != nil || sn.V != 1 || sn.Genesis != genesisHash() {
		return true, fmt.Errorf("initialisation sentinel is malformed")
	}
	return true, nil
}

func writeSentinel(dir string, now time.Time) error {
	raw, _ := json.Marshal(sentinel{V: 1, Genesis: genesisHash(), Created: now.UTC().Format(time.RFC3339)})
	path := filepath.Join(dir, sentinelFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// VerifyLog walks the whole log under dir read-only. It never repairs
// anything: a torn tail is a failure here (the daemon's Open repairs it and
// keeps the evidence).
func VerifyLog(dir string, vc VerifyCtx) (LogReport, map[string]*ActiveState) {
	rep := LogReport{Dir: dir}
	states := map[string]*ActiveState{}
	fail := func(seq uint64, f string, a ...any) (LogReport, map[string]*ActiveState) {
		rep.OK, rep.BadSeq, rep.Error = false, seq, fmt.Sprintf(f, a...)
		return rep, states
	}
	f, err := os.Open(filepath.Join(dir, logFile))
	if errors.Is(err, os.ErrNotExist) {
		f = nil
	} else if err != nil {
		return fail(0, "%v", err)
	}
	var head logHead
	haveHead := false
	if raw, err := os.ReadFile(filepath.Join(dir, logHeadFile)); err == nil {
		if err := json.Unmarshal(raw, &head); err != nil {
			return fail(0, "head file unreadable: %v", err)
		}
		haveHead = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail(0, "%v", err)
	}
	hasSentinel, serr := readSentinel(dir)
	if serr != nil {
		return fail(0, "%v", serr)
	}
	if f == nil {
		if haveHead && head.Seq != 0 {
			return fail(head.Seq, "log file missing but head records seq %d (log deleted)", head.Seq)
		}
		if hasSentinel && !haveHead {
			return fail(0, "activation log deleted: the initialisation sentinel exists but the log and its head are gone")
		}
		if vc.Pin != nil && (vc.Pin.Seq > 0 || vc.Pin.Hash != "") {
			return fail(0, "activation log is empty but a pin records seq %d: the log regressed", vc.Pin.Seq)
		}
		rep.OK = true
		return rep, states
	}
	defer f.Close()
	if !haveHead {
		return fail(0, "head file missing while the log exists (head deleted)")
	}
	if st, err := f.Stat(); err == nil && st.Size() > MaxLogBytes+maxLogRecBytes {
		return fail(0, "log exceeds %d bytes", MaxLogBytes)
	}
	var seq uint64
	prev := ""
	pinSeen := vc.Pin == nil || vc.Pin.Hash == ""
	rd := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) == 0 && err == io.EOF {
			break
		}
		if err == io.EOF {
			return fail(seq+1, "torn record (no trailing newline)")
		}
		if err != nil {
			return fail(seq+1, "%v", err)
		}
		if len(line) > maxLogRecBytes+1 {
			return fail(seq+1, "record exceeds size cap")
		}
		if err := review.RejectDuplicateKeys(line); err != nil {
			return fail(seq+1, "record %v", err)
		}
		var r LogRec
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			return fail(seq+1, "undecodable record: %v", err)
		}
		if r.V != FormatVersion {
			return fail(seq+1, "unsupported record version")
		}
		if r.Seq != seq+1 {
			return fail(seq+1, "sequence gap: expected %d, found %d (records removed, inserted or reordered)", seq+1, r.Seq)
		}
		if r.PrevHash != prev {
			return fail(r.Seq, "prev_hash does not link to the previous record")
		}
		if h := recHash(r); h == "" || h != r.Hash {
			return fail(r.Seq, "record hash mismatch (record modified)")
		}
		if err := applyRec(states, r, vc); err != nil {
			return fail(r.Seq, "%v", err)
		}
		seq, prev = r.Seq, r.Hash
		rep.Records++
		if vc.Pin != nil && vc.Pin.Hash != "" && r.Hash == vc.Pin.Hash && (vc.Pin.Seq == 0 || r.Seq == vc.Pin.Seq) {
			pinSeen = true
		}
	}
	rep.LastSeq, rep.Head = seq, prev
	if vc.Pin != nil && vc.Pin.Seq > seq {
		return fail(seq, "log has %d records but a pin records %d: the log regressed (records dropped)", seq, vc.Pin.Seq)
	}
	if !pinSeen {
		return fail(seq, "the pinned head %s is not part of this log: it was rewritten or forked", review.CleanText(clipStr(vc.Pin.Hash, 16), 16))
	}
	switch {
	case head.Seq == seq && head.Hash == prev:
	case head.Seq < seq:
		// head lags (crash between append and head write): the daemon heals it
	default:
		return fail(head.Seq, "head records seq %d but the log ends at %d (tail truncated or rewritten)", head.Seq, seq)
	}
	rep.OK = true
	for _, s := range states {
		rep.States = append(rep.States, *s)
	}
	sortStates(rep.States)
	return rep, states
}

func sortStates(s []ActiveState) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && (s[j].Unit < s[j-1].Unit || (s[j].Unit == s[j-1].Unit && s[j].SHA256 < s[j-1].SHA256)); j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// actLog is the daemon-side appender.
type actLog struct {
	mu       sync.Mutex
	dir      string
	head     logHead
	repaired int
	sidecar  string
	err      error
	// headDirty: a record was appended but the head file could not be
	// rewritten; the next append (or restart) heals it.
	headDirty bool
}

// ErrHeadWriteFailed reports that an activation WAS appended to the log (and
// is live) but the head file could not be rewritten. Do not retry: the
// recorded activation is returned alongside it, and the head is healed on
// the next append or restart.
var ErrHeadWriteFailed = errors.New("activation recorded but the head write failed")

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

func (l *actLog) writeHead() error {
	raw, _ := json.Marshal(l.head)
	tmp := filepath.Join(l.dir, logHeadFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Rename(tmp, filepath.Join(l.dir, logHeadFile)); err != nil {
		return err
	}
	syncDir(l.dir)
	return nil
}

// openLog repairs a torn tail (keeping it in a sidecar), pins the genesis
// head and verifies the chain structure. A chain that fails verification is
// NOT opened (fail closed).
func openLog(dir string, pin *LogPin) (*actLog, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &actLog{dir: dir}
	path := filepath.Join(dir, logFile)
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 && raw[len(raw)-1] != '\n' {
		keep := bytes.LastIndexByte(raw, '\n') + 1
		sidecar := filepath.Join(dir, fmt.Sprintf("torn-activations-%d.partial", time.Now().UnixNano()))
		if err := writeSynced(sidecar, raw[keep:]); err != nil {
			return nil, fmt.Errorf("preserve torn activation-log tail: %w", err)
		}
		if err := os.Truncate(path, int64(keep)); err != nil {
			return nil, err
		}
		l.repaired, l.sidecar = len(raw)-keep, sidecar
	}
	_, logErr := os.Stat(path)
	hasSentinel, serr := readSentinel(dir)
	if serr != nil {
		return nil, serr
	}
	if _, err := os.Stat(filepath.Join(dir, logHeadFile)); errors.Is(err, os.ErrNotExist) && errors.Is(logErr, os.ErrNotExist) {
		if hasSentinel {
			// not a fresh install: the log was created once and is gone
			return nil, fmt.Errorf("activation log deleted: %s exists but the log and head are missing; refusing to start with every policy silently off (restore the log, or remove %s deliberately after investigating)", sentinelFile, sentinelFile)
		}
		if err := l.writeHead(); err != nil {
			return nil, err
		}
	}
	rep, _ := VerifyLog(dir, VerifyCtx{Pin: pin})
	if !rep.OK {
		return nil, fmt.Errorf("activation log verification failed: %s", rep.Error)
	}
	if !hasSentinel {
		// fresh install, or a store created before the sentinel existed
		if err := writeSentinel(dir, time.Now()); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	l.head = logHead{Seq: rep.LastSeq, Hash: rep.Head}
	if raw, err := os.ReadFile(filepath.Join(dir, logHeadFile)); err == nil {
		var h logHead
		if json.Unmarshal(raw, &h) == nil && (h.Seq != l.head.Seq || h.Hash != l.head.Hash) {
			if err := l.writeHead(); err != nil {
				return nil, err
			}
		}
	}
	return l, nil
}

func (l *actLog) headOf() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head.Seq, l.head.Hash
}

// append chains, writes and fsyncs one activation, then advances the head.
// A failure after bytes were written latches the log read-only until
// restart (reopen re-verifies).
func (l *actLog) append(a Activation, now time.Time) (LogRec, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return LogRec{}, l.err
	}
	if l.headDirty {
		if err := l.writeHead(); err != nil {
			return LogRec{}, fmt.Errorf("the previous activation was recorded but its head write failed and still fails (%v): run `policy verify`; appends are refused until the head can be written", err)
		}
		l.headDirty = false
	}
	r := LogRec{V: FormatVersion, Seq: l.head.Seq + 1, Time: now.UTC(), PrevHash: l.head.Hash, Act: a}
	r.Hash = recHash(r)
	line, err := json.Marshal(r)
	if err != nil || r.Hash == "" {
		return LogRec{}, fmt.Errorf("activation record cannot be encoded")
	}
	if len(line) > maxLogRecBytes {
		return LogRec{}, fmt.Errorf("activation record exceeds %d bytes", maxLogRecBytes)
	}
	path := filepath.Join(l.dir, logFile)
	if st, err := os.Stat(path); err == nil && st.Size()+int64(len(line)) > MaxLogBytes {
		return LogRec{}, fmt.Errorf("activation log is full (%d bytes): history is never pruned; archive it under operator control", MaxLogBytes)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return LogRec{}, err
	}
	defer f.Close()
	fail := func(err error) (LogRec, error) {
		l.err = fmt.Errorf("activation log write failed; appends disabled until restart: %w", err)
		return LogRec{}, l.err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	syncDir(l.dir)
	l.head = logHead{Seq: r.Seq, Hash: r.Hash}
	if err := l.writeHead(); err != nil {
		l.headDirty = true
		return r, fmt.Errorf("%w (healed on the next append or restart): %v", ErrHeadWriteFailed, err)
	}
	return r, nil
}

// walkLog calls fn for every record of an already verified log.
func walkLog(dir string, fn func(LogRec)) error {
	f, err := os.Open(filepath.Join(dir, logFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	rd := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) == 0 && err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var r LogRec
		if err := json.Unmarshal(line, &r); err != nil {
			return err
		}
		fn(r)
	}
}
