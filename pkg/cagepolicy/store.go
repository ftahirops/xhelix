package cagepolicy

import (
	"encoding/json"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
)

// Config wires a Store. It holds no private key: signing keys exist only in
// the operator's process; Trusted returns PUBLIC keys read (read only) from
// the daemon's trusted-keys.d on every call.
type Config struct {
	// Dir is the policy root: <Dir>/versions/<unit>/<sha>/policy-vNNNN.json
	// and <Dir>/activation/ (the activation log).
	Dir string
	// CandidatesRoot is the P3 candidate root (<units>/review/candidates).
	// It is only ever READ.
	CandidatesRoot string
	MachineID      string
	Trusted        func() map[string]ed25519.PublicKey
	// Gate defaults to RefuseGate (fail closed).
	Gate GateVerifier
	// GateAttest, when set, must accept every gate report the live gate
	// returns AND every stored gate report the activation log relied on
	// (production wires the daemon attestation check; a report without a
	// valid attestation, e.g. a fixture-format one, is then refused).
	GateAttest func(GateReport) error
	// PinMirror, when set, is a SECOND pin file kept outside the policy
	// directory (the daemon puts it in its state directory). The store writes
	// both pins automatically after every append; verification fails closed
	// when the log is behind the HIGHER of the two.
	PinMirror string
	// OnHead, when set, is called with every new log head (seq, hash) so the
	// daemon can emit it externally (syslog/journal, chain).
	OnHead func(seq uint64, hash string)
}

type prepared struct {
	act      Activation
	gate     *GateReport
	attempts int
}

const (
	maxPrepared       = 16
	maxCommitAttempts = 5
)

// Store is the policy version store plus the activation state machine.
//
// Locking: reads (Active, List, Policies, ...) hold the read lock and never
// modify anything on disk; Compile, Prepare and Commit hold the write lock.
type Store struct {
	mu       sync.RWMutex
	cfg      Config
	log      *actLog
	prepared map[string]*prepared
	notes    []string

	cacheMu  sync.Mutex
	cache    map[string]cachedActive
	verifies atomic.Int64 // full verifications performed (tests / diagnostics)
}

var policyFile = regexp.MustCompile(`^policy-v([0-9]{4,})\.json$`)

func policyName(v int) string { return fmt.Sprintf("policy-v%04d.json", v) }

// Open opens the store (and the activation log, which must verify
// structurally; signatures are checked on every read against the CURRENT
// trusted keys).
func Open(cfg Config) (*Store, error) {
	if cfg.MachineID == "" {
		return nil, fmt.Errorf("machine identity unavailable: policies are bound to a machine")
	}
	if cfg.Trusted == nil {
		return nil, fmt.Errorf("no trusted-key source")
	}
	if cfg.Gate == nil {
		cfg.Gate = RefuseGate{}
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	pin, err := loadPins(filepath.Join(cfg.Dir, pinsDir, pinFile), cfg.PinMirror)
	if err != nil {
		return nil, fmt.Errorf("activation-log pin: %w", err)
	}
	l, err := openLog(filepath.Join(cfg.Dir, "activation"), pin)
	if err != nil {
		return nil, err
	}
	s := &Store{cfg: cfg, log: l, prepared: map[string]*prepared{}, cache: map[string]cachedActive{}}
	// a store that already holds records but was never pinned (created before
	// pins were automatic) is pinned now: from here a rollback is detected
	if seq, h := l.headOf(); seq > 0 {
		s.recordPin(seq, h)
	}
	if l.repaired > 0 {
		s.note(fmt.Sprintf("torn activation-log tail (%d bytes) preserved in %s", l.repaired, filepath.Base(l.sidecar)))
	}
	return s, nil
}

func (s *Store) note(m string) {
	s.notes = append(s.notes, m)
	if len(s.notes) > 16 {
		s.notes = s.notes[len(s.notes)-16:]
	}
}

// Notes returns non-blocking operator notices.
func (s *Store) Notes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.notes...)
}

const (
	pinsDir = "pins"
	pinFile = "head.pin"
)

// loadPins reads the primary pin and the optional mirror and returns the one
// with the higher seq (a log must not be behind EITHER). A malformed pin is
// an error: fail closed.
func loadPins(primary, mirror string) (*LogPin, error) {
	a, err := LoadPin(primary)
	if err != nil {
		return nil, err
	}
	if mirror == "" {
		return a, nil
	}
	b, err := LoadPin(mirror)
	if err != nil {
		return nil, err
	}
	if a == nil || (b != nil && b.Seq > a.Seq) {
		return b, nil
	}
	return a, nil
}

// writePinFile atomically records pin at path unless the file already holds a
// pin at or beyond it (a pin only moves forward).
func writePinFile(path string, p LogPin) error {
	if cur, err := LoadPin(path); err == nil && cur != nil && cur.Seq >= p.Seq {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, _ := json.Marshal(p)
	tmp := path + ".tmp"
	if err := writeSynced(tmp, append(raw, '\n')); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// recordPin pins the log head in both pin files and reports it through
// OnHead. A pin write failure is a loud note, never a silent skip.
func (s *Store) recordPin(seq uint64, hash string) {
	p := LogPin{Seq: seq, Hash: hash}
	for _, path := range []string{s.PinPath(), s.cfg.PinMirror} {
		if path == "" {
			continue
		}
		if err := writePinFile(path, p); err != nil {
			s.note(fmt.Sprintf("activation-log pin %s NOT written: %v", filepath.Base(path), err))
		}
	}
	if s.cfg.OnHead != nil {
		s.cfg.OnHead(seq, hash)
	}
}

// PinPath is where Open looks for a pin of the activation log.
func (s *Store) PinPath() string { return filepath.Join(s.cfg.Dir, pinsDir, pinFile) }

func (s *Store) gatesDir() string { return filepath.Join(s.LogDir(), "gates") }

// LogDir is the activation-log directory (offline verification).
func (s *Store) LogDir() string { return filepath.Join(s.cfg.Dir, "activation") }

// VersionDir is the policy directory of (unit, sha) (offline verification).
func (s *Store) VersionDir(unit, sha string) (string, error) {
	if !review.ValidUnitName(unit) || !review.ValidSHA256(sha) {
		return "", fmt.Errorf("invalid unit or sha256")
	}
	return filepath.Join(s.cfg.Dir, "versions", unit, sha), nil
}

func (s *Store) candDir(unit, sha string) (string, error) {
	if !review.ValidUnitName(unit) || !review.ValidSHA256(sha) {
		return "", fmt.Errorf("invalid unit or sha256")
	}
	return filepath.Join(s.cfg.CandidatesRoot, unit, sha), nil
}

func keyForOf(m map[string]ed25519.PublicKey) func(string) ed25519.PublicKey {
	return func(signer string) ed25519.PublicKey { return m[signer] }
}

// ResolveSHA returns the single binary of unit that has candidates or
// policies, or an error naming the choices.
func (s *Store) ResolveSHA(unit string) (string, error) {
	if !review.ValidUnitName(unit) {
		return "", fmt.Errorf("invalid unit")
	}
	set := map[string]bool{}
	for _, root := range []string{filepath.Join(s.cfg.CandidatesRoot, unit), filepath.Join(s.cfg.Dir, "versions", unit)} {
		ents, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.IsDir() && review.ValidSHA256(e.Name()) {
				set[e.Name()] = true
			}
		}
	}
	var shas []string
	for k := range set {
		shas = append(shas, k)
	}
	sort.Strings(shas)
	switch len(shas) {
	case 0:
		return "", fmt.Errorf("no candidate or policy for %s", review.CleanText(unit, 80))
	case 1:
		return shas[0], nil
	}
	return "", fmt.Errorf("%s has %d binaries (%s): pass the sha256", review.CleanText(unit, 80), len(shas), strings.Join(shas, ", "))
}

// ---------------------------------------------------------------- files

// writeImmutable stores raw under dir/name atomically and immutably (0400,
// temp + fsync + hard link that fails if the name exists, dir fsync).
func writeImmutable(dir, name string, raw []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	final := filepath.Join(dir, name)
	if _, err := os.Lstat(final); err == nil {
		return fmt.Errorf("%s already exists (policies are immutable)", name)
	}
	if old, _ := filepath.Glob(filepath.Join(dir, "."+name+".tmp-*")); len(old) > 0 {
		for _, o := range old {
			_ = os.Remove(o)
		}
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%d-%d", name, os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Chmod(0o400); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Link(tmp, final); err != nil {
		os.Remove(tmp)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (policies are immutable)", name)
		}
		return err
	}
	os.Remove(tmp)
	syncDir(dir)
	return nil
}

// WritePolicy stores one policy version immutably.
func WritePolicy(dir string, p Policy) (string, error) {
	raw, err := p.Encode()
	if err != nil {
		return "", err
	}
	if err := writeImmutable(dir, policyName(p.PolicyVersion), raw); err != nil {
		return "", err
	}
	return filepath.Join(dir, policyName(p.PolicyVersion)), nil
}

// LoadPolicy reads and strictly decodes one policy file.
func LoadPolicy(path string) (Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, err
	}
	defer f.Close()
	return ParsePolicy(f)
}

// PolicyReadError is a policy file that could not be read or decoded.
type PolicyReadError struct {
	Ver  int
	Path string
	Last bool
	Err  error
}

func (e *PolicyReadError) Error() string { return fmt.Sprintf("v%d: %v", e.Ver, e.Err) }
func (e *PolicyReadError) Unwrap() error { return e.Err }

// ListPolicies loads every policy file of dir, oldest first.
func ListPolicies(dir string) ([]Policy, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var vs []int
	for _, e := range entries {
		if m := policyFile.FindStringSubmatch(e.Name()); m != nil && e.Type().IsRegular() {
			n, _ := strconv.Atoi(m[1])
			vs = append(vs, n)
		}
	}
	sort.Ints(vs)
	var out []Policy
	for i, v := range vs {
		p := filepath.Join(dir, policyName(v))
		pol, err := LoadPolicy(p)
		if err != nil {
			return out, &PolicyReadError{Ver: v, Path: p, Last: i == len(vs)-1, Err: err}
		}
		out = append(out, pol)
	}
	return out, nil
}

// listPolicies is ListPolicies. When repair is true (ONLY the explicit
// Compile path) a TORN highest file that no activation ever referenced is
// renamed <name>.torn (evidence kept) and reported - and only while the
// activation log verifies, so a file the log might reference is never moved
// on a guess. Read paths never move anything; anything else fails loudly.
func (s *Store) listPolicies(unit, sha, dir string, repair bool) ([]Policy, error) {
	ps, err := ListPolicies(dir)
	var pe *PolicyReadError
	if !repair || err == nil || !errors.As(err, &pe) || !pe.Last {
		return ps, err
	}
	rep, states := VerifyLog(s.LogDir(), VerifyCtx{})
	if !rep.OK {
		return ps, err
	}
	if st := states[stateKey(unit, sha)]; st != nil {
		if _, used := st.Ever[pe.Ver]; used {
			return ps, err
		}
	}
	torn := pe.Path + ".torn"
	for i := 1; ; i++ {
		if _, e := os.Lstat(torn); e != nil {
			break
		}
		torn = fmt.Sprintf("%s.torn.%d", pe.Path, i)
	}
	if rerr := os.Rename(pe.Path, torn); rerr != nil {
		return ps, err
	}
	syncDir(dir)
	s.note(fmt.Sprintf("torn policy v%d of %s quarantined as %s (%v)", pe.Ver, unit, filepath.Base(torn), pe.Err))
	return s.listPolicies(unit, sha, dir, repair)
}

// ChainReport is the result of verifying one (unit, sha) policy directory.
type ChainReport struct {
	Dir      string   `json:"dir"`
	Versions int      `json:"versions"`
	Head     string   `json:"head_hash,omitempty"`
	OK       bool     `json:"ok"`
	Errors   []string `json:"errors,omitempty"`
}

// VerifyPolicyChain verifies policies of one directory: strict decode, hash,
// contiguous versions, previous_hash links, constant unit/sha, strictly
// increasing source revisions and - when resolve is given - that every
// policy is EXACTLY the recompilation of its (verified) source candidate. A
// policy file edited by hand, swapped for another version's or built from a
// different candidate fails here.
func VerifyPolicyChain(dir string, resolve func(revision int) (review.Candidate, error)) ChainReport {
	ps, err := ListPolicies(dir)
	return verifyPolicySlice(dir, ps, err, resolve)
}

// verifyPolicySlice is VerifyPolicyChain over already loaded policies (and
// the error ListPolicies reported while loading them).
func verifyPolicySlice(dir string, ps []Policy, err error, resolve func(revision int) (review.Candidate, error)) ChainReport {
	rep := ChainReport{Dir: dir}
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}
	prev := ""
	lastRev := 0
	for i, p := range ps {
		bad := func(f string, a ...any) {
			rep.Errors = append(rep.Errors, fmt.Sprintf("v%d: %s", p.PolicyVersion, fmt.Sprintf(f, a...)))
		}
		if err := p.VerifyHash(); err != nil {
			bad("%v", err)
		}
		if p.PolicyVersion != i+1 {
			bad("version out of sequence (expected %d)", i+1)
		}
		if p.PreviousHash != prev {
			bad("previous_hash does not link to the previous version")
		}
		if p.Unit != ps[0].Unit || p.SHA256 != ps[0].SHA256 {
			bad("unit or sha256 differs from v1")
		}
		if p.Source.Revision <= lastRev {
			bad("source candidate revision %d is not newer than the previous policy's %d", p.Source.Revision, lastRev)
		}
		lastRev = p.Source.Revision
		if p.CompilerVersion != CompilerVersion {
			bad("unsupported compiler version %s", review.CleanText(p.CompilerVersion, 64))
		} else if resolve != nil {
			c, err := resolve(p.Source.Revision)
			switch {
			case err != nil:
				bad("source candidate: %v", err)
			case c.Hash != p.Source.CandidateHash:
				bad("source candidate hash differs from the candidate on disk")
			default:
				want, err := Compile(c, p.PolicyVersion, p.PreviousHash)
				if err != nil {
					bad("recompile refused: %v", err)
				} else if want.Hash != p.Hash {
					bad("policy is not the compilation of its source candidate (edited or mis-compiled)")
				}
			}
		}
		prev = p.Hash
		rep.Versions++
	}
	if len(ps) == 0 && err == nil {
		rep.Errors = append(rep.Errors, "no policies found")
	}
	rep.Head = prev
	rep.OK = len(rep.Errors) == 0
	return rep
}

// ---------------------------------------------------------------- reads

// candState is the candidate chain of one (unit, sha), verified IN MEMORY
// from ONE read of the files: signature, content rules, revision sequence,
// previous_hash links, constant unit/sha/machine and the machine binding.
// good is the longest verifying prefix; err is the first failure (the chain
// stops there). The very bytes verified here are the ones compiled: nothing
// re-reads a candidate after verification.
type candState struct {
	good []review.Candidate
	err  error
}

func (s *Store) loadCandidates(unit, sha string, keyFor func(string) ed25519.PublicKey) candState {
	dir, err := s.candDir(unit, sha)
	if err != nil {
		return candState{err: err}
	}
	cs, lerr := review.ListCandidates(dir)
	var out candState
	prev := ""
	for i, c := range cs {
		fail := func(f string, a ...any) candState {
			out.err = fmt.Errorf("candidate v%d: %s", i+1, fmt.Sprintf(f, a...))
			return out
		}
		pub := keyFor(c.Signer)
		if pub == nil {
			return fail("signer %s is not a trusted key", review.CleanText(c.Signer, 64))
		}
		if err := c.VerifySignature(pub); err != nil {
			return fail("%v", err)
		}
		if err := c.ValidateContent(); err != nil {
			return fail("content rules: %v", err)
		}
		if c.Revision != i+1 {
			return fail("revision %d out of sequence", c.Revision)
		}
		if c.PreviousHash != prev {
			return fail("previous_hash does not link to the previous version")
		}
		if c.Unit != unit || c.SHA256 != sha || c.MachineID != cs[0].MachineID {
			return fail("unit, sha256 or machine differs")
		}
		if c.MachineID != s.cfg.MachineID {
			return fail("bound to another machine")
		}
		prev = c.Hash
		out.good = append(out.good, c)
	}
	switch {
	case lerr != nil:
		out.err = lerr
	case len(cs) == 0:
		out.err = errors.New("no candidates found")
	}
	return out
}

// candidateSet is the strict form: the WHOLE candidate chain must verify
// (compile compiles the newest candidate, so every revision matters).
func (s *Store) candidateSet(unit, sha string, keyFor func(string) ed25519.PublicKey) ([]review.Candidate, error) {
	st := s.loadCandidates(unit, sha, keyFor)
	if st.err != nil {
		return nil, fmt.Errorf("candidate chain does not verify: %s", review.CleanText(st.err.Error(), 400))
	}
	return st.good, nil
}

// resolver finds the verified candidate of a revision. A policy needs only
// ITS OWN source candidate and the revisions before it, so a bad NEWER
// candidate (another machine, an untrusted signer, a rotated key) does not
// make an older policy unverifiable; it is reported as a warning instead.
func (c candState) resolver() func(int) (review.Candidate, error) {
	return func(rev int) (review.Candidate, error) {
		for _, x := range c.good {
			if x.Revision == rev {
				return x, nil
			}
		}
		if c.err != nil {
			return review.Candidate{}, fmt.Errorf("candidate revision %d does not verify: %v", rev, review.CleanText(c.err.Error(), 300))
		}
		return review.Candidate{}, fmt.Errorf("candidate revision %d not found", rev)
	}
}

// verified returns the fully verified policy versions of (unit, sha).
func (s *Store) verified(unit, sha string, keyFor func(string) ed25519.PublicKey) ([]Policy, error) {
	return s.verifiedUpTo(unit, sha, keyFor, 0, false)
}

// verifiedUpTo verifies policy versions 1..upto (0 = all) of (unit, sha),
// each against its own source candidate. Policy files above `upto` are not
// examined (a torn or corrupt NEWER file does not affect an older version).
// Nothing is moved on disk unless repair is set (explicit Compile only).
func (s *Store) verifiedUpTo(unit, sha string, keyFor func(string) ed25519.PublicKey, upto int, repair bool) ([]Policy, error) {
	vdir, err := s.VersionDir(unit, sha)
	if err != nil {
		return nil, err
	}
	s.verifies.Add(1)
	ps, err := s.listPolicies(unit, sha, vdir, repair)
	if err != nil {
		var pe *PolicyReadError
		if upto > 0 && errors.As(err, &pe) && pe.Ver > upto && len(ps) >= upto {
			err = nil
		} else {
			return nil, fmt.Errorf("policy files unreadable: %w", err)
		}
	}
	if upto > 0 {
		if len(ps) < upto {
			return nil, fmt.Errorf("no policy v%d (have v1..v%d)", upto, len(ps))
		}
		ps = ps[:upto]
	}
	if len(ps) == 0 {
		return nil, nil
	}
	cs := s.loadCandidates(unit, sha, keyFor)
	rep := verifyPolicySlice(vdir, ps, nil, cs.resolver())
	if !rep.OK {
		return nil, fmt.Errorf("policy chain does not verify: %s", review.CleanText(strings.Join(rep.Errors, "; "), 400))
	}
	for _, p := range ps {
		if p.Source.MachineID != s.cfg.MachineID {
			return nil, fmt.Errorf("policy v%d is bound to another machine", p.PolicyVersion)
		}
	}
	return ps, nil
}

// Policies returns the verified versions of (unit, sha).
func (s *Store) Policies(unit, sha string) ([]Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.verified(unit, sha, keyForOf(s.cfg.Trusted()))
}

// Get returns one verified version (0 = the latest).
func (s *Store) Get(unit, sha string, version int) (Policy, error) {
	ps, err := s.Policies(unit, sha)
	if err != nil {
		return Policy{}, err
	}
	return pick(ps, version)
}

func pick(ps []Policy, version int) (Policy, error) {
	if len(ps) == 0 {
		return Policy{}, fmt.Errorf("no policy compiled yet")
	}
	if version == 0 {
		return ps[len(ps)-1], nil
	}
	if version < 1 || version > len(ps) {
		return Policy{}, fmt.Errorf("no policy v%d (have v1..v%d)", version, len(ps))
	}
	return ps[version-1], nil
}

// Compile compiles the HIGHEST valid candidate of (unit, sha) into the next
// policy version. If that candidate revision was already compiled the
// existing policy is returned (created=false). A superseded (older)
// candidate is never compiled; a candidate chain that does not verify, a
// candidate bound to another machine or one that breaks the content rules is
// refused. Nothing is activated.
func (s *Store) Compile(unit, sha string) (Policy, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keyFor := keyForOf(s.cfg.Trusted())
	vdir, err := s.VersionDir(unit, sha)
	if err != nil {
		return Policy{}, false, err
	}
	cs, err := s.candidateSet(unit, sha, keyFor)
	if err != nil {
		return Policy{}, false, err
	}
	if len(cs) == 0 {
		return Policy{}, false, fmt.Errorf("no finalised review candidate for %s", review.CleanText(unit, 80))
	}
	top := cs[len(cs)-1]
	ps, err := s.verifiedUpTo(unit, sha, keyFor, 0, true)
	if err != nil {
		return Policy{}, false, err
	}
	version, prev := 1, ""
	if n := len(ps); n > 0 {
		last := ps[n-1]
		switch {
		case last.Source.Revision == top.Revision:
			return last, false, nil
		case last.Source.Revision > top.Revision:
			return Policy{}, false, fmt.Errorf("the newest policy comes from a newer candidate than the newest on disk (candidates removed?)")
		}
		version, prev = last.PolicyVersion+1, last.Hash
	}
	p, err := Compile(top, version, prev)
	if err != nil {
		return Policy{}, false, err
	}
	if _, err := WritePolicy(vdir, p); err != nil {
		return Policy{}, false, err
	}
	return p, true, nil
}

// Diff compares two versions of (unit, sha). from==0 compares against
// nothing (everything added).
func (s *Store) Diff(unit, sha string, from, to int) (Diff, error) {
	ps, err := s.Policies(unit, sha)
	if err != nil {
		return Diff{}, err
	}
	b, err := pick(ps, to)
	if err != nil {
		return Diff{}, err
	}
	if from == 0 {
		return DiffPolicies(nil, b), nil
	}
	a, err := pick(ps, from)
	if err != nil {
		return Diff{}, err
	}
	return DiffPolicies(&a, b), nil
}

// HistoryEntry is one policy version in a history listing.
type HistoryEntry struct {
	PolicyVersion int            `json:"policy_version"`
	Hash          string         `json:"hash"`
	PreviousHash  string         `json:"previous_hash,omitempty"`
	CandidateRev  int            `json:"candidate_revision"`
	CandidateHash string         `json:"candidate_hash"`
	Signer        string         `json:"candidate_signer"`
	CreatedAt     time.Time      `json:"created_at"`
	Counts        map[string]int `json:"allowed_by_kind"`
	Active        bool           `json:"active,omitempty"`
}

// ActivationEntry is one activation record in a history listing.
type ActivationEntry struct {
	Seq        uint64    `json:"seq"`
	Time       time.Time `json:"time"`
	Action     Action    `json:"action"`
	Version    int       `json:"policy_version"`
	PolicyHash string    `json:"policy_hash"`
	Signer     string    `json:"signer"`
	Reason     string    `json:"reason"`
	GateHash   string    `json:"gate_report_hash,omitempty"`
	Hash       string    `json:"hash"`
}

// History lists the verified policy versions of (unit, sha), which of them
// is active and the activation records of that (unit, sha).
func (s *Store) History(unit, sha string) ([]HistoryEntry, []ActivationEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keyFor := keyForOf(s.cfg.Trusted())
	ps, err := s.verified(unit, sha, keyFor)
	if err != nil {
		return nil, nil, err
	}
	rep, states := s.verifyLogLocked(keyFor)
	if !rep.OK {
		return nil, nil, fmt.Errorf("activation log does not verify: %s", review.CleanText(rep.Error, 300))
	}
	st := states[stateKey(unit, sha)]
	var hist []HistoryEntry
	for _, p := range ps {
		hist = append(hist, HistoryEntry{PolicyVersion: p.PolicyVersion, Hash: p.Hash, PreviousHash: p.PreviousHash, CandidateRev: p.Source.Revision, CandidateHash: p.Source.CandidateHash,
			Signer: p.Source.Signer, CreatedAt: p.CreatedAt, Counts: p.AllowedByKind, Active: st != nil && st.Active && st.PolicyVersion == p.PolicyVersion})
	}
	acts, err := readActivations(s.LogDir(), unit, sha)
	return hist, acts, err
}

func readActivations(dir, unit, sha string) ([]ActivationEntry, error) {
	var out []ActivationEntry
	err := walkLog(dir, func(r LogRec) {
		a := r.Act
		if a.Unit == unit && a.SHA256 == sha {
			out = append(out, ActivationEntry{Seq: r.Seq, Time: r.Time, Action: a.Action, Version: a.PolicyVersion, PolicyHash: a.PolicyHash, Signer: a.Signer, Reason: a.Reason, GateHash: a.GateReportHash, Hash: a.Hash})
		}
	})
	return out, err
}

// verifyLogLocked verifies the activation log with signatures, machine and
// policy-hash cross-checks against the files on disk.
func (s *Store) verifyLogLocked(keyFor func(string) ed25519.PublicKey) (LogReport, map[string]*ActiveState) {
	// per (unit, sha): the highest version verified so far. A version is
	// verified against its OWN source candidate (and older), never against
	// newer candidates or newer policy files.
	type memoT struct {
		ps  []Policy
		err error
	}
	memo := map[string]memoT{}
	pin, perr := loadPins(s.PinPath(), s.cfg.PinMirror)
	if perr != nil {
		return LogReport{Dir: s.LogDir(), Error: "activation-log pin: " + perr.Error()}, map[string]*ActiveState{}
	}
	vc := VerifyCtx{KeyFor: keyFor, Machine: s.cfg.MachineID, GateDir: s.gatesDir(), GateAttest: s.cfg.GateAttest, Pin: pin, PolicyHash: func(unit, sha string, version int) (string, error) {
		k := stateKey(unit, sha)
		m, ok := memo[k]
		if !ok || (m.err == nil && version > len(m.ps)) {
			ps, err := s.verifiedUpTo(unit, sha, keyFor, version, false)
			memo[k] = memoT{ps, err}
			m = memo[k]
		}
		if m.err != nil {
			return "", m.err
		}
		if version < 1 || version > len(m.ps) {
			return "", fmt.Errorf("no such policy version")
		}
		return m.ps[version-1].Hash, nil
	}}
	return VerifyLog(s.LogDir(), vc)
}

// VerifyReport is the full verification of one (unit, sha) plus the log.
type VerifyReport struct {
	// Warnings are problems that do not affect the verified policies or the
	// log (for example a newer candidate that does not verify).
	Warnings []string    `json:"warnings,omitempty"`
	OK       bool        `json:"ok"`
	Policies ChainReport `json:"policy_chain"`
	Log      LogReport   `json:"activation_log"`
}

// Verify verifies the policy chain of (unit, sha) (recompiling from the
// signed candidates) and the whole activation log, signatures included.
func (s *Store) Verify(unit, sha string) (VerifyReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keyFor := keyForOf(s.cfg.Trusted())
	vdir, err := s.VersionDir(unit, sha)
	if err != nil {
		return VerifyReport{}, err
	}
	cs := s.loadCandidates(unit, sha, keyFor)
	resolve := cs.resolver()
	out := VerifyReport{Policies: VerifyPolicyChain(vdir, resolve)}
	if cs.err != nil {
		out.Warnings = append(out.Warnings, "candidate chain: "+review.CleanText(cs.err.Error(), 300))
	}
	out.Log, _ = s.verifyLogLocked(keyFor)
	out.OK = out.Policies.OK && out.Log.OK
	return out, nil
}

// ListEntry is one (unit, sha) with policies.
type ListEntry struct {
	Unit     string `json:"unit"`
	SHA256   string `json:"sha256"`
	Versions int    `json:"versions"`
	Latest   int    `json:"latest_version"`
	Active   int    `json:"active_version,omitempty"`
	// State is never_activated | active | deactivated | log_unverifiable.
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
	Warning string `json:"warning,omitempty"`
}

// ErrLogUnverifiable marks every error caused by an activation log that does
// not verify. Consumers MUST treat it as "keep the last loaded state / fail
// closed", never as "no policy / no cage".
var ErrLogUnverifiable = errors.New("activation log does not verify (fail closed)")

// List enumerates every (unit, sha) that has a policy directory.
func (s *Store) List() ([]ListEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keyFor := keyForOf(s.cfg.Trusted())
	root := filepath.Join(s.cfg.Dir, "versions")
	units, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	rep, states := s.verifyLogLocked(keyFor)
	var out []ListEntry
	for _, u := range units {
		if !u.IsDir() || !review.ValidUnitName(u.Name()) {
			continue
		}
		shas, _ := os.ReadDir(filepath.Join(root, u.Name()))
		for _, sh := range shas {
			if !sh.IsDir() || !review.ValidSHA256(sh.Name()) {
				continue
			}
			e := ListEntry{Unit: u.Name(), SHA256: sh.Name(), State: "never_activated"}
			ps, err := s.verified(u.Name(), sh.Name(), keyFor)
			if err != nil {
				e.Error = review.CleanText(err.Error(), 300)
			}
			e.Versions = len(ps)
			if len(ps) > 0 {
				e.Latest = ps[len(ps)-1].PolicyVersion
			}
			switch st := states[stateKey(u.Name(), sh.Name())]; {
			case !rep.OK:
				// never render "not active" when the log does not verify
				e.State = "log_unverifiable"
				e.Error = strings.TrimSpace("LOG UNVERIFIABLE (fail closed): " + review.CleanText(rep.Error, 200) + " " + e.Error)
			case st != nil && st.Active:
				e.State, e.Active = "active", st.PolicyVersion
			case st != nil:
				e.State = "deactivated"
			}
			out = append(out, e)
		}
	}
	if !rep.OK {
		return out, fmt.Errorf("%w: %s", ErrLogUnverifiable, review.CleanText(rep.Error, 300))
	}
	return out, nil
}

// ActiveReport is what is live. P6 reads this (and Policy for one unit).
//
// P6 CONSUMER CONTRACT: a returned ERROR (or a report with LogOK false) means
// "the live state cannot be determined": keep the LAST LOADED state and fail
// closed. It never means "no policy" or "no cage". "No policy is active" is
// only ever stated by a report with a nil error and State never_activated or
// deactivated, and even then this subsystem enforces nothing by itself.
type ActiveReport struct {
	// State (set when unit and sha are given): never_activated | active |
	// deactivated | unknown_unit. (log_unverifiable is an error, not a report.)
	State    string        `json:"state,omitempty"`
	LogOK    bool          `json:"log_ok"`
	LogSeq   uint64        `json:"log_last_seq"`
	LogHead  string        `json:"log_head_hash,omitempty"`
	States   []ActiveState `json:"states"`
	Policy   *Policy       `json:"policy,omitempty"`
	Warnings []string      `json:"warnings,omitempty"`
}

// cachedActive is a verified Active result with the file fingerprint it was
// computed from.
type cachedActive struct {
	fp  string
	at  time.Time
	rep ActiveReport
}

// activeCacheMaxAge bounds how long a verified result is reused even when no
// file changed: a conservative periodic full re-verification.
var activeCacheMaxAge = 30 * time.Second

func statSig(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%d/%d/%d/%o/%d", fi.Size(), fi.ModTime().UnixNano(), inodeOf(fi), fi.Mode(), ctimeOf(fi))
}

func dirSig(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "-"
	}
	var b strings.Builder
	for _, e := range ents {
		fmt.Fprintf(&b, "%s=%s;", e.Name(), statSig(filepath.Join(dir, e.Name())))
	}
	return b.String()
}

// fingerprint identifies every input of an Active verification: the log,
// head, sentinel and pin files, the stored gate reports, the policy and
// candidate files of the unit and the trusted keys.
func (s *Store) fingerprint(unit, sha string, trusted map[string]ed25519.PublicKey) string {
	h := sha256.New()
	ids := make([]string, 0, len(trusted))
	for id := range trusted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(h, "key %s %x;", id, []byte(trusted[id]))
	}
	ld := s.LogDir()
	fmt.Fprintf(h, "log %s head %s init %s pin %s gates %s;", statSig(filepath.Join(ld, logFile)), statSig(filepath.Join(ld, logHeadFile)),
		statSig(filepath.Join(ld, sentinelFile)), statSig(s.PinPath())+statSig(s.cfg.PinMirror), dirSig(s.gatesDir()))
	if unit != "" && sha != "" {
		if vd, err := s.VersionDir(unit, sha); err == nil {
			fmt.Fprintf(h, "ver %s;", dirSig(vd))
		}
		if cd, err := s.candDir(unit, sha); err == nil {
			fmt.Fprintf(h, "cand %s;", dirSig(cd))
		}
	}
	// the log verification cross-checks every unit's policies
	fmt.Fprintf(h, "all %s;", dirSig(filepath.Join(s.cfg.Dir, "versions")))
	return hex.EncodeToString(h.Sum(nil))
}

// Active recomputes what is live from the files and the signed log ONLY
// (daemon memory is never consulted, except a short-lived cache keyed by the
// identity of every input file, re-verified in full at least every
// activeCacheMaxAge). A log or policy that does not verify is an ERROR, not
// "nothing active": the caller must fail closed (see ActiveReport). With
// unit and sha the verified live policy is included; a unit without a sha
// (or the reverse) is ambiguous and an error.
//
// The active policy is verified against ITS OWN source candidate chain
// (revisions up to its source revision) and policy versions up to its own:
// a bad newer candidate or a corrupt newer policy file does not make the
// live policy unverifiable; it is returned in Warnings.
func (s *Store) Active(unit, sha string) (ActiveReport, error) {
	if (unit == "") != (sha == "") {
		return ActiveReport{}, fmt.Errorf("ambiguous request: give both unit and sha256, or neither")
	}
	if unit != "" && (!review.ValidUnitName(unit) || !review.ValidSHA256(sha)) {
		return ActiveReport{}, fmt.Errorf("invalid unit or sha256")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	trusted := s.cfg.Trusted()
	fp := s.fingerprint(unit, sha, trusted)
	ck := unit + "\x00" + sha
	s.cacheMu.Lock()
	if c, ok := s.cache[ck]; ok && c.fp == fp && time.Since(c.at) < activeCacheMaxAge {
		s.cacheMu.Unlock()
		return cloneActive(c.rep), nil
	}
	s.cacheMu.Unlock()

	out, err := s.activeLocked(unit, sha, keyForOf(trusted))
	if err == nil {
		s.cacheMu.Lock()
		if len(s.cache) > 64 {
			s.cache = map[string]cachedActive{}
		}
		s.cache[ck] = cachedActive{fp: fp, at: time.Now(), rep: cloneActive(out)}
		s.cacheMu.Unlock()
	}
	return out, err
}

func cloneActive(r ActiveReport) ActiveReport {
	r.States = append([]ActiveState{}, r.States...)
	r.Warnings = append([]string(nil), r.Warnings...)
	if r.Policy != nil {
		p := *r.Policy
		r.Policy = &p
	}
	return r
}

func (s *Store) activeLocked(unit, sha string, keyFor func(string) ed25519.PublicKey) (ActiveReport, error) {
	s.verifies.Add(1)
	rep, states := s.verifyLogLocked(keyFor)
	if !rep.OK {
		return ActiveReport{LogSeq: rep.LastSeq}, fmt.Errorf("%w: %s", ErrLogUnverifiable, review.CleanText(rep.Error, 300))
	}
	out := ActiveReport{LogOK: true, LogSeq: rep.LastSeq, LogHead: rep.Head, States: []ActiveState{}}
	for _, st := range rep.States {
		if unit != "" && st.Unit != unit {
			continue
		}
		if sha != "" && st.SHA256 != sha {
			continue
		}
		out.States = append(out.States, st)
	}
	if unit == "" {
		return out, nil
	}
	st := states[stateKey(unit, sha)]
	switch {
	case st != nil && st.Active:
		out.State = "active"
	case st != nil:
		out.State = "deactivated"
	default:
		out.State = "unknown_unit"
		vd, _ := s.VersionDir(unit, sha)
		cd, _ := s.candDir(unit, sha)
		for _, d := range []string{vd, cd} {
			if d != "" {
				if fi, err := os.Stat(d); err == nil && fi.IsDir() {
					out.State = "never_activated"
				}
			}
		}
	}
	if st == nil || !st.Active {
		return out, nil
	}
	// the live policy: strict first (nothing to warn about); if the full set
	// does not verify, the live version alone must, and the rest is a warning
	ps, err := s.verifiedUpTo(unit, sha, keyFor, 0, false)
	if err != nil {
		var werr = err
		ps, err = s.verifiedUpTo(unit, sha, keyFor, st.PolicyVersion, false)
		if err != nil {
			return out, err
		}
		out.Warnings = append(out.Warnings, "newer entries do not verify (the live policy does): "+review.CleanText(werr.Error(), 300))
	} else if cs := s.loadCandidates(unit, sha, keyFor); cs.err != nil {
		out.Warnings = append(out.Warnings, "candidate chain: "+review.CleanText(cs.err.Error(), 300))
	}
	p, err := pick(ps, st.PolicyVersion)
	if err != nil || p.Hash != st.PolicyHash {
		return out, fmt.Errorf("active policy v%d does not verify", st.PolicyVersion)
	}
	out.Policy = &p
	return out, nil
}

// ---------------------------------------------------------------- activation

// PrepareReq asks for an unsigned activation.
type PrepareReq struct {
	Unit    string
	SHA     string
	Version int // activate / rollback target (deactivate: the active version, or 0)
	Action  Action
	Reason  string
	Signer  string
}

// GateError is a refusal by the gate: nothing is prepared.
type GateError struct {
	Blockers []string
	Report   *GateReport
}

func (e *GateError) Error() string {
	return "activation refused by the gate: " + review.CleanText(strings.Join(e.Blockers, "; "), 500)
}

// Prepared is the operator-facing view of a prepared activation.
type Prepared struct {
	Activation Activation   `json:"activation"`
	Policy     Policy       `json:"-"`
	PolicyInfo PolicyInfo   `json:"policy"`
	Diff       *Diff        `json:"diff,omitempty"`
	Gate       *GateReport  `json:"gate,omitempty"`
	GateStatus string       `json:"gate_status"`
	Current    *ActiveState `json:"current,omitempty"`
}

// PolicyInfo summarises the policy being activated.
type PolicyInfo struct {
	Version       int            `json:"policy_version"`
	Hash          string         `json:"hash"`
	CandidateRev  int            `json:"candidate_revision"`
	CandidateHash string         `json:"candidate_hash"`
	AllowedByTier map[string]int `json:"allowed_by_tier"`
	AllowedByKind map[string]int `json:"allowed_by_kind"`
	Unmapped      int            `json:"accepted_but_unmapped"`
	NotAllowed    int            `json:"not_allowed"`
	// EnforcedEntries counts the entries the kernel cage can act on.
	// NamedNotEnforced domain allows and RecordOnly audit entries allow
	// NOTHING today; ListenPeerScopedNotEnforced inbound entries carry a peer
	// class the consumer cannot enforce yet. They are NOT in AllowedBy*.
	EnforcedEntries             int `json:"enforced_entries"`
	NamedNotEnforced            int `json:"named_not_enforced"`
	RecordOnly                  int `json:"record_only"`
	ListenPeerScopedNotEnforced int `json:"listen_peer_scoped_not_enforced"`
	// ExerciseWaivers lists the signed per-entry owner waivers of the policy
	// (entries the soak is allowed not to exercise). Shown to the owner at
	// activation review; omitted when there are none.
	ExerciseWaivers []WaiverInfo `json:"exercise_waivers,omitempty"`
}

func infoOf(p Policy) PolicyInfo {
	_, peerScoped := p.ListenEndpoints()
	return PolicyInfo{Version: p.PolicyVersion, Hash: p.Hash, CandidateRev: p.Source.Revision, CandidateHash: p.Source.CandidateHash,
		AllowedByTier: p.AllowedByTier, AllowedByKind: p.AllowedByKind, Unmapped: len(p.Unmapped), NotAllowed: len(p.NotAllowed) + len(p.DeferredNotAllowed),
		EnforcedEntries: p.EntryCount(), NamedNotEnforced: p.NamedNotEnforced(), RecordOnly: p.RecordOnly(), ListenPeerScopedNotEnforced: peerScoped, ExerciseWaivers: p.ExerciseWaivers()}
}

// decide applies the activation rules against the replayed state and returns
// the target policy, whether a gate is needed and the active policy the diff
// is taken against. Shared by Prepare and Commit.
func (s *Store) decide(req PrepareReq, st *ActiveState, ps []Policy) (target Policy, needGate bool, active *Policy, err error) {
	byVer := func(v int) (Policy, error) {
		if v < 1 || v > len(ps) {
			return Policy{}, fmt.Errorf("no policy v%d (have v1..v%d)", v, len(ps))
		}
		return ps[v-1], nil
	}
	if st != nil && st.Active {
		a, e := byVer(st.PolicyVersion)
		if e != nil || a.Hash != st.PolicyHash {
			return Policy{}, false, nil, fmt.Errorf("the active policy v%d does not verify", st.PolicyVersion)
		}
		active = &a
	}
	switch req.Action {
	case ActionActivate:
		if target, err = byVer(req.Version); err != nil {
			return
		}
		if active != nil && target.PolicyVersion <= active.PolicyVersion {
			return target, false, active, fmt.Errorf("v%d is not newer than the active v%d: use rollback to go back", target.PolicyVersion, active.PolicyVersion)
		}
		return target, true, active, nil
	case ActionRollback:
		if active == nil {
			return Policy{}, false, nil, fmt.Errorf("nothing is active: there is nothing to roll back")
		}
		if target, err = byVer(req.Version); err != nil {
			return
		}
		if target.PolicyVersion >= active.PolicyVersion {
			return target, false, active, fmt.Errorf("rollback must target an OLDER version than the active v%d", active.PolicyVersion)
		}
		_, wasLive := st.Ever[target.PolicyVersion]
		return target, !(wasLive && st.Ever[target.PolicyVersion] == target.Hash), active, nil
	case ActionDeactivate:
		if active == nil {
			return Policy{}, false, nil, fmt.Errorf("nothing is active")
		}
		if req.Version != 0 && req.Version != active.PolicyVersion {
			return *active, false, active, fmt.Errorf("deactivate names the active version v%d, not v%d", active.PolicyVersion, req.Version)
		}
		return *active, false, active, nil
	}
	return Policy{}, false, nil, fmt.Errorf("unknown action %q (activate, rollback, deactivate)", review.CleanText(string(req.Action), 16))
}

func (s *Store) runGate(ctx context.Context, unit, sha string, target Policy, active *Policy, now time.Time) (*GateReport, error) {
	rep, err := s.cfg.Gate.Gate(ctx, unit, sha, target, active)
	if err != nil {
		return nil, &GateError{Blockers: []string{err.Error()}}
	}
	if s.cfg.GateAttest != nil {
		if aerr := s.cfg.GateAttest(rep); aerr != nil {
			return &rep, &GateError{Blockers: []string{"gate report attestation: " + aerr.Error()}, Report: &rep}
		}
	}
	if bad := CheckGate(rep, target, DiffPolicies(active, target).Summary(), now); len(bad) > 0 {
		// a failing report carries the gate's own reasons (soak length, would-blocks,
		// loss ...): show them first, the generic shape checks after
		return &rep, &GateError{Blockers: append(append([]string(nil), rep.Blockers...), bad...), Report: &rep}
	}
	return &rep, nil
}

// Prepare builds the unsigned activation for the operator to sign. The
// signer must be a trusted key id; a gate is run when the action needs one
// and a refusal (including the default RefuseGate) prepares nothing.
func (s *Store) Prepare(ctx context.Context, req PrepareReq, now time.Time) (Prepared, error) {
	if !review.ValidUnitName(req.Unit) || !review.ValidSHA256(req.SHA) {
		return Prepared{}, fmt.Errorf("invalid unit or sha256")
	}
	if !review.ValidSignerID(req.Signer) {
		return Prepared{}, fmt.Errorf("invalid signer id")
	}
	if err := ValidateReason(req.Reason); err != nil {
		return Prepared{}, fmt.Errorf("a visible written reason is required: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	trusted := s.cfg.Trusted()
	if trusted[req.Signer] == nil {
		return Prepared{}, fmt.Errorf("signer %q is not a trusted key", review.CleanText(req.Signer, 64))
	}
	keyFor := keyForOf(trusted)
	rep, states := s.verifyLogLocked(keyFor)
	if !rep.OK {
		return Prepared{}, fmt.Errorf("activation log does not verify (fail closed): %s", review.CleanText(rep.Error, 300))
	}
	ps, err := s.verified(req.Unit, req.SHA, keyFor)
	if err != nil {
		return Prepared{}, err
	}
	st := states[stateKey(req.Unit, req.SHA)]
	target, needGate, active, err := s.decide(req, st, ps)
	if err != nil {
		return Prepared{}, err
	}
	out := Prepared{Policy: target, PolicyInfo: infoOf(target), GateStatus: "not required"}
	if st != nil {
		c := *st
		out.Current = &c
	}
	if req.Action != ActionDeactivate {
		d := DiffPolicies(active, target)
		out.Diff = &d
	}
	a := Activation{Format: ActivationFormat, FormatVersion: FormatVersion, Unit: req.Unit, SHA256: req.SHA, PolicyVersion: target.PolicyVersion, PolicyHash: target.Hash,
		Action: req.Action, Reason: req.Reason, MachineID: s.cfg.MachineID, PreparedAt: now.UTC(), ExpiresAt: now.UTC().Add(ActivationWindow), Signer: req.Signer}
	if st != nil {
		a.PreviousHash = st.LastHash
	}
	if needGate {
		g, gerr := s.runGate(ctx, req.Unit, req.SHA, target, active, now)
		out.Gate = g
		if gerr != nil {
			out.GateStatus = "REFUSED"
			return out, gerr
		}
		out.GateStatus = "passed (shadow gate " + g.Hash[:12] + ")"
		a.GateReportHash = g.Hash
	}
	a.Hash = a.ComputeHash()
	if err := a.validateShape(); err != nil {
		return out, err
	}
	out.Activation = a
	s.prepared[a.Hash] = &prepared{act: a, gate: out.Gate}
	for h, p := range s.prepared {
		if now.After(p.act.ExpiresAt) {
			delete(s.prepared, h)
		}
	}
	for len(s.prepared) > maxPrepared {
		oldest := ""
		for h, p := range s.prepared {
			if oldest == "" || p.act.PreparedAt.Before(s.prepared[oldest].act.PreparedAt) || (p.act.PreparedAt.Equal(s.prepared[oldest].act.PreparedAt) && h < oldest) {
				oldest = h
			}
		}
		delete(s.prepared, oldest)
	}
	return out, nil
}

// Commit makes a prepared activation live with the operator's signature.
// The signer must be the one the activation was prepared for and a trusted
// key (checked, with the window and the machine binding, BEFORE anything is
// written); the signature must verify; the policy file and its source
// candidate chain are re-verified; the (unit, sha) activation head must be
// unchanged since prepare; a gate-requiring action re-runs the gate.
//
// A wrong signer or bad signature does not consume the prepared activation
// (a typo must not force a re-prepare) but counts as an attempt; after
// maxCommitAttempts it is invalidated. Every other outcome is single-use.
func (s *Store) Commit(ctx context.Context, hash, signature, signer string, now time.Time) (Activation, ActiveState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.prepared[hash]
	if p == nil {
		return Activation{}, ActiveState{}, fmt.Errorf("no prepared activation with this hash (expired, daemon restarted or never prepared): prepare again")
	}
	a := p.act
	retry := func(err error) (Activation, ActiveState, error) {
		p.attempts++
		if p.attempts >= maxCommitAttempts {
			delete(s.prepared, hash)
			return Activation{}, ActiveState{}, fmt.Errorf("%w (attempt %d of %d: the prepared activation is invalidated; prepare again)", err, p.attempts, maxCommitAttempts)
		}
		return Activation{}, ActiveState{}, fmt.Errorf("%w (attempt %d of %d)", err, p.attempts, maxCommitAttempts)
	}
	if now.Before(a.PreparedAt.Add(-clockSkew)) || now.After(a.ExpiresAt) {
		delete(s.prepared, hash)
		return Activation{}, ActiveState{}, fmt.Errorf("signature window expired (%s): prepare and sign again", ActivationWindow)
	}
	if a.MachineID != s.cfg.MachineID {
		delete(s.prepared, hash)
		return Activation{}, ActiveState{}, fmt.Errorf("activation is bound to another machine")
	}
	if signer != a.Signer {
		return retry(fmt.Errorf("signer %q does not match the signer %q this activation was prepared for", review.CleanText(signer, 64), review.CleanText(a.Signer, 64)))
	}
	trusted := s.cfg.Trusted()
	pub := trusted[signer]
	if pub == nil {
		return retry(fmt.Errorf("signer %q is not a trusted key", review.CleanText(signer, 64)))
	}
	if sig, err := base64.StdEncoding.DecodeString(signature); err != nil || len(sig) != ed25519.SignatureSize {
		return retry(fmt.Errorf("invalid signature encoding"))
	}
	a.Signature = signature
	if err := a.VerifySignature(pub); err != nil {
		return retry(fmt.Errorf("operator signature rejected: %w", err))
	}
	delete(s.prepared, hash) // single use from here: a replayed signature finds nothing

	keyFor := keyForOf(trusted)
	rep, states := s.verifyLogLocked(keyFor)
	if !rep.OK {
		return Activation{}, ActiveState{}, fmt.Errorf("activation log does not verify (fail closed): %s", review.CleanText(rep.Error, 300))
	}
	st := states[stateKey(a.Unit, a.SHA256)]
	wantPrev := ""
	if st != nil {
		wantPrev = st.LastHash
	}
	if a.PreviousHash != wantPrev {
		return Activation{}, ActiveState{}, fmt.Errorf("another activation of this unit landed since prepare: prepare and sign again")
	}
	ps, err := s.verified(a.Unit, a.SHA256, keyFor)
	if err != nil {
		return Activation{}, ActiveState{}, err
	}
	target, needGate, active, err := s.decide(PrepareReq{Unit: a.Unit, SHA: a.SHA256, Version: a.PolicyVersion, Action: a.Action}, st, ps)
	if err != nil {
		return Activation{}, ActiveState{}, err
	}
	if target.Hash != a.PolicyHash {
		return Activation{}, ActiveState{}, fmt.Errorf("policy v%d changed since prepare", a.PolicyVersion)
	}
	if needGate != (a.GateReportHash != "") {
		return Activation{}, ActiveState{}, fmt.Errorf("gate requirement changed since prepare: prepare and sign again")
	}
	if needGate {
		if _, gerr := s.runGate(ctx, a.Unit, a.SHA256, target, active, now); gerr != nil {
			return Activation{}, ActiveState{}, gerr
		}
		// the report this activation names is the one persisted: it must
		// exist, be the prepared one and still pass at commit time
		if p.gate == nil || p.gate.Hash != a.GateReportHash {
			return Activation{}, ActiveState{}, fmt.Errorf("prepared gate report does not match the activation: prepare again")
		}
		if bad := CheckGate(*p.gate, target, DiffPolicies(active, target).Summary(), now); len(bad) > 0 {
			return Activation{}, ActiveState{}, &GateError{Blockers: bad, Report: p.gate}
		}
		if s.cfg.GateAttest != nil {
			if aerr := s.cfg.GateAttest(*p.gate); aerr != nil {
				return Activation{}, ActiveState{}, &GateError{Blockers: []string{"gate report attestation: " + aerr.Error()}, Report: p.gate}
			}
		}
		if err := storeGate(s.gatesDir(), *p.gate); err != nil {
			return Activation{}, ActiveState{}, fmt.Errorf("persisting the gate report: %w", err)
		}
	}
	// the exact rule set the verifier applies to the new record
	probe := map[string]*ActiveState{}
	for k, v := range states {
		cp := *v
		cp.Ever = map[int]string{}
		for ver, h := range v.Ever {
			cp.Ever[ver] = h
		}
		probe[k] = &cp
	}
	if err := applyRec(probe, LogRec{Seq: rep.LastSeq + 1, Time: now.UTC(), Act: a}, VerifyCtx{KeyFor: keyFor, Machine: s.cfg.MachineID, GateDir: s.gatesDir(), GateAttest: s.cfg.GateAttest}); err != nil {
		return Activation{}, ActiveState{}, err
	}
	rec, err := s.log.append(a, now)
	if err == nil || errors.Is(err, ErrHeadWriteFailed) {
		s.recordPin(rec.Seq, rec.Hash) // the record IS in the log either way
	}
	if err != nil {
		if errors.Is(err, ErrHeadWriteFailed) {
			// the record IS in the log: hand it back so nothing reads this as
			// "nothing happened" and retries
			return a, *probe[stateKey(a.Unit, a.SHA256)], fmt.Errorf("activation RECORDED (seq %d) but the head write failed: run `policy verify`; do NOT retry: %w", rep.LastSeq+1, err)
		}
		return Activation{}, ActiveState{}, err
	}
	return a, *probe[stateKey(a.Unit, a.SHA256)], nil
}

// LogInfo is the operator view of the log.
func (s *Store) LogInfo() (seq uint64, hash string) { return s.log.headOf() }
