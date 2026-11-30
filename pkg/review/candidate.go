package review

import (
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
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// CandidateFormat identifies a review candidate document.
const CandidateFormat = "xhelix.review.candidate"

// MaxCandidateBytes bounds a stored or verified candidate file.
const MaxCandidateBytes = 16 << 20

// CandItem is one item as recorded in a candidate.
type CandItem struct {
	ID           string            `json:"id"`
	Kind         tier.Kind         `json:"kind"`
	Key          string            `json:"key"`
	Tier         tier.Tier         `json:"tier"`
	Rubric       string            `json:"rubric"`
	EvidenceHash string            `json:"evidence_hash"`
	Reasons      []tier.Reason     `json:"reasons,omitempty"`
	Evidence     map[string]string `json:"evidence,omitempty"`
	FirstSeen    time.Time         `json:"first_seen,omitempty"`
	LastSeen     time.Time         `json:"last_seen,omitempty"`
	Action       Action            `json:"action"`
	Mode         Mode              `json:"mode,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	DecidedBy    string            `json:"decided_by"`
	DecidedAt    time.Time         `json:"decided_at"`
	DecisionSeq  uint64            `json:"decision_seq"`
	Owner        *OwnerSpec        `json:"owner,omitempty"`
	// Disposition is the P4-facing meaning: accepted | not_allowed |
	// deferred_not_allowed.
	Disposition string `json:"disposition"`
}

// Candidate is the signed, versioned, immutable output of a review. It is
// never applied automatically. Hash covers every field except Hash and
// Signature (Go struct field order + sorted map keys make the JSON
// canonical); Signature is Ed25519 over a domain-separated payload of the
// same bytes with the hash filled in.
type Candidate struct {
	Format  string `json:"format"`
	Version int    `json:"version"` // document format version

	Unit   string `json:"unit"`
	SHA256 string `json:"sha256"`
	Rubric string `json:"rubric"`
	// Revision is the per-(unit, sha) candidate version: 1, 2, 3 ... A new
	// finalisation supersedes the previous one and names it in PreviousHash.
	Revision     int    `json:"revision"`
	PreviousHash string `json:"previous_hash,omitempty"`
	ReviewID     string `json:"review_id"`
	MachineID    string `json:"machine_id"`

	CreatedAt   time.Time `json:"created_at"`  // review start
	PreparedAt  time.Time `json:"prepared_at"` // finalisation time (signature window anchor)
	SignWindows int64     `json:"sign_window_seconds"`

	Readiness       Readiness `json:"readiness"`
	StartDossier    string    `json:"start_dossier_hash"`
	FinalDossier    string    `json:"final_dossier_hash"`
	ItemLog         LogHead   `json:"item_log_head"`
	DecisionLogHead LogHead   `json:"decision_log_head"`

	Accepted   []CandItem `json:"accepted"`
	Rejected   []CandItem `json:"rejected"`
	Deferred   []CandItem `json:"deferred"`
	OwnerAdded []CandItem `json:"owner_added"`

	AllowDeferred bool           `json:"allow_deferred"`
	Counts        map[string]int `json:"counts"` // "<tier>:<disposition>" and totals
	Signer        string         `json:"signer"`

	Hash      string `json:"hash"`
	Signature string `json:"signature,omitempty"`
}

func (c Candidate) canonical() ([]byte, error) {
	c.Hash, c.Signature = "", ""
	return json.Marshal(c)
}

// ComputeHash is the candidate hash. It is "" when the candidate cannot be
// encoded: an empty body is never hashed.
func (c Candidate) ComputeHash() string {
	raw, err := c.canonical()
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(append([]byte("xhelix.review.candidate.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// SigningPayload is what the operator key signs: it binds the candidate
// hash (and through it every field) to a domain separator.
func (c Candidate) SigningPayload() []byte {
	return []byte("xhelix.review.signature.v1\x00" + c.Hash)
}

// Sign sets Hash and Signature. The private key is used only here, in the
// operator's process; the daemon never sees it.
func (c *Candidate) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key")
	}
	c.Hash = c.ComputeHash()
	if c.Hash == "" {
		c.Signature = ""
		return fmt.Errorf("candidate cannot be encoded: refusing to sign")
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, c.SigningPayload()))
	return nil
}

// VerifyHash checks structure and hash (no signature).
func (c Candidate) VerifyHash() error {
	if c.Format != CandidateFormat || c.Version != FormatVersion {
		return fmt.Errorf("not a v%d %s document", FormatVersion, CandidateFormat)
	}
	if c.Hash == "" || c.Hash != c.ComputeHash() {
		return fmt.Errorf("candidate hash mismatch (modified)")
	}
	return nil
}

// VerifySignature checks hash and the Ed25519 signature against pub.
func (c Candidate) VerifySignature(pub ed25519.PublicKey) error {
	if err := c.VerifyHash(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature encoding")
	}
	if !ed25519.Verify(pub, c.SigningPayload(), sig) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// ParseCandidate decodes a candidate strictly and boundedly.
func ParseCandidate(r io.Reader) (Candidate, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxCandidateBytes+1))
	if err != nil {
		return Candidate{}, err
	}
	if len(raw) > MaxCandidateBytes {
		return Candidate{}, fmt.Errorf("candidate exceeds %d bytes", MaxCandidateBytes)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return Candidate{}, fmt.Errorf("candidate decode: %w", err)
	}
	var c Candidate
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Candidate{}, fmt.Errorf("candidate decode: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Candidate{}, fmt.Errorf("trailing data after candidate")
	}
	// Go's decoder matches keys case-insensitively and a missing key reads as
	// its zero value. Require the document to be exactly what this package
	// writes: re-encoding the decoded struct must reproduce every key (same
	// spelling, same presence) and value.
	enc, err := json.Marshal(c)
	if err != nil {
		return Candidate{}, fmt.Errorf("candidate re-encode: %w", err)
	}
	var a, b any
	if json.Unmarshal(raw, &a) != nil || json.Unmarshal(enc, &b) != nil || !reflect.DeepEqual(a, b) {
		return Candidate{}, fmt.Errorf("candidate is not in canonical form (case-variant, missing or altered keys)")
	}
	return c, nil
}

const maxJSONDepth = 64

// rejectDuplicateKeys fails on a repeated key (exact or differing only in
// case) in any JSON object: the decoder would silently keep the last one.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	return scanJSON(dec, 0)
}

func scanJSON(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nested deeper than %d", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			lk := strings.ToLower(k)
			if seen[lk] {
				return fmt.Errorf("duplicate key %q", CleanText(k, 64))
			}
			seen[lk] = true
			if err := scanJSON(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanJSON(dec, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}

// LoadCandidate reads one candidate file.
func LoadCandidate(path string) (Candidate, error) {
	f, err := os.Open(path)
	if err != nil {
		return Candidate{}, err
	}
	defer f.Close()
	return ParseCandidate(f)
}

// ParsePublicKey accepts the trusted-keys.d format (base64 of the 32 raw
// bytes), optionally with surrounding whitespace.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be base64 of %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// ChainReport is the result of verifying a directory of candidates.
type ChainReport struct {
	Dir      string   `json:"dir"`
	Versions int      `json:"versions"`
	Head     string   `json:"head_hash,omitempty"`
	OK       bool     `json:"ok"`
	Errors   []string `json:"errors,omitempty"`
}

var candFile = regexp.MustCompile(`^candidate-v([0-9]{4,})\.json$`)

func candName(rev int) string { return fmt.Sprintf("candidate-v%04d.json", rev) }

// VerifyChain verifies every candidate under dir (one unit+sha): hash,
// signature (when pub is given), contiguous revisions, previous_hash links,
// and that unit/sha/machine are constant. Offline; no daemon.
func VerifyChain(dir string, pub ed25519.PublicKey) ChainReport {
	if pub == nil {
		return VerifyChainWith(dir, nil)
	}
	return VerifyChainWith(dir, func(string) ed25519.PublicKey { return pub })
}

// VerifyChainWith is VerifyChain with a per-signer key lookup (the daemon's
// trusted-keys.d); keyFor == nil verifies hashes and links only.
func VerifyChainWith(dir string, keyFor func(signer string) ed25519.PublicKey) ChainReport {
	rep := ChainReport{Dir: dir}
	entries, err := os.ReadDir(dir)
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
		return rep
	}
	var revs []int
	for _, e := range entries {
		if m := candFile.FindStringSubmatch(e.Name()); m != nil && e.Type().IsRegular() {
			n, _ := strconv.Atoi(m[1])
			revs = append(revs, n)
		}
	}
	sort.Ints(revs)
	prev := ""
	var first *Candidate
	for i, rev := range revs {
		bad := func(msg string) { rep.Errors = append(rep.Errors, fmt.Sprintf("v%d: %s", rev, msg)) }
		c, err := LoadCandidate(filepath.Join(dir, candName(rev)))
		if err != nil {
			bad(err.Error())
			continue
		}
		if keyFor != nil {
			pub := keyFor(c.Signer)
			if pub == nil {
				bad("signer " + CleanText(c.Signer, 64) + " is not a trusted key")
			} else if err := c.VerifySignature(pub); err != nil {
				bad(err.Error())
			}
		} else if err := c.VerifyHash(); err != nil {
			bad(err.Error())
		}
		if err := c.ValidateContent(); err != nil {
			bad("content rules: " + err.Error())
		}
		if c.Revision != rev || rev != i+1 {
			bad(fmt.Sprintf("revision %d out of sequence (expected %d)", c.Revision, i+1))
		}
		if c.PreviousHash != prev {
			bad("previous_hash does not link to the previous version")
		}
		if first == nil {
			cc := c
			first = &cc
		} else if c.Unit != first.Unit || c.SHA256 != first.SHA256 || c.MachineID != first.MachineID {
			bad("unit, sha256 or machine differs from v1")
		}
		prev = c.Hash
		rep.Versions++
	}
	if len(revs) == 0 {
		rep.Errors = append(rep.Errors, "no candidates found")
	}
	rep.Head = prev
	rep.OK = len(rep.Errors) == 0
	return rep
}

// WriteCandidate stores a signed candidate immutably and atomically: the
// body is written to a private temp file, fsynced, made 0400 and then
// hard-linked to its final name (link fails if the name exists, so an
// existing candidate is never replaced and a reader never sees a partial
// file under a candidate name); the temp name is removed and the directory
// fsynced.
func WriteCandidate(dir string, c Candidate) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	if len(raw) > MaxCandidateBytes {
		return "", fmt.Errorf("candidate exceeds %d bytes", MaxCandidateBytes)
	}
	final := filepath.Join(dir, candName(c.Revision))
	if _, err := os.Lstat(final); err == nil {
		return "", fmt.Errorf("candidate revision %d already exists (candidates are immutable)", c.Revision)
	}
	// stale temp files of this revision (a crash before the link) are garbage
	if old, _ := filepath.Glob(filepath.Join(dir, "."+candName(c.Revision)+".tmp-*")); len(old) > 0 {
		for _, o := range old {
			_ = os.Remove(o)
		}
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp-%d-%d", candName(c.Revision), os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(tmp)
		return "", err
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
		return "", err
	}
	if err := os.Link(tmp, final); err != nil {
		os.Remove(tmp)
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("candidate revision %d already exists (candidates are immutable)", c.Revision)
		}
		return "", err
	}
	os.Remove(tmp)
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return final, nil
}

// CandidateReadError is a candidate file that could not be read or decoded.
// Last reports that it is the highest revision in its directory (the only
// place a torn write can legitimately sit).
type CandidateReadError struct {
	Rev  int
	Path string
	Last bool
	Err  error
}

func (e *CandidateReadError) Error() string { return fmt.Sprintf("v%d: %v", e.Rev, e.Err) }
func (e *CandidateReadError) Unwrap() error { return e.Err }

// ListCandidates loads every stored candidate of dir, oldest revision first.
func ListCandidates(dir string) ([]Candidate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var revs []int
	for _, e := range entries {
		if m := candFile.FindStringSubmatch(e.Name()); m != nil && e.Type().IsRegular() {
			n, _ := strconv.Atoi(m[1])
			revs = append(revs, n)
		}
	}
	sort.Ints(revs)
	var out []Candidate
	for i, r := range revs {
		p := filepath.Join(dir, candName(r))
		c, err := LoadCandidate(p)
		if err != nil {
			return out, &CandidateReadError{Rev: r, Path: p, Last: i == len(revs)-1, Err: err}
		}
		out = append(out, c)
	}
	return out, nil
}

// ValidateContent applies the review rules to a candidate's CONTENT: a
// correct hash and signature only prove who signed it, not that the signed
// decisions obey the locked owner decisions. It is run by chain
// verification and again before a candidate is written.
func (c Candidate) ValidateContent() error {
	var errs []string
	bad := func(f string, a ...any) {
		if len(errs) < 8 {
			errs = append(errs, fmt.Sprintf(f, a...))
		}
	}
	if !byPattern.MatchString(c.Signer) {
		bad("invalid signer id")
	}
	if c.Revision < 1 {
		bad("revision %d", c.Revision)
	}
	if !safeComponent(c.Unit) || !shaPattern.MatchString(c.SHA256) {
		bad("invalid unit or sha256")
	}
	if c.SignWindows != int64(FinalizeWindow/time.Second) {
		bad("sign window %ds", c.SignWindows)
	}
	rd := c.Readiness
	if !rd.Ready || len(rd.Blockers) > 0 || len(rd.OpenIncidents) > 0 {
		bad("readiness is not clean (ready=%v blockers=%d open_incidents=%d)", rd.Ready, len(rd.Blockers), len(rd.OpenIncidents))
	}
	if !(rd.DaysElapsed > 0) || rd.ActiveDays <= 0 {
		bad("readiness numbers are not plausible (days_elapsed=%v active_days=%d)", rd.DaysElapsed, rd.ActiveDays)
	}
	want := map[string]int{}
	seen := map[string]string{}
	list := func(name string, items []CandItem, act Action, disp string, owner bool) {
		for _, it := range items {
			if it.ID == "" || seen[it.ID] != "" {
				bad("%s: item %q is empty or listed twice (also in %s)", name, CleanText(it.ID, 32), seen[it.ID])
				continue
			}
			seen[it.ID] = name
			if it.Tier == tier.Critical || it.Tier == tier.Untiered {
				bad("%s: item %s is %s: a CRITICAL or untiered item can never be in a candidate", name, it.ID, it.Tier)
				continue
			}
			if it.Action != act || it.Disposition != disp {
				bad("%s: item %s has action %q / disposition %q", name, it.ID, it.Action, it.Disposition)
			}
			if owner != (it.Owner != nil) {
				bad("%s: item %s owner-added flag disagrees with its list", name, it.ID)
			}
			if !byPattern.MatchString(it.DecidedBy) {
				bad("%s: item %s has an invalid decided_by", name, it.ID)
			}
			if err := Allowed(Item{ID: it.ID, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Owner: it.Owner}, it.Action, it.Mode, it.Reason); err != nil {
				bad("%s: item %s: %v", name, it.ID, err)
			}
			want[disp]++
			want[it.Tier.String()+":"+disp]++
		}
	}
	list("accepted", c.Accepted, ActionAccept, "accepted", false)
	list("owner_added", c.OwnerAdded, ActionAccept, "accepted", true)
	list("rejected", c.Rejected, ActionReject, "not_allowed", false)
	list("deferred", c.Deferred, ActionDefer, "deferred_not_allowed", false)
	want["total"] = len(seen)
	want["owner_added"] = len(c.OwnerAdded)
	if !reflect.DeepEqual(want, c.Counts) {
		bad("counts do not match the item lists")
	}
	if len(c.Deferred) > 0 && !c.AllowDeferred {
		bad("deferred items without allow_deferred")
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(errs, "; "))
}
