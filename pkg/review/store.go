package review

import (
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
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

var (
	// ErrBlocked wraps a finalisation refusal; Report lists every blocker.
	ErrBlocked = errors.New("review is blocked")
	byPattern  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
)

// BlockedError carries the blockers of a refused finalisation.
type BlockedError struct{ Report Report }

func (e *BlockedError) Error() string {
	msgs := make([]string, 0, len(e.Report.Blockers))
	for _, b := range e.Report.Blockers {
		msgs = append(msgs, b.Code+": "+b.Message)
	}
	return "review is blocked: " + strings.Join(msgs, "; ")
}
func (e *BlockedError) Unwrap() error { return ErrBlocked }

// Meta describes one review.
type Meta struct {
	ID               string    `json:"id"`
	Unit             string    `json:"unit"`
	SHA256           string    `json:"sha256"`
	MachineID        string    `json:"machine_id"`
	Rubric           string    `json:"rubric"`
	StartedAt        time.Time `json:"started_at"`
	StartedBy        string    `json:"started_by"`
	StartDossier     string    `json:"start_dossier_hash"`
	ItemLogSeq       uint64    `json:"item_log_seq"`
	ItemLogHash      string    `json:"item_log_hash,omitempty"`
	Readiness        Readiness `json:"readiness"`
	Finalized        bool      `json:"finalized"`
	CandidateHash    string    `json:"candidate_hash,omitempty"`
	CandidateVersion int       `json:"candidate_revision,omitempty"`
}

type rstate struct {
	Meta
	decisions map[string]Decision
	owners    map[string]OwnerSpec
	ownerIDs  []string
}

type prepared struct {
	cand     Candidate
	review   string
	expires  time.Time
	attempts int // failed signature/binding attempts
}

// maxPrepared bounds the prepared candidates held in memory.
const maxPrepared = 16

// Store is the review state machine over the decision log and the immutable
// candidate files. It holds no private key.
type Store struct {
	mu       sync.Mutex
	dir      string
	log      *Log
	machine  string
	reviews  map[string]*rstate
	order    []string
	active   map[string]string // unit\0sha -> review id
	orphans  int
	prepared map[string]*prepared
	notes    []string // quarantined torn candidates etc. (last 16)
}

// Open opens (and verifies) the store under dir (created 0700):
//
//	dir/log/         hash-chained decision log
//	dir/candidates/  <unit>/<sha>/candidate-vNNNN.json (immutable)
func Open(dir, machineID string, opt LogOptions) (*Store, error) {
	if machineID == "" {
		return nil, fmt.Errorf("machine identity unavailable: reviews are bound to a machine")
	}
	s := &Store{dir: dir, machine: machineID, reviews: map[string]*rstate{}, active: map[string]string{}, prepared: map[string]*prepared{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l, err := OpenLog(filepath.Join(dir, "log"), opt, s.apply)
	if err != nil {
		return nil, err
	}
	s.log = l
	return s, nil
}

// LogDir is the decision-log directory (offline verification).
func (s *Store) LogDir() string { return filepath.Join(s.dir, "log") }

// LogInfo returns the log's operator view.
func (s *Store) LogInfo() Info { return s.log.Info() }

func akey(unit, sha string) string { return unit + "\x00" + sha }

// apply replays one verified record into the in-memory state.
func (s *Store) apply(r *Rec) {
	switch r.Type {
	case RecStarted:
		rs := &rstate{decisions: map[string]Decision{}, owners: map[string]OwnerSpec{}}
		rs.ID, rs.Unit, rs.SHA256, rs.MachineID, rs.Rubric = r.ReviewID, r.Unit, r.SHA256, r.MachineID, r.Rubric
		rs.StartedAt, rs.StartedBy, rs.StartDossier = r.Time, r.By, r.DossierHash
		rs.ItemLogSeq, rs.ItemLogHash = r.ItemLogSeq, r.ItemLogHash
		if r.Readiness != nil {
			rs.Readiness = *r.Readiness
		}
		s.reviews[rs.ID] = rs
		s.order = append(s.order, rs.ID)
		s.active[akey(r.Unit, r.SHA256)] = rs.ID
		s.evict()
	case RecDecision:
		rs := s.reviews[r.ReviewID]
		if rs == nil || rs.Finalized {
			s.orphans++
			return
		}
		rs.decisions[r.ItemID] = Decision{ItemID: r.ItemID, Kind: r.Kind, Key: r.Key, Tier: r.Tier, Rubric: r.Rubric, EvidenceHash: r.EvidenceHash,
			Action: r.Action, Mode: r.Mode, Reason: r.Reason, DecidedAt: r.Time, DecidedBy: r.By, Seq: r.Seq}
	case RecOwner:
		rs := s.reviews[r.ReviewID]
		if rs == nil || rs.Finalized || r.Owner == nil {
			s.orphans++
			return
		}
		if _, ok := rs.owners[r.ItemID]; !ok {
			rs.ownerIDs = append(rs.ownerIDs, r.ItemID)
		}
		rs.owners[r.ItemID] = *r.Owner
	case RecFinalized:
		rs := s.reviews[r.ReviewID]
		if rs == nil {
			s.orphans++
			return
		}
		rs.Finalized, rs.CandidateHash, rs.CandidateVersion = true, r.CandidateHash, r.CandidateVersion
		if s.active[akey(rs.Unit, rs.SHA256)] == rs.ID {
			delete(s.active, akey(rs.Unit, rs.SHA256))
		}
	}
}

// evict keeps at most MaxReviews in memory, dropping finished reviews first.
func (s *Store) evict() {
	for len(s.order) > MaxReviews {
		drop := -1
		for i, id := range s.order {
			if rs := s.reviews[id]; rs != nil && rs.Finalized {
				drop = i
				break
			}
		}
		if drop < 0 {
			drop = 0
		}
		id := s.order[drop]
		if rs := s.reviews[id]; rs != nil && s.active[akey(rs.Unit, rs.SHA256)] == id {
			delete(s.active, akey(rs.Unit, rs.SHA256))
		}
		delete(s.reviews, id)
		s.order = append(s.order[:drop], s.order[drop+1:]...)
	}
}

func safeComponent(s string) bool {
	return s != "" && len(s) <= 300 && !strings.ContainsAny(s, "/\x00") && !strings.HasPrefix(s, ".")
}

func (s *Store) candDir(unit, sha string) (string, error) {
	if !safeComponent(unit) || !shaPattern.MatchString(sha) {
		return "", fmt.Errorf("invalid unit or sha256")
	}
	return filepath.Join(s.dir, "candidates", unit, sha), nil
}

func (s *Store) append(recs []Rec, now time.Time) error {
	out, err := s.log.Append(recs, now)
	for i := range out {
		s.apply(&out[i])
	}
	return err
}

func (s *Store) checkSnap(rs *rstate, snap Snapshot) error {
	if snap.Unit != rs.Unit || snap.SHA256 != rs.SHA256 {
		return fmt.Errorf("snapshot is for a different unit or binary")
	}
	if snap.MachineID != rs.MachineID || rs.MachineID != s.machine {
		return fmt.Errorf("review is bound to machine %s, this is %s", rs.MachineID, snap.MachineID)
	}
	return nil
}

func (s *Store) note(msg string) {
	s.notes = append(s.notes, msg)
	if len(s.notes) > 16 {
		s.notes = s.notes[len(s.notes)-16:]
	}
}

// listCandidates is ListCandidates for the write paths. A TORN trailing
// candidate file (the highest revision, undecodable, and not the revision
// of a finalisation the decision log recorded) is the leftover of a crash
// during a write: it is renamed to <name>.torn (evidence preserved) and
// reported instead of bricking the (unit, sha) forever. An undecodable file
// anywhere else, or one the log says was finalised, still fails loudly.
func (s *Store) listCandidates(unit, sha, dir string) ([]Candidate, error) {
	cs, err := ListCandidates(dir)
	var ce *CandidateReadError
	if err == nil || !errors.As(err, &ce) || !ce.Last {
		return cs, err
	}
	for _, rs := range s.reviews {
		if rs.Unit == unit && rs.SHA256 == sha && rs.Finalized && rs.CandidateVersion == ce.Rev {
			return cs, err // a recorded finalisation: tampering or media damage, not a torn write
		}
	}
	torn := ce.Path + ".torn"
	for i := 1; ; i++ {
		if _, e := os.Lstat(torn); e != nil {
			break
		}
		torn = fmt.Sprintf("%s.torn.%d", ce.Path, i)
	}
	if rerr := os.Rename(ce.Path, torn); rerr != nil {
		return cs, err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		d.Close()
	}
	s.note(fmt.Sprintf("torn candidate v%d of %s quarantined as %s (%v)", ce.Rev, unit, filepath.Base(torn), ce.Err))
	return s.listCandidates(unit, sha, dir)
}

// heal finishes a finalisation whose candidate file was written but whose
// log record was not (crash in between).
func (s *Store) heal(rs *rstate, now time.Time) error {
	if rs == nil || rs.Finalized {
		return nil
	}
	dir, err := s.candDir(rs.Unit, rs.SHA256)
	if err != nil {
		return err
	}
	cs, err := s.listCandidates(rs.Unit, rs.SHA256, dir)
	if err != nil || len(cs) == 0 {
		return err
	}
	last := cs[len(cs)-1]
	if last.ReviewID != rs.ID {
		return nil
	}
	return s.append([]Rec{{Type: RecFinalized, ReviewID: rs.ID, Unit: rs.Unit, SHA256: rs.SHA256, By: last.Signer, CandidateHash: last.Hash, CandidateVersion: last.Revision}}, now)
}

// Start opens the (single) active review of (unit, sha) or returns the
// existing one. created reports a new review.
func (s *Store) Start(snap Snapshot, by string, now time.Time) (Meta, bool, error) {
	if !byPattern.MatchString(by) {
		return Meta{}, false, fmt.Errorf("invalid operator id")
	}
	if _, err := s.candDir(snap.Unit, snap.SHA256); err != nil {
		return Meta{}, false, err
	}
	if snap.MachineID != s.machine {
		return Meta{}, false, fmt.Errorf("snapshot machine mismatch")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.active[akey(snap.Unit, snap.SHA256)]; ok {
		if rs := s.reviews[id]; rs != nil {
			if err := s.heal(rs, now); err != nil {
				return Meta{}, false, err
			}
			if !rs.Finalized {
				return rs.Meta, false, nil
			}
		}
	}
	seq, _ := s.log.Head()
	id := newReviewID(snap, now, seq)
	rd := snap.Readiness.Clean()
	rec := Rec{Type: RecStarted, ReviewID: id, Unit: snap.Unit, SHA256: snap.SHA256, By: by, MachineID: snap.MachineID, Rubric: snap.Rubric,
		DossierHash: snap.Hash(), ItemLogSeq: snap.ItemLog.LastSeq, ItemLogHash: snap.ItemLog.Hash, Readiness: &rd, Time: now.UTC()}
	if err := s.append([]Rec{rec}, now); err != nil {
		return Meta{}, false, err
	}
	rs := s.reviews[id]
	if rs == nil {
		return Meta{}, false, fmt.Errorf("review state not recorded")
	}
	return rs.Meta, true, nil
}

func newReviewID(snap Snapshot, now time.Time, seq uint64) string {
	h := sha256.Sum256([]byte(snap.Unit + "\x00" + snap.SHA256 + "\x00" + snap.MachineID + "\x00" + now.UTC().Format(time.RFC3339Nano) + "\x00" + strconv.FormatUint(seq, 10)))
	return hex.EncodeToString(h[:])[:16]
}

// Active returns the unfinalised review of (unit, sha).
func (s *Store) Active(unit, sha string) (Meta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.active[akey(unit, sha)]; ok {
		if rs := s.reviews[id]; rs != nil && !rs.Finalized {
			return rs.Meta, true
		}
	}
	return Meta{}, false
}

// OwnerSpecs lists the owner-added specs of the active review of (unit, sha).
func (s *Store) OwnerSpecs(unit, sha string) []OwnerSpec {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.reviews[s.active[akey(unit, sha)]]
	if rs == nil || rs.Finalized {
		return nil
	}
	out := make([]OwnerSpec, 0, len(rs.ownerIDs))
	for _, id := range rs.ownerIDs {
		out = append(out, rs.owners[id])
	}
	return out
}

// Decisions returns a copy of the latest decision per item of the active review.
func (s *Store) Decisions(unit, sha string) map[string]Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.reviews[s.active[akey(unit, sha)]]
	out := map[string]Decision{}
	if rs != nil {
		for k, v := range rs.decisions {
			out[k] = v
		}
	}
	return out
}

// ExpectFor lists the items a bulk scope would touch in snap, in the form
// DecideReq.Expect carries ("<id>:<evidence hash prefix>", sorted).
func ExpectFor(snap Snapshot, scope string) []string {
	want := tier.Safe
	if scope == ScopeAllNeutral {
		want = tier.Neutral
	}
	var out []string
	for _, it := range snap.Items {
		if it.Tier == want && it.Owner == nil {
			out = append(out, it.ID+":"+it.EvidenceHash[:16])
		}
	}
	sort.Strings(out)
	return out
}

// Scopes of a decide request.
const (
	ScopeItems      = "items"
	ScopeSafe       = "safe"
	ScopeAllNeutral = "all_neutral"
)

// DecideReq is one decide call.
type DecideReq struct {
	Op      Action
	Scope   string
	ItemIDs []string
	Reason  string
	By      string
	// Expect is the set of items a bulk scope was shown to the owner
	// ("<id>:<evidence hash prefix>" each). Bulk scopes require it.
	Expect []string
}

// Skip is an item a decide call left alone.
type Skip struct {
	ID  string `json:"id"`
	Why string `json:"why"`
}

// DecideResult reports what a decide call recorded.
type DecideResult struct {
	Applied []string `json:"applied"`
	Skipped []Skip   `json:"skipped,omitempty"`
}

// resolveID maps an exact id or a unique prefix (>=6 chars) to an item.
func resolveID(items []Item, q string) (Item, error) {
	q = strings.ToLower(strings.TrimSpace(q))
	if len(q) < 6 || len(q) > 64 {
		return Item{}, fmt.Errorf("item id %q: need at least 6 characters", CleanText(q, 32))
	}
	var hit []Item
	for _, it := range items {
		if it.ID == q {
			return it, nil
		}
		if strings.HasPrefix(it.ID, q) {
			hit = append(hit, it)
		}
	}
	switch len(hit) {
	case 0:
		return Item{}, fmt.Errorf("item %q not found in this review", CleanText(q, 32))
	case 1:
		return hit[0], nil
	}
	return Item{}, fmt.Errorf("item id %q is ambiguous (%d matches)", CleanText(q, 32), len(hit))
}

// checkExpected compares the items a bulk scope matches now with the set the
// owner was shown.
func checkExpected(scope string, expect []string, targets []Item) error {
	if len(expect) == 0 {
		return fmt.Errorf("bulk %s needs the exact list of items you were shown: view them (`review show`) and pass that list; the CLI does this automatically", scope)
	}
	if len(expect) > MaxItemsPerReview {
		return fmt.Errorf("expected-item list exceeds %d entries", MaxItemsPerReview)
	}
	exp := make(map[string]string, len(expect))
	for _, e := range expect {
		id, h, _ := strings.Cut(e, ":")
		if len(id) < 6 || len(id) > 64 || len(h) != 16 {
			return fmt.Errorf("malformed expected item %q (want <id>:<16 hex of the evidence hash>)", CleanText(e, 40))
		}
		exp[id] = h
	}
	cur := make(map[string]string, len(targets))
	for _, it := range targets {
		cur[it.ID] = it.EvidenceHash[:16]
	}
	var added, changed, gone []string
	for id, h := range cur {
		eh, ok := exp[id]
		switch {
		case !ok:
			added = append(added, id)
		case eh != h:
			changed = append(changed, id)
		}
	}
	for id := range exp {
		if _, ok := cur[id]; !ok {
			gone = append(gone, id)
		}
	}
	if len(added)+len(changed)+len(gone) == 0 {
		return nil
	}
	sort.Strings(added)
	sort.Strings(changed)
	sort.Strings(gone)
	var parts []string
	for _, g := range []struct {
		name string
		ids  []string
	}{{"new since your view", added}, {"changed since your view", changed}, {"no longer in scope", gone}} {
		if len(g.ids) > 0 {
			parts = append(parts, g.name+": "+strings.Join(limitIDs(g.ids), " "))
		}
	}
	return fmt.Errorf("the items in scope %s are not the ones you were shown (nothing recorded); review again. %s", scope, strings.Join(parts, "; "))
}

// Decide records decisions for the active review of snap's (unit, sha).
// It is all-or-nothing: if any selected item is not allowed, nothing is
// recorded and every refusal is listed.
func (s *Store) Decide(snap Snapshot, req DecideReq, now time.Time) (DecideResult, error) {
	if !byPattern.MatchString(req.By) {
		return DecideResult{}, fmt.Errorf("invalid operator id")
	}
	switch req.Op {
	case ActionAccept, ActionReject, ActionDefer:
	default:
		return DecideResult{}, fmt.Errorf("unknown action %q (accept, reject, defer)", req.Op)
	}
	switch req.Scope {
	case ScopeItems:
		if len(req.ItemIDs) == 0 || len(req.ItemIDs) > MaxBatchItems {
			return DecideResult{}, fmt.Errorf("name between 1 and %d items", MaxBatchItems)
		}
	case ScopeSafe, ScopeAllNeutral:
		if req.Op != ActionAccept || len(req.ItemIDs) != 0 {
			return DecideResult{}, fmt.Errorf("bulk scope %q is only for accept and takes no item ids", req.Scope)
		}
	default:
		return DecideResult{}, fmt.Errorf("unknown scope %q", req.Scope)
	}
	if err := ValidateReason(req.Reason); err != nil {
		return DecideResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]
	if rs == nil || rs.Finalized {
		return DecideResult{}, fmt.Errorf("no active review for %s: run review start", snap.Unit)
	}
	if err := s.checkSnap(rs, snap); err != nil {
		return DecideResult{}, err
	}
	var res DecideResult
	var targets []Item
	var mode Mode
	switch req.Scope {
	case ScopeItems:
		mode = ModeExplicit
		seen := map[string]bool{}
		var errs []string
		for _, q := range req.ItemIDs {
			it, err := resolveID(snap.Items, q)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			if !seen[it.ID] {
				seen[it.ID] = true
				targets = append(targets, it)
			}
		}
		if len(errs) > 0 {
			return res, fmt.Errorf("%s", strings.Join(errs, "; "))
		}
	case ScopeSafe, ScopeAllNeutral:
		want, m := tier.Safe, ModeBulkSafe
		if req.Scope == ScopeAllNeutral {
			want, m = tier.Neutral, ModeBulkNeutral
		}
		mode = m
		for _, it := range snap.Items {
			if it.Tier != want || it.Owner != nil {
				continue
			}
			targets = append(targets, it)
		}
		// A bulk accept applies to what the owner SAW, not to whatever the
		// scope matches now: items that appeared or changed since the view
		// are named and nothing is recorded.
		if err := checkExpected(req.Scope, req.Expect, targets); err != nil {
			return res, err
		}
	}
	var recs []Rec
	var errs []string
	for _, it := range targets {
		if prev, ok := rs.decisions[it.ID]; ok && prev.Valid(it) && prev.Action == req.Op && prev.Mode == mode && prev.Reason == req.Reason {
			res.Skipped = append(res.Skipped, Skip{ID: it.ID, Why: "already " + string(req.Op) + "ed"})
			continue
		}
		if err := Allowed(it, req.Op, mode, req.Reason); err != nil {
			errs = append(errs, it.ID+": "+err.Error())
			continue
		}
		recs = append(recs, Rec{Type: RecDecision, ReviewID: rs.ID, Unit: rs.Unit, SHA256: rs.SHA256, By: req.By, ItemID: it.ID, Kind: it.Kind, Key: it.Key,
			Tier: it.Tier, Rubric: it.Rubric, EvidenceHash: it.EvidenceHash, Action: req.Op, Mode: mode, Reason: req.Reason})
		res.Applied = append(res.Applied, it.ID)
	}
	if len(errs) > 0 {
		return DecideResult{}, fmt.Errorf("refused (nothing recorded): %s", limitStr(strings.Join(errs, "; "), 4000))
	}
	if len(recs) == 0 {
		if req.Scope != ScopeItems {
			return res, fmt.Errorf("nothing to %s: no undecided or changed items in scope %s", req.Op, req.Scope)
		}
		return res, nil
	}
	if err := s.append(recs, now); err != nil {
		return DecideResult{}, err
	}
	return res, nil
}

func limitStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// AddOwn records an owner-added item (already tiered by the caller with the
// same rubric) and its implicit accept. CRITICAL owner-added items are
// refused and nothing is recorded.
func (s *Store) AddOwn(snap Snapshot, spec OwnerSpec, item Item, by string, now time.Time) (Item, error) {
	if !byPattern.MatchString(by) {
		return Item{}, fmt.Errorf("invalid operator id")
	}
	spec.AddedAt, spec.AddedBy = now.UTC(), by
	spec, err := spec.Normalize()
	if err != nil {
		return Item{}, err
	}
	if item.Tier == tier.Untiered {
		return item, fmt.Errorf("owner-added item could not be tiered")
	}
	// An owner item that aliases a learned or sticky-CRITICAL item is lifted
	// to the highest alias tier (CRITICAL stays CRITICAL and is refused).
	item = ApplyAlias(spec, item, snap.Items, snap.StickyKeys)
	if item.Tier == tier.Critical {
		return item, fmt.Errorf("owner-added item %s is CRITICAL (%s): refused; CRITICAL items can never be allowed (no override in v1)", item.ID, criticalSummary(item))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]
	if rs == nil || rs.Finalized {
		return Item{}, fmt.Errorf("no active review for %s: run review start", snap.Unit)
	}
	if err := s.checkSnap(rs, snap); err != nil {
		return Item{}, err
	}
	if len(rs.ownerIDs) >= MaxOwnerItems {
		return Item{}, fmt.Errorf("owner-added item cap (%d) reached", MaxOwnerItems)
	}
	for _, it := range snap.Items {
		if it.ID == item.ID && it.Owner == nil {
			return Item{}, fmt.Errorf("this behaviour was already learned (item %s): decide it instead of adding it", it.ID)
		}
	}
	if _, ok := rs.owners[item.ID]; ok {
		return Item{}, fmt.Errorf("owner item %s already added", item.ID)
	}
	if err := Allowed(item, ActionAccept, ModeOwnerAdded, spec.Reason); err != nil {
		return Item{}, err
	}
	recs := []Rec{
		{Type: RecOwner, ReviewID: rs.ID, Unit: rs.Unit, SHA256: rs.SHA256, By: by, ItemID: item.ID, Kind: item.Kind, Key: item.Key, Tier: item.Tier, Rubric: item.Rubric, EvidenceHash: item.EvidenceHash, Owner: &spec},
		{Type: RecDecision, ReviewID: rs.ID, Unit: rs.Unit, SHA256: rs.SHA256, By: by, ItemID: item.ID, Kind: item.Kind, Key: item.Key, Tier: item.Tier, Rubric: item.Rubric, EvidenceHash: item.EvidenceHash, Action: ActionAccept, Mode: ModeOwnerAdded, Reason: spec.Reason},
	}
	if err := s.append(recs, now); err != nil {
		return Item{}, err
	}
	return item, nil
}

func criticalSummary(it Item) string {
	var parts []string
	for _, r := range it.Reasons {
		if r.Effect == tier.EffectCritical {
			parts = append(parts, r.Signal+"="+CleanText(r.Value, 120))
		}
	}
	return strings.Join(parts, "; ")
}

// StatusReport is Check plus the review metadata and log health.
type StatusReport struct {
	Meta   Meta
	Report Report
	Log    VerifyResult
	// Notes are non-blocking operator notices (for example a quarantined torn
	// candidate file).
	Notes []string
}

const maxCommitAttempts = 5

// Check evaluates the global rules against a fresh snapshot.
func (s *Store) Check(snap Snapshot, allowDeferred bool) (StatusReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocked(snap, allowDeferred)
}

func (s *Store) checkLocked(snap Snapshot, allowDeferred bool) (StatusReport, error) {
	rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]
	if rs == nil || rs.Finalized {
		return StatusReport{}, fmt.Errorf("no active review for %s: run review start", snap.Unit)
	}
	if err := s.checkSnap(rs, snap); err != nil {
		return StatusReport{}, err
	}
	v, err := VerifyLog(s.LogDir())
	if err != nil {
		return StatusReport{}, err
	}
	in := CheckInput{Snap: snap, Decision: rs.decisions, StartRubric: rs.Rubric, AllowDeferred: allowDeferred, DecisionLog: v.Head()}
	return StatusReport{Meta: rs.Meta, Report: Check(in), Log: v, Notes: append([]string(nil), s.notes...)}, nil
}

// Join returns the decision of each item for display.
func (s *Store) Join(snap Snapshot) (map[string]Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]
	if rs == nil || rs.Finalized {
		return nil, fmt.Errorf("no active review for %s: run review start", snap.Unit)
	}
	out := make(map[string]Decision, len(rs.decisions))
	for k, v := range rs.decisions {
		out[k] = v
	}
	return out, nil
}

// Prepare builds the unsigned candidate for the operator to sign. It fails
// with *BlockedError when any global rule is violated.
func (s *Store) Prepare(snap Snapshot, allowDeferred bool, signer string, now time.Time) (Candidate, StatusReport, error) {
	if !byPattern.MatchString(signer) {
		return Candidate{}, StatusReport{}, fmt.Errorf("invalid signer id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]; rs != nil {
		if err := s.heal(rs, now); err != nil {
			return Candidate{}, StatusReport{}, err
		}
	}
	st, err := s.checkLocked(snap, allowDeferred)
	if err != nil {
		return Candidate{}, st, err
	}
	if len(st.Report.Blockers) > 0 {
		return Candidate{}, st, &BlockedError{Report: st.Report}
	}
	rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]
	dir, err := s.candDir(snap.Unit, snap.SHA256)
	if err != nil {
		return Candidate{}, st, err
	}
	prev, err := s.listCandidates(snap.Unit, snap.SHA256, dir)
	if err != nil {
		return Candidate{}, st, fmt.Errorf("existing candidates unreadable: %w", err)
	}
	c := Candidate{Format: CandidateFormat, Version: FormatVersion, Unit: snap.Unit, SHA256: snap.SHA256, Rubric: snap.Rubric, Revision: 1,
		ReviewID: rs.ID, MachineID: rs.MachineID, CreatedAt: rs.StartedAt, PreparedAt: now.UTC(), SignWindows: int64(FinalizeWindow / time.Second),
		Readiness: snap.Readiness.Clean(), StartDossier: rs.StartDossier, FinalDossier: snap.Hash(), ItemLog: snap.ItemLog, DecisionLogHead: st.Log.Head(),
		AllowDeferred: allowDeferred, Signer: signer, Counts: map[string]int{},
		Accepted: []CandItem{}, Rejected: []CandItem{}, Deferred: []CandItem{}, OwnerAdded: []CandItem{}}
	if n := len(prev); n > 0 {
		c.Revision, c.PreviousHash = prev[n-1].Revision+1, prev[n-1].Hash
	}
	items := append([]Item(nil), snap.Items...)
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for _, it := range items {
		d := rs.decisions[it.ID]
		ci := CandItem{ID: it.ID, Kind: it.Kind, Key: it.Key, Tier: it.Tier, Rubric: it.Rubric, EvidenceHash: it.EvidenceHash, Reasons: it.Reasons, Evidence: it.Evidence,
			FirstSeen: it.FirstSeen, LastSeen: it.LastSeen, Action: d.Action, Mode: d.Mode, Reason: d.Reason, DecidedBy: d.DecidedBy, DecidedAt: d.DecidedAt, DecisionSeq: d.Seq, Owner: it.Owner}
		switch d.Action {
		case ActionAccept:
			ci.Disposition = "accepted"
			if it.Owner != nil {
				c.OwnerAdded = append(c.OwnerAdded, ci)
			} else {
				c.Accepted = append(c.Accepted, ci)
			}
		case ActionReject:
			ci.Disposition = "not_allowed"
			c.Rejected = append(c.Rejected, ci)
		default:
			ci.Disposition = "deferred_not_allowed"
			c.Deferred = append(c.Deferred, ci)
		}
		c.Counts[ci.Disposition]++
		c.Counts[it.Tier.String()+":"+ci.Disposition]++
	}
	c.Counts["total"] = len(items)
	c.Counts["owner_added"] = len(c.OwnerAdded)
	c.Hash = c.ComputeHash()
	s.prepared[c.Hash] = &prepared{cand: c, review: rs.ID, expires: now.Add(FinalizeWindow)}
	for h, p := range s.prepared {
		if now.After(p.expires) {
			delete(s.prepared, h)
		}
	}
	for len(s.prepared) > maxPrepared { // evict the OLDEST prepared candidate
		oldest := ""
		for h, p := range s.prepared {
			if oldest == "" || p.cand.PreparedAt.Before(s.prepared[oldest].cand.PreparedAt) ||
				(p.cand.PreparedAt.Equal(s.prepared[oldest].cand.PreparedAt) && h < oldest) {
				oldest = h
			}
		}
		delete(s.prepared, oldest)
	}
	return c, st, nil
}

// Commit finalises a prepared candidate with the operator's signature: the
// signature must verify under pub (the trusted key of signerID), signerID
// must be the signer the candidate was prepared for, the candidate must be
// recent (FinalizeWindow), and the review must still satisfy every rule on a
// FRESH snapshot with the same stable item hash and decision-log head. The
// candidate body is the one the operator signed.
//
// A wrong signer or a bad signature does not consume the prepared candidate
// (a typo must not force a re-review) but counts as an attempt: after
// maxCommitAttempts failures it is invalidated. Every other outcome is
// single-use.
func (s *Store) Commit(snap Snapshot, hash, signature, signerID string, pub ed25519.PublicKey, allowDeferred bool, now time.Time) (Candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.prepared[hash]
	if p == nil {
		return Candidate{}, fmt.Errorf("no prepared candidate with this hash (expired, daemon restarted or never prepared): run finalize again")
	}
	c := p.cand
	retry := func(err error) (Candidate, error) {
		p.attempts++
		if p.attempts >= maxCommitAttempts {
			delete(s.prepared, hash)
			return Candidate{}, fmt.Errorf("%w (attempt %d of %d: the prepared candidate is invalidated; run finalize again)", err, p.attempts, maxCommitAttempts)
		}
		return Candidate{}, fmt.Errorf("%w (attempt %d of %d)", err, p.attempts, maxCommitAttempts)
	}
	if now.Before(c.PreparedAt.Add(-time.Minute)) || now.After(c.PreparedAt.Add(FinalizeWindow)) {
		delete(s.prepared, hash)
		return Candidate{}, fmt.Errorf("signature window expired (%s): prepare and sign again", FinalizeWindow)
	}
	if c.MachineID != s.machine {
		delete(s.prepared, hash)
		return Candidate{}, fmt.Errorf("candidate is bound to another machine")
	}
	if signerID != c.Signer {
		return retry(fmt.Errorf("signer %q does not match the signer %q this candidate was prepared for", CleanText(signerID, 64), CleanText(c.Signer, 64)))
	}
	if sig, err := base64.StdEncoding.DecodeString(signature); err != nil || len(sig) != ed25519.SignatureSize {
		return retry(fmt.Errorf("invalid signature encoding"))
	}
	c.Signature = signature
	if err := c.VerifySignature(pub); err != nil {
		return retry(fmt.Errorf("operator signature rejected: %w", err))
	}
	delete(s.prepared, hash) // single use from here: a replayed signature finds nothing
	rs := s.reviews[s.active[akey(snap.Unit, snap.SHA256)]]
	if rs == nil || rs.Finalized || rs.ID != p.review || rs.ID != c.ReviewID {
		return Candidate{}, fmt.Errorf("the review changed since the candidate was prepared")
	}
	st, err := s.checkLocked(snap, allowDeferred)
	if err != nil {
		return Candidate{}, err
	}
	if len(st.Report.Blockers) > 0 {
		return Candidate{}, &BlockedError{Report: st.Report}
	}
	if snap.Hash() != c.FinalDossier || st.Log.Head() != c.DecisionLogHead || allowDeferred != c.AllowDeferred {
		return Candidate{}, fmt.Errorf("the review changed since the candidate was prepared (items or decisions moved): prepare and sign again")
	}
	if err := c.ValidateContent(); err != nil {
		return Candidate{}, fmt.Errorf("candidate content violates the review rules: %w", err)
	}
	dir, err := s.candDir(c.Unit, c.SHA256)
	if err != nil {
		return Candidate{}, err
	}
	prev, err := s.listCandidates(c.Unit, c.SHA256, dir)
	if err != nil {
		return Candidate{}, err
	}
	wantRev, wantPrev := 1, ""
	if n := len(prev); n > 0 {
		wantRev, wantPrev = prev[n-1].Revision+1, prev[n-1].Hash
	}
	if c.Revision != wantRev || c.PreviousHash != wantPrev {
		return Candidate{}, fmt.Errorf("a newer candidate exists: prepare and sign again")
	}
	if _, err := WriteCandidate(dir, c); err != nil {
		return Candidate{}, err
	}
	if err := s.append([]Rec{{Type: RecFinalized, ReviewID: rs.ID, Unit: c.Unit, SHA256: c.SHA256, By: c.Signer, CandidateHash: c.Hash, CandidateVersion: c.Revision}}, now); err != nil {
		return c, fmt.Errorf("candidate v%d was written but the finalisation record failed (it is healed on the next call): %w", c.Revision, err)
	}
	return c, nil
}

// Candidates lists the stored candidates of (unit, sha).
func (s *Store) Candidates(unit, sha string) ([]Candidate, error) {
	dir, err := s.candDir(unit, sha)
	if err != nil {
		return nil, err
	}
	return ListCandidates(dir)
}

// CandidateDir exposes the directory for offline chain verification.
func (s *Store) CandidateDir(unit, sha string) (string, error) { return s.candDir(unit, sha) }

// UnitShas lists the sha256 directories that hold candidates of unit.
func (s *Store) UnitShas(unit string) ([]string, error) {
	if !safeComponent(unit) {
		return nil, fmt.Errorf("invalid unit")
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "candidates", unit))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && shaPattern.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// Orphans counts replayed records whose review was pruned or unknown.
func (s *Store) Orphans() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.orphans
}
