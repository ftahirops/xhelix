package review

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/tier"
)

// Decision log: append-only, hash-chained JSONL, same layout and guarantees
// as the L3 item log (pkg/tier/itemlog.go):
//
//	decisions-<first seq, 20 digits>.jsonl   segments, oldest first
//	decisions.head                           {"seq","hash","pruned_through_seq","pruned_through_hash"}
//
// Every record carries seq (contiguous from 1), prev_hash and hash. Verify
// recomputes every link. Differences from the item log, on purpose (lessons
// of the L3 review): the head file is written when the log is first opened,
// so a MISSING head with any segment present always FAILS verification; a
// torn tail is preserved in a sidecar before truncation; a prune pins its
// prune point in the head before removing a segment.
//
// Honest limit: the chain is not signed. A writer with root can rewrite the
// whole chain and the head consistently BEFORE finalisation; the Ed25519
// signature on the finalised candidate binds the full decision set (and the
// decision-log head) at finalisation, so that edit is detectable afterwards
// by anyone holding the candidate, not prevented.

const (
	segPrefix = "decisions-"
	segSuffix = ".jsonl"
	headFile  = "decisions.head"

	DefaultSegmentBytes  = 2 << 20
	DefaultMaxTotalBytes = 32 << 20
	DefaultRetention     = 400 * 24 * time.Hour
	maxRecBytes          = 12 << 10
)

// Record types.
const (
	RecStarted   = "review_started"
	RecDecision  = "decision"
	RecOwner     = "owner_item"
	RecFinalized = "review_finalized"
)

// Rec is one decision-log record.
type Rec struct {
	V        int       `json:"v"`
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	PrevHash string    `json:"prev_hash"`
	Type     string    `json:"type"`
	ReviewID string    `json:"review_id"`
	Unit     string    `json:"unit"`
	SHA256   string    `json:"sha256"`
	By       string    `json:"by,omitempty"`

	// review_started
	MachineID   string     `json:"machine_id,omitempty"`
	Rubric      string     `json:"rubric,omitempty"`
	DossierHash string     `json:"dossier_hash,omitempty"`
	ItemLogSeq  uint64     `json:"item_log_seq,omitempty"`
	ItemLogHash string     `json:"item_log_hash,omitempty"`
	Readiness   *Readiness `json:"readiness,omitempty"`

	// decision / owner_item
	ItemID       string     `json:"item_id,omitempty"`
	Kind         tier.Kind  `json:"kind,omitempty"`
	Key          string     `json:"key,omitempty"`
	Tier         tier.Tier  `json:"tier,omitempty"`
	EvidenceHash string     `json:"evidence_hash,omitempty"`
	Action       Action     `json:"action,omitempty"`
	Mode         Mode       `json:"mode,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	Owner        *OwnerSpec `json:"owner,omitempty"`

	// review_finalized
	CandidateHash    string `json:"candidate_hash,omitempty"`
	CandidateVersion int    `json:"candidate_version,omitempty"`

	Hash string `json:"hash"`
}

// recHash is the record hash; "" when the record cannot be encoded (an empty
// body is never hashed).
func recHash(r Rec) string {
	r.Hash = ""
	raw, err := json.Marshal(r)
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

type logHead struct {
	Seq               uint64 `json:"seq"`
	Hash              string `json:"hash"`
	PrunedThroughSeq  uint64 `json:"pruned_through_seq,omitempty"`
	PrunedThroughHash string `json:"pruned_through_hash,omitempty"`
}

// LogOptions bounds the log.
type LogOptions struct {
	SegmentBytes  int64
	MaxTotalBytes int64
	Retention     time.Duration
}

func (o LogOptions) norm() LogOptions {
	if o.SegmentBytes <= 0 {
		o.SegmentBytes = DefaultSegmentBytes
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if o.MaxTotalBytes < 2*o.SegmentBytes {
		o.MaxTotalBytes = 2 * o.SegmentBytes
	}
	if o.Retention <= 0 {
		o.Retention = DefaultRetention
	}
	return o
}

// Log is the open, verified decision log.
type Log struct {
	mu       sync.Mutex
	dir      string
	opt      LogOptions
	head     logHead
	pruned   uint64
	repaired int
	sidecar  string
	err      error
	goal     uint64
	// open maps the id of every started-but-unfinalised review to the seq of
	// its review_started record. Pruning never removes a segment holding one
	// of them (the review's state would be unrecoverable after a restart).
	open map[string]uint64
}

// pinHardCapFactor bounds how far the log may outgrow MaxTotalBytes while a
// review start record pins old segments; beyond it pruning proceeds anyway
// (and the oldest open review is lost on restart). An abandoned review
// should be finalised or its unit re-reviewed.
const pinHardCapFactor = 16

func (l *Log) track(r *Rec) {
	switch r.Type {
	case RecStarted:
		if l.open == nil {
			l.open = map[string]uint64{}
		}
		l.open[r.ReviewID] = r.Seq
	case RecFinalized:
		delete(l.open, r.ReviewID)
	}
}

// OpenLog verifies the existing chain and opens it for appending. A chain
// that fails verification is NOT opened (fail closed). visit is called for
// every verified record in order (state rebuild).
func OpenLog(dir string, opt LogOptions, visit func(*Rec)) (*Log, error) {
	opt = opt.norm()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{dir: dir, opt: opt, open: map[string]uint64{}}
	n, sidecar, err := repairTornTail(dir)
	if err != nil {
		return nil, err
	}
	l.repaired, l.sidecar = n, sidecar
	segs, _ := listSegs(dir)
	if _, err := os.Stat(filepath.Join(dir, headFile)); errors.Is(err, os.ErrNotExist) && len(segs) == 0 {
		// Fresh log: pin the genesis head now so a later missing head is
		// always an error.
		if err := l.writeHead(); err != nil {
			return nil, err
		}
	}
	res, err := verifyDir(dir, func(r *Rec) {
		l.track(r)
		if visit != nil {
			visit(r)
		}
	})
	if err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, fmt.Errorf("decision log verification failed: %s", res.Error)
	}
	l.head = logHead{Seq: res.LastSeq, Hash: res.LastHash, PrunedThroughSeq: res.prunedSeq, PrunedThroughHash: res.prunedHash}
	if res.PruneIncomplete {
		if segs, err := listSegs(dir); err == nil && len(segs) > 1 {
			if err := os.Remove(filepath.Join(dir, segs[0])); err != nil {
				return nil, err
			}
			l.pruned++
		}
	}
	if res.HeadStale {
		if err := l.writeHead(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Head returns the verified tail.
func (l *Log) Head() (seq uint64, hash string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head.Seq, l.head.Hash
}

// Info is the operator view.
type Info struct {
	Dir          string `json:"dir"`
	LastSeq      uint64 `json:"last_seq"`
	Hash         string `json:"hash,omitempty"`
	PrunedSegs   uint64 `json:"pruned_segments,omitempty"`
	RepairedTorn int    `json:"repaired_torn_bytes,omitempty"`
	TornSidecar  string `json:"torn_sidecar,omitempty"`
	Error        string `json:"error,omitempty"`
}

func (l *Log) Info() Info {
	l.mu.Lock()
	defer l.mu.Unlock()
	in := Info{Dir: l.dir, LastSeq: l.head.Seq, Hash: l.head.Hash, PrunedSegs: l.pruned, RepairedTorn: l.repaired, TornSidecar: l.sidecar}
	if l.err != nil {
		in.Error = l.err.Error()
	}
	return in
}

func repairTornTail(dir string) (int, string, error) {
	segs, err := listSegs(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", nil
		}
		return 0, "", err
	}
	if len(segs) == 0 {
		return 0, "", nil
	}
	path := filepath.Join(dir, segs[len(segs)-1])
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || raw[len(raw)-1] == '\n' {
		return 0, "", err
	}
	keep := bytes.LastIndexByte(raw, '\n') + 1
	sidecar := filepath.Join(dir, fmt.Sprintf("torn-%s-%d.partial", strings.TrimSuffix(segs[len(segs)-1], segSuffix), time.Now().UnixNano()))
	if err := writeSynced(sidecar, raw[keep:]); err != nil {
		return 0, "", fmt.Errorf("preserve torn decision-log tail: %w", err)
	}
	if err := os.Truncate(path, int64(keep)); err != nil {
		return 0, "", err
	}
	return len(raw) - keep, sidecar, nil
}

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

func segName(first uint64) string { return fmt.Sprintf("%s%020d%s", segPrefix, first, segSuffix) }

func listSegs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var segs []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, segPrefix) && strings.HasSuffix(n, segSuffix) && e.Type().IsRegular() {
			segs = append(segs, n)
		}
	}
	sort.Strings(segs)
	return segs, nil
}

func (l *Log) writeHead() error {
	raw, _ := json.Marshal(l.head)
	tmp := filepath.Join(l.dir, headFile+".tmp")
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
	if err := os.Rename(tmp, filepath.Join(l.dir, headFile)); err != nil {
		return err
	}
	if d, err := os.Open(l.dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func boundRec(r *Rec) {
	r.ReviewID, r.Unit, r.SHA256, r.By = CleanText(r.ReviewID, 64), CleanText(r.Unit, MaxFieldBytes), CleanText(r.SHA256, 64), CleanText(r.By, 64)
	r.Key, r.Rubric, r.ItemID = CleanText(r.Key, MaxFieldBytes), CleanText(r.Rubric, 64), CleanText(r.ItemID, 32)
	if len(r.Reason) > MaxReasonBytes {
		r.Reason = r.Reason[:MaxReasonBytes]
	}
	if r.Readiness != nil {
		c := r.Readiness.Clean()
		r.Readiness = &c
	}
}

func encodeRec(r Rec, seq uint64, prev string, now time.Time) (Rec, []byte, error) {
	r.V, r.Seq, r.PrevHash = FormatVersion, seq+1, prev
	if r.Time.IsZero() {
		r.Time = now.UTC()
	}
	boundRec(&r)
	r.Hash = recHash(r)
	if r.Hash == "" {
		return r, nil, fmt.Errorf("decision record cannot be encoded")
	}
	line, err := json.Marshal(r)
	if err != nil {
		return r, nil, err
	}
	if len(line) > maxRecBytes {
		return r, nil, fmt.Errorf("decision record exceeds %d bytes", maxRecBytes)
	}
	return r, append(line, '\n'), nil
}

// Append chains, writes and fsyncs recs, then advances the head. A failure
// mid-batch latches the log read-only until restart (reopen re-verifies).
func (l *Log) Append(recs []Rec, now time.Time) ([]Rec, error) {
	if len(recs) == 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, l.err
	}
	segs, err := listSegs(l.dir)
	if err != nil {
		return nil, err
	}
	written := false
	defer func() {
		if written && l.err == nil && l.head.Seq != l.goal {
			l.err = fmt.Errorf("decision log write failed mid-batch; appends disabled until restart")
		}
	}()
	var path string
	var size int64
	if len(segs) > 0 {
		path = filepath.Join(l.dir, segs[len(segs)-1])
		if st, err := os.Stat(path); err == nil {
			size = st.Size()
		}
	}
	var f *os.File
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	out := make([]Rec, 0, len(recs))
	seq, prev := l.head.Seq, l.head.Hash
	l.goal = seq + uint64(len(recs))
	for _, r := range recs {
		r, line, err := encodeRec(r, seq, prev, now)
		if err != nil {
			l.goal = l.head.Seq + uint64(len(out)) // nothing past the bad record is written
			if len(out) == 0 {
				return nil, err
			}
			return out, err
		}
		if path == "" || size+int64(len(line)) > l.opt.SegmentBytes {
			if f != nil {
				if err := f.Sync(); err != nil {
					return out, err
				}
				f.Close()
				f = nil
			}
			path, size = filepath.Join(l.dir, segName(seq+1)), 0
		}
		if f == nil {
			if f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err != nil {
				return out, err
			}
		}
		written = true
		if _, err := f.Write(line); err != nil {
			return out, err
		}
		size += int64(len(line))
		seq, prev = r.Seq, r.Hash
		out = append(out, r)
		rr := r
		l.track(&rr)
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if d, err := os.Open(l.dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	l.head.Seq, l.head.Hash = seq, prev
	if err := l.writeHead(); err != nil {
		return out, err
	}
	return out, l.pruneLocked(now)
}

func (l *Log) pruneLocked(now time.Time) error {
	segs, err := listSegs(l.dir)
	if err != nil || len(segs) < 2 {
		return err
	}
	sizes := make([]int64, len(segs))
	var total int64
	for i, s := range segs {
		if st, err := os.Stat(filepath.Join(l.dir, s)); err == nil {
			sizes[i] = st.Size()
			total += sizes[i]
		}
	}
	cutoff := now.Add(-l.opt.Retention)
	for i := 0; i < len(segs)-1; i++ {
		last, err := lastRec(filepath.Join(l.dir, segs[i]))
		if err != nil {
			return err
		}
		if total <= l.opt.MaxTotalBytes && !last.Time.Before(cutoff) {
			return nil
		}
		if total <= pinHardCapFactor*l.opt.MaxTotalBytes && l.pinned(segs, i, last.Seq) {
			return nil // an unfinalised review started in this segment
		}
		l.head.PrunedThroughSeq, l.head.PrunedThroughHash = last.Seq, last.Hash
		if err := l.writeHead(); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(l.dir, segs[i])); err != nil {
			return err
		}
		total -= sizes[i]
		l.pruned++
	}
	return nil
}

// pinned reports whether segment i (records up to lastSeq) holds the start
// record of an unfinalised review.
func (l *Log) pinned(segs []string, i int, lastSeq uint64) bool {
	first, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(segs[i], segPrefix), segSuffix), 10, 64)
	if err != nil {
		return true // unparsable name: do not prune what we cannot reason about
	}
	for _, seq := range l.open {
		if seq >= first && seq <= lastSeq {
			return true
		}
	}
	return false
}

func lastRec(path string) (Rec, error) {
	f, err := os.Open(path)
	if err != nil {
		return Rec{}, err
	}
	defer f.Close()
	var last Rec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), maxRecBytes*2)
	for sc.Scan() {
		var r Rec
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return Rec{}, err
		}
		last = r
	}
	return last, sc.Err()
}

// VerifyResult is the outcome of a chain walk.
type VerifyResult struct {
	OK              bool   `json:"ok"`
	Dir             string `json:"dir"`
	Records         uint64 `json:"records"`
	Segments        int    `json:"segments"`
	FirstSeq        uint64 `json:"first_seq,omitempty"`
	LastSeq         uint64 `json:"last_seq,omitempty"`
	LastHash        string `json:"last_hash,omitempty"`
	Pruned          bool   `json:"pruned_prefix,omitempty"`
	HeadStale       bool   `json:"head_stale,omitempty"`
	PruneIncomplete bool   `json:"prune_incomplete,omitempty"`
	BadSeq          uint64 `json:"bad_seq,omitempty"`
	Segment         string `json:"bad_segment,omitempty"`
	Error           string `json:"error,omitempty"`

	prunedSeq  uint64
	prunedHash string
}

// Head converts a result to the LogHead bound into reviews and candidates.
func (v VerifyResult) Head() LogHead {
	return LogHead{OK: v.OK, Err: v.Error, LastSeq: v.LastSeq, Hash: v.LastHash}
}

// VerifyLog walks the whole retained chain under dir.
func VerifyLog(dir string) (VerifyResult, error) { return verifyDir(dir, nil) }

func verifyDir(dir string, visit func(*Rec)) (VerifyResult, error) {
	res := VerifyResult{Dir: dir}
	segs, err := listSegs(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res.OK = true // no log yet
			return res, nil
		}
		return res, err
	}
	var h logHead
	haveHead := false
	if raw, err := os.ReadFile(filepath.Join(dir, headFile)); err == nil {
		if err := json.Unmarshal(raw, &h); err != nil {
			res.Error = "head file unreadable: " + err.Error()
			return res, nil
		}
		haveHead = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return res, err
	}
	res.Segments = len(segs)
	if len(segs) == 0 {
		if haveHead && h.Seq != 0 {
			res.Error = fmt.Sprintf("all segments missing but head records seq %d (truncation)", h.Seq)
			return res, nil
		}
		res.OK = true
		return res, nil
	}
	var seq uint64
	prev := ""
	fail := func(seg string, bad uint64, msg string) (VerifyResult, error) {
		res.OK, res.Segment, res.BadSeq, res.Error, res.LastSeq, res.LastHash = false, seg, bad, msg, seq, prev
		return res, nil
	}
	if !haveHead {
		return fail("", 0, "head file missing while segments exist (head deleted)")
	}
	first := true
	incomplete := false
	for si, seg := range segs {
		want, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(seg, segPrefix), segSuffix), 10, 64)
		if err != nil {
			return fail(seg, 0, "malformed segment name")
		}
		f, err := os.Open(filepath.Join(dir, seg))
		if err != nil {
			return res, err
		}
		rd := bufio.NewReaderSize(f, 64<<10)
		lineNo := 0
		for {
			line, err := rd.ReadBytes('\n')
			if len(line) == 0 && err == io.EOF {
				break
			}
			lineNo++
			if err == io.EOF {
				f.Close()
				return fail(seg, seq+1, "torn record (no trailing newline)")
			}
			if err != nil {
				f.Close()
				return res, err
			}
			if len(line) > maxRecBytes+1 {
				f.Close()
				return fail(seg, seq+1, "record exceeds size cap")
			}
			var r Rec
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&r); err != nil {
				f.Close()
				return fail(seg, seq+1, fmt.Sprintf("line %d: undecodable record: %v", lineNo, err))
			}
			if first {
				first = false
				res.FirstSeq = r.Seq
				switch {
				case h.PrunedThroughSeq >= r.Seq && h.PrunedThroughSeq != 0:
					incomplete = true
					res.Pruned, res.PruneIncomplete, res.prunedSeq, res.prunedHash = true, true, h.PrunedThroughSeq, h.PrunedThroughHash
				case r.Seq == 1:
					if r.PrevHash != "" {
						f.Close()
						return fail(seg, r.Seq, "genesis record has a prev_hash")
					}
				case h.PrunedThroughSeq+1 == r.Seq && h.PrunedThroughHash == r.PrevHash:
					res.Pruned, res.prunedSeq, res.prunedHash = true, h.PrunedThroughSeq, h.PrunedThroughHash
				default:
					f.Close()
					return fail(seg, r.Seq, fmt.Sprintf("chain starts at seq %d without a matching retention prune point (head pruned_through=%d): records removed from the head", r.Seq, h.PrunedThroughSeq))
				}
				if lineNo == 1 && r.Seq != want {
					f.Close()
					return fail(seg, r.Seq, "segment name does not match its first record")
				}
				seq, prev = r.Seq-1, r.PrevHash
			} else if lineNo == 1 && r.Seq != want {
				f.Close()
				return fail(seg, r.Seq, "segment name does not match its first record")
			}
			if r.V != FormatVersion {
				f.Close()
				return fail(seg, r.Seq, "unsupported record version")
			}
			if r.Seq != seq+1 {
				f.Close()
				return fail(seg, seq+1, fmt.Sprintf("sequence gap: expected %d, found %d (records removed, inserted or reordered)", seq+1, r.Seq))
			}
			if r.PrevHash != prev {
				f.Close()
				return fail(seg, r.Seq, "prev_hash does not link to the previous record")
			}
			if h := recHash(r); h == "" || h != r.Hash {
				f.Close()
				return fail(seg, r.Seq, "record hash mismatch (record modified)")
			}
			if visit != nil && !(incomplete && si == 0) {
				visit(&r)
			}
			seq, prev = r.Seq, r.Hash
			res.Records++
		}
		f.Close()
		if incomplete && si == 0 && (seq != h.PrunedThroughSeq || prev != h.PrunedThroughHash || len(segs) < 2) {
			return fail(seg, h.PrunedThroughSeq, fmt.Sprintf("head prune point seq %d is not the end of the first retained segment (records removed from the head)", h.PrunedThroughSeq))
		}
	}
	res.LastSeq, res.LastHash = seq, prev
	switch {
	case h.Seq == seq && h.Hash == prev:
	case h.Seq < seq:
		res.HeadStale = true
	default:
		return fail("", h.Seq, fmt.Sprintf("head records seq %d but the chain ends at %d (tail truncated or rewritten)", h.Seq, seq))
	}
	res.OK = true
	return res, nil
}
