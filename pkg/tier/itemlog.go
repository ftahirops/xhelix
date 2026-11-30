package tier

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
)

// Immutable item log: append-only, hash-chained JSONL.
//
// Layout under dir (the unit-learning store's "tier" subdirectory, which the
// unit window walkers and pruner never read because its name is shorter than
// a YYYY-MM-DD prefix):
//
//	items-<first seq, 20 digits>.jsonl   segments, oldest first
//	items.head                           {"seq","hash","pruned_through_seq","pruned_through_hash"}
//
// Every record carries seq (contiguous from 1), prev_hash (hash of the
// previous record, "" for seq 1) and hash = sha256 of the record's JSON with
// hash="". Verify recomputes every hash and link, so a modified, inserted,
// reordered or deleted record anywhere in the retained chain is reported
// with its seq. The head file pins the tail (tail truncation) and the
// retention prune point (head pruning is only accepted at exactly the
// recorded prune point).
//
// Honest limit: the chain is not signed. A writer with root can rewrite the
// whole chain and the head consistently; the log makes tampering by anything
// short of a full consistent rewrite detectable, not impossible.
//
// Records are written only on first sight of an item, a tier change, a
// reviewed release of a sticky CRITICAL (critical_released) and, at the
// start of every rotated segment, one critical_snapshot record per active
// sticky CRITICAL item, so retention pruning of the record that made an
// item CRITICAL never forgets it (the snapshot is chained like any record).

const (
	itemLogVersion       = 1
	segmentPrefix        = "items-"
	segmentSuffix        = ".jsonl"
	headName             = "items.head"
	DefaultSegmentBytes  = 4 << 20
	DefaultMaxTotalBytes = 64 << 20
	DefaultRetention     = 30 * 24 * time.Hour
	DefaultMaxStates     = 262144
	maxRecordBytes       = 16 << 10
	maxReasons           = 32
	maxEvidence          = 16
	maxFieldBytes        = 512
)

// Change kinds.
const (
	ChangeFirstSeen   = "first_seen"
	ChangeTierChanged = "tier_changed"
	// ChangeCriticalReleased: the learning incident that holds a sticky
	// CRITICAL item was released through the reviewed (signed) path. The
	// item re-tiers on current evidence; still CRITICAL re-escalates with a
	// NEW incident. Tier is Untiered, PrevTier CRITICAL, IncidentID the
	// released incident.
	ChangeCriticalReleased = "critical_released"
	// ChangeCriticalSnapshot re-states an active sticky CRITICAL item at the
	// start of a rotated segment (Evidence critical_seq / critical_time).
	ChangeCriticalSnapshot = "critical_snapshot"
)

// Record is one immutable item-log entry.
type Record struct {
	V          int               `json:"v"`
	Seq        uint64            `json:"seq"`
	Time       time.Time         `json:"time"`
	PrevHash   string            `json:"prev_hash"`
	Unit       string            `json:"unit"`
	SHA256     string            `json:"sha256"`
	Kind       Kind              `json:"kind"`
	Key        string            `json:"key"`
	Tier       Tier              `json:"tier"`
	PrevTier   Tier              `json:"prev_tier,omitempty"`
	Change     string            `json:"change"`
	Reasons    []Reason          `json:"reasons,omitempty"`
	Evidence   map[string]string `json:"evidence,omitempty"`
	Rubric     string            `json:"rubric"`
	IncidentID string            `json:"incident_id,omitempty"`
	Hash       string            `json:"hash"`
}

func recordHash(r Record) string {
	r.Hash = ""
	raw, _ := json.Marshal(r)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// StateKey identifies an item across runs.
func StateKey(unit, sha, key string) string { return unit + "\x00" + sha + "\x00" + key }

// ItemState is the latest logged tier of an item.
type ItemState struct {
	Tier         Tier
	Seq          uint64
	CriticalSeq  uint64 // seq of the first CRITICAL record (0 = not sticky CRITICAL)
	CriticalTime time.Time
	Kind         Kind
	IncidentID   string // learning incident of the active sticky CRITICAL
}

// nextState is the pure state transition of one record.
func nextState(st ItemState, ok bool, r *Record) ItemState {
	switch r.Change {
	case ChangeCriticalReleased:
		return ItemState{Tier: Untiered, Seq: r.Seq, Kind: r.Kind}
	case ChangeCriticalSnapshot:
		if ok && st.CriticalSeq != 0 {
			return st
		}
		if !ok {
			st.Seq = r.Seq
		}
		st.Tier, st.Kind, st.IncidentID = Critical, r.Kind, r.IncidentID
		st.CriticalSeq, _ = strconv.ParseUint(r.Evidence["critical_seq"], 10, 64)
		if st.CriticalSeq == 0 {
			st.CriticalSeq = r.Seq
		}
		st.CriticalTime, _ = time.Parse(time.RFC3339Nano, r.Evidence["critical_time"])
		return st
	}
	st.Tier, st.Seq, st.Kind = r.Tier, r.Seq, r.Kind
	if r.Tier == Critical && st.CriticalSeq == 0 {
		st.CriticalSeq, st.CriticalTime, st.IncidentID = r.Seq, r.Time, r.IncidentID
	}
	return st
}

type head struct {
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
	MaxStates     int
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
	if o.MaxStates <= 0 {
		o.MaxStates = DefaultMaxStates
	}
	return o
}

// ItemLog is the open, verified log plus the per-item latest state.
type ItemLog struct {
	mu       sync.Mutex
	dir      string
	opt      LogOptions
	head     head
	states   map[string]ItemState
	overflow uint64 // items not tracked (state cap)
	pruned   uint64 // segments removed by retention/size
	repaired int    // torn trailing bytes truncated at open (crash before head update)
	sidecar  string // file the torn bytes were preserved in
	err      error  // latched write failure: the log refuses further appends
	goal     uint64 // head seq a fully successful Append reaches (failure latch)
}

// OpenItemLog verifies the existing chain (if any) and rebuilds item state.
// A chain that fails verification is NOT opened: the caller must treat the
// log as unavailable (fail closed) rather than start a fresh chain over it.
// A head file that lags the verified tail (crash between append and head
// update) is advanced to the tail; any other head mismatch is an error.
func OpenItemLog(dir string, opt LogOptions) (*ItemLog, error) {
	opt = opt.norm()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &ItemLog{dir: dir, opt: opt, states: map[string]ItemState{}}
	n, sidecar, err := repairTornTail(dir)
	if err != nil {
		return nil, err
	}
	l.repaired, l.sidecar = n, sidecar
	res, err := verifyDir(dir, func(r *Record) { l.applyState(r) })
	if err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, fmt.Errorf("item log verification failed: %s", res.Error)
	}
	l.head = head{Seq: res.LastSeq, Hash: res.LastHash, PrunedThroughSeq: res.prunedSeq, PrunedThroughHash: res.prunedHash}
	if res.PruneIncomplete {
		// Crash between pinning the prune point and removing the segment:
		// finish the prune (the head already covers it).
		if segs, err := listSegments(dir); err == nil && len(segs) > 1 {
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

// repairTornTail removes a partial (newline-less) final line of the newest
// segment: a crash during append. Such bytes were never covered by the head
// (the head is written only after the fsync of complete lines), so no
// durable record is lost; they are still preserved verbatim in a sidecar
// file (torn-<segment>-<unix nanos>.partial, never read as a segment) for
// forensics before the segment is truncated. A torn line anywhere else
// fails verification.
func repairTornTail(dir string) (int, string, error) {
	segs, err := listSegments(dir)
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
	sidecar := filepath.Join(dir, fmt.Sprintf("torn-%s-%d.partial", strings.TrimSuffix(segs[len(segs)-1], segmentSuffix), time.Now().UnixNano()))
	if err := writeSynced(sidecar, raw[keep:]); err != nil {
		return 0, "", fmt.Errorf("preserve torn item-log tail: %w", err)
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

func (l *ItemLog) applyState(r *Record) {
	k := StateKey(r.Unit, r.SHA256, r.Key)
	st, ok := l.states[k]
	if !ok && len(l.states) >= l.opt.MaxStates && r.Tier != Critical {
		l.overflow++
		return
	}
	l.states[k] = nextState(st, ok, r)
}

// CriticalItem is one active sticky CRITICAL item.
type CriticalItem struct {
	Unit, SHA256, Key string
	Kind              Kind
	IncidentID        string
	CriticalSeq       uint64
	CriticalTime      time.Time
}

func splitStateKey(k string) (unit, sha, key string) {
	parts := strings.SplitN(k, "\x00", 3)
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	return parts[0], parts[1], parts[2]
}

// CriticalItems lists the active sticky CRITICAL items (sorted).
func (l *ItemLog) CriticalItems() []CriticalItem {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return criticalList(l.states, nil)
}

// criticalList is the active CRITICAL set of states overlaid with pending
// (not yet applied) records.
func criticalList(states map[string]ItemState, pending []Record) []CriticalItem {
	active := map[string]ItemState{}
	for k, st := range states {
		if st.CriticalSeq != 0 {
			active[k] = st
		}
	}
	for i := range pending {
		r := &pending[i]
		k := StateKey(r.Unit, r.SHA256, r.Key)
		st, ok := active[k]
		if !ok {
			st, ok = states[k]
		}
		if st = nextState(st, ok, r); st.CriticalSeq != 0 {
			active[k] = st
		} else {
			delete(active, k)
		}
	}
	keys := make([]string, 0, len(active))
	for k := range active {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]CriticalItem, 0, len(keys))
	for _, k := range keys {
		st := active[k]
		u, sha, key := splitStateKey(k)
		out = append(out, CriticalItem{Unit: u, SHA256: sha, Key: key, Kind: st.Kind, IncidentID: st.IncidentID, CriticalSeq: st.CriticalSeq, CriticalTime: st.CriticalTime})
	}
	return out
}

// State returns the latest logged state of an item.
func (l *ItemLog) State(unit, sha, key string) (ItemState, bool) {
	if l == nil {
		return ItemState{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.states[StateKey(unit, sha, key)]
	return st, ok
}

// CanTrack reports whether a new item can get state (CRITICAL always can).
func (l *ItemLog) CanTrack(unit, sha, key string, t Tier) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.states[StateKey(unit, sha, key)]; ok || t == Critical {
		return true
	}
	if len(l.states) >= l.opt.MaxStates {
		l.overflow++
		return false
	}
	return true
}

// LogStats is the operator view of the log.
type LogStats struct {
	Dir           string `json:"dir"`
	LastSeq       uint64 `json:"last_seq"`
	Items         int    `json:"items_tracked"`
	StateOverflow uint64 `json:"state_overflow,omitempty"`
	PrunedSegs    uint64 `json:"pruned_segments,omitempty"`
	PrunedThrough uint64 `json:"pruned_through_seq,omitempty"`
	// RepairedTornBytes: partial trailing bytes truncated at open.
	RepairedTornBytes int `json:"repaired_torn_bytes,omitempty"`
	// TornSidecar preserves those bytes verbatim.
	TornSidecar string `json:"torn_sidecar,omitempty"`
	Error       string `json:"error,omitempty"`
}

func (l *ItemLog) Stats() LogStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LogStats{Dir: l.dir, LastSeq: l.head.Seq, Items: len(l.states), StateOverflow: l.overflow, PrunedSegs: l.pruned, PrunedThrough: l.head.PrunedThroughSeq, RepairedTornBytes: l.repaired, TornSidecar: l.sidecar}
	if l.err != nil {
		st.Error = l.err.Error()
	}
	return st
}

func clipField(s string) string {
	if len(s) > maxFieldBytes {
		return s[:maxFieldBytes]
	}
	return s
}

func boundRecord(r *Record) {
	r.Unit, r.SHA256, r.Key = clipField(r.Unit), clipField(r.SHA256), clipField(r.Key)
	if len(r.Reasons) > maxReasons {
		r.Reasons = append(append([]Reason(nil), r.Reasons[:maxReasons-1]...), Reason{Signal: "reasons_truncated", Value: strconv.Itoa(len(r.Reasons) - maxReasons + 1), Effect: EffectInfo})
	}
	for i := range r.Reasons {
		r.Reasons[i].Signal = clipField(r.Reasons[i].Signal)
		r.Reasons[i].Value = clipField(r.Reasons[i].Value)
	}
	if len(r.Evidence) > maxEvidence {
		keys := make([]string, 0, len(r.Evidence))
		for k := range r.Evidence {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		ev := make(map[string]string, maxEvidence)
		for _, k := range keys[:maxEvidence] {
			ev[k] = r.Evidence[k]
		}
		r.Evidence = ev
	}
	for k, v := range r.Evidence {
		r.Evidence[k] = clipField(v)
	}
}

func segmentName(firstSeq uint64) string {
	return fmt.Sprintf("%s%020d%s", segmentPrefix, firstSeq, segmentSuffix)
}

func listSegments(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var segs []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, segmentPrefix) && strings.HasSuffix(n, segmentSuffix) && e.Type().IsRegular() {
			segs = append(segs, n)
		}
	}
	sort.Strings(segs)
	return segs, nil
}

// Append chains and writes recs (Seq/PrevHash/Hash/V are assigned here),
// fsyncs, then advances the head. On a write error nothing after the
// failed record is written and the in-memory head stays at the last record
// known durable.
func (l *ItemLog) Append(recs []Record, now time.Time) ([]Record, error) {
	if len(recs) == 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, l.err
	}
	segs, err := listSegments(l.dir)
	if err != nil {
		return nil, err
	}
	written := false
	defer func() {
		// Bytes may be on disk that the in-memory head does not cover: never
		// append again in this process (reopen re-verifies and repairs).
		if written && l.err == nil && l.head.Seq != l.goal {
			l.err = fmt.Errorf("item log write failed mid-batch; appends disabled until restart")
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
	out := make([]Record, 0, len(recs))
	seq, prev := l.head.Seq, l.head.Hash
	l.goal = seq + uint64(len(recs))
	write := func(r Record, line []byte) error {
		if f == nil {
			var err error
			if f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err != nil {
				return err
			}
		}
		written = true
		if _, err := f.Write(line); err != nil {
			return err
		}
		size += int64(len(line))
		seq, prev = r.Seq, r.Hash
		out = append(out, r)
		return nil
	}
	for _, r := range recs {
		r, line, err := encodeRecord(r, seq, prev, now)
		if err != nil {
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
			path, size = filepath.Join(l.dir, segmentName(seq+1)), 0
			if seq > 0 {
				// Rotated segment: re-state every active sticky CRITICAL
				// first, so pruning older segments never forgets one.
				for _, c := range criticalList(l.states, out) {
					snap := Record{Unit: c.Unit, SHA256: c.SHA256, Kind: c.Kind, Key: c.Key, Tier: Critical, PrevTier: Critical, Change: ChangeCriticalSnapshot, IncidentID: c.IncidentID,
						Reasons:  []Reason{{Signal: "sticky_critical", Value: "active CRITICAL carried into a new segment (released only by a reviewed learning incident)", Effect: EffectInfo}},
						Evidence: map[string]string{"critical_seq": strconv.FormatUint(c.CriticalSeq, 10), "critical_time": c.CriticalTime.UTC().Format(time.RFC3339Nano)}}
					snap, sline, err := encodeRecord(snap, seq, prev, now)
					if err != nil {
						return out, err
					}
					l.goal++
					if err := write(snap, sline); err != nil {
						return out, err
					}
				}
				if r, line, err = encodeRecord(r, seq, prev, now); err != nil {
					return out, err
				}
			}
		}
		if err := write(r, line); err != nil {
			return out, err
		}
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if d, err := os.Open(l.dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	l.head.Seq, l.head.Hash = seq, prev
	for i := range out {
		l.applyState(&out[i])
	}
	if err := l.writeHead(); err != nil {
		return out, err
	}
	return out, l.pruneLocked(now)
}

// encodeRecord chains r after (seq, prev) and returns it with its line.
func encodeRecord(r Record, seq uint64, prev string, now time.Time) (Record, []byte, error) {
	r.V, r.Seq, r.PrevHash, r.Rubric = itemLogVersion, seq+1, prev, orDefault(r.Rubric, RubricVersion)
	if r.Time.IsZero() {
		r.Time = now.UTC()
	}
	boundRecord(&r)
	r.Hash = recordHash(r)
	line, err := json.Marshal(r)
	if err != nil {
		return r, nil, err
	}
	if len(line) > maxRecordBytes {
		r.Reasons = []Reason{{Signal: "record_truncated", Value: "reasons exceeded the record size cap", Effect: EffectInfo}}
		r.Evidence = nil
		r.Hash = recordHash(r)
		if line, err = json.Marshal(r); err != nil {
			return r, nil, err
		}
	}
	return r, append(line, '\n'), nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (l *ItemLog) writeHead() error {
	raw, _ := json.Marshal(l.head)
	tmp := filepath.Join(l.dir, headName+".tmp")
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
	if err := os.Rename(tmp, filepath.Join(l.dir, headName)); err != nil {
		return err
	}
	if d, err := os.Open(l.dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// pruneLocked drops whole oldest segments older than retention or beyond
// the total byte cap; never the newest segment. The prune point (last seq
// and hash of the dropped prefix) is pinned in the head first, so Verify
// accepts exactly this head truncation and nothing else.
func (l *ItemLog) pruneLocked(now time.Time) error {
	segs, err := listSegments(l.dir)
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
		last, err := lastRecord(filepath.Join(l.dir, segs[i]))
		if err != nil {
			return err
		}
		if total <= l.opt.MaxTotalBytes && !last.Time.Before(cutoff) {
			return nil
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

func lastRecord(path string) (Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return Record{}, err
	}
	defer f.Close()
	var last Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), maxRecordBytes*2)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return Record{}, err
		}
		last = r
	}
	return last, sc.Err()
}

// VerifyResult is the outcome of a chain walk.
type VerifyResult struct {
	OK        bool   `json:"ok"`
	Dir       string `json:"dir"`
	Records   uint64 `json:"records"`
	Segments  int    `json:"segments"`
	FirstSeq  uint64 `json:"first_seq,omitempty"`
	LastSeq   uint64 `json:"last_seq,omitempty"`
	LastHash  string `json:"last_hash,omitempty"`
	Pruned    bool   `json:"pruned_prefix,omitempty"` // records before FirstSeq were removed by retention (head-pinned)
	HeadStale bool   `json:"head_stale,omitempty"`    // head lagged the tail (unclean shutdown); not tampering
	// PruneIncomplete: the head pins a prune point at the END of the first
	// retained segment (crash after pinning, before removing it). The
	// segment is a leftover the next open removes; not tampering.
	PruneIncomplete bool   `json:"prune_incomplete,omitempty"`
	BadSeq          uint64 `json:"bad_seq,omitempty"`
	Segment         string `json:"bad_segment,omitempty"`
	Error           string `json:"error,omitempty"`

	prunedSeq  uint64
	prunedHash string
}

// Verify walks the whole retained chain under dir.
func Verify(dir string) (VerifyResult, error) {
	return verifyDir(dir, nil)
}

func verifyDir(dir string, visit func(*Record)) (VerifyResult, error) {
	res := VerifyResult{Dir: dir}
	segs, err := listSegments(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res.OK = true
			return res, nil
		}
		return res, err
	}
	var h head
	haveHead := false
	if raw, err := os.ReadFile(filepath.Join(dir, headName)); err == nil {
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
		// LastSeq/LastHash: the verified prefix before the failure.
		res.OK, res.Segment, res.BadSeq, res.Error, res.LastSeq, res.LastHash = false, seg, bad, msg, seq, prev
		return res, nil
	}
	if !haveHead && (len(segs) > 1 || segs[0] != segmentName(1)) {
		// Only a crash during the very first append can leave segments
		// without a head, and that crash leaves at most the genesis segment.
		return fail("", 0, "head file missing but the chain extends beyond the genesis segment (head deleted)")
	}
	first := true
	incomplete := false // first segment is a prune leftover ending at the head prune point
	for si, seg := range segs {
		want, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(seg, segmentPrefix), segmentSuffix), 10, 64)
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
			if len(line) > maxRecordBytes+1 {
				f.Close()
				return fail(seg, seq+1, "record exceeds size cap")
			}
			var r Record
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
				case haveHead && h.PrunedThroughSeq >= r.Seq && h.PrunedThroughSeq != 0:
					// Prune point inside the first segment: accepted only if
					// it is exactly that segment's last record (checked at
					// the end of the segment).
					incomplete = true
					res.Pruned, res.PruneIncomplete, res.prunedSeq, res.prunedHash = true, true, h.PrunedThroughSeq, h.PrunedThroughHash
				case r.Seq == 1:
					if r.PrevHash != "" {
						f.Close()
						return fail(seg, r.Seq, "genesis record has a prev_hash")
					}
				case haveHead && h.PrunedThroughSeq+1 == r.Seq && h.PrunedThroughHash == r.PrevHash:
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
			if r.V != itemLogVersion {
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
			if recordHash(r) != r.Hash {
				f.Close()
				return fail(seg, r.Seq, "record hash mismatch (record modified)")
			}
			if visit != nil {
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
	case !haveHead:
		res.HeadStale = true // first write crashed before the head; tail is the verified chain end
	case h.Seq == seq && h.Hash == prev:
	case h.Seq < seq:
		res.HeadStale = true
	default:
		return fail("", h.Seq, fmt.Sprintf("head records seq %d but the chain ends at %d (tail truncated or rewritten)", h.Seq, seq))
	}
	res.OK = true
	return res, nil
}
