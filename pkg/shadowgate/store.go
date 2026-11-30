package shadowgate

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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/review"
)

// Persisted layout (all files 0600, directories 0700, every write atomic:
// temp file in the same directory, fsync, rename, fsync of the directory):
//
//	<root>/<unit>/<sha256>/<record-id>/record.json    the record (mutable fields rewritten atomically)
//	<root>/<unit>/<sha256>/<record-id>/w-<unix>.json  one closed window, hash-chained
//	<root>/<unit>/<sha256>/<record-id>/audit.jsonl    append-only hash-chained shadow log
//
// Tamper DETECTION only: the window chain and the audit log are cross-checked
// at report time; a root attacker who rewrites both consistently is not
// detected here (see docs section 8.21).

const (
	RecordFormat     = "xhelix.shadow.record"
	StateActive      = "active"
	StateStopped     = "stopped"
	maxRecordBytes   = 64 << 10
	maxWindowBytes   = 512 << 10
	maxAuditBytes    = 2 << 20
	maxAuditEntry    = 1 << 10
	maxWindowsLoaded = (MaxRecordDays + 2) * 24
	// MaxRecordsPerTarget caps the start/stop cycles (records) of ONE policy
	// version of a (unit, sha); MaxRecordsPerUnitSHA caps all versions. Records
	// are never evicted: `shadow start` beyond the cap is refused (F1).
	MaxRecordsPerTarget  = 8
	MaxRecordsPerUnitSHA = 32
)

// Record is the durable header of one shadow (one policy version of one
// (unit, sha) on one machine).
type Record struct {
	Format          string    `json:"format"`
	ID              string    `json:"id"`
	Unit            string    `json:"unit"`
	SHA             string    `json:"sha256"`
	PolicyVersion   int       `json:"policy_version"`
	PolicyHash      string    `json:"policy_hash"`
	PolicyCreatedAt time.Time `json:"policy_created_at"`
	MachineID       string    `json:"machine_id"`
	StartedAt       time.Time `json:"started_at"`
	Genesis         string    `json:"genesis"`
	State           string    `json:"state"`
	StoppedAt       time.Time `json:"stopped_at,omitempty"`
	StopReason      string    `json:"stop_reason,omitempty"`
	// ExePath is the unit binary's path learned from its own events; a
	// different sha running at that path is a binary replacement.
	ExePath        string `json:"exe_path,omitempty"`
	BinaryReplaced bool   `json:"binary_replaced,omitempty"`
	// EvidenceLost is the durable tombstone list (F2).
	EvidenceLost []string `json:"evidence_lost,omitempty"`
}

var idPattern = regexp.MustCompile(`^v[0-9]{4,}-[0-9a-f]{12}-[0-9]{1,12}$`)

func recordID(version int, policyHash string, start time.Time) string {
	return fmt.Sprintf("v%04d-%s-%d", version, policyHash[:12], start.Unix())
}

func genesisOf(id, policyHash, machine string) string {
	h := sha256.Sum256([]byte("xhelix.shadow.genesis.v1\x00" + id + "\x00" + policyHash + "\x00" + machine))
	return hex.EncodeToString(h[:])
}

// recDir is one record's directory.
type recDir struct{ dir string }

func targetDir(root, unit, sha string) (string, error) {
	if !review.ValidUnitName(unit) || !review.ValidSHA256(sha) {
		return "", fmt.Errorf("invalid unit or sha256")
	}
	return filepath.Join(root, unit, sha), nil
}

// ---- atomic file helpers ----

// fsyncEnabled is true in production; only this package's tests turn it off
// (hundreds of simulated hourly windows).
var fsyncEnabled = true

func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+name+"-*")
	if err != nil {
		return err
	}
	tn := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tn)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if fsyncEnabled {
		if err := tmp.Sync(); err != nil {
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tn, filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	if !fsyncEnabled {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), max)
	}
	return raw, nil
}

func strictDecode(raw []byte, v any) error {
	if err := review.RejectDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

// ---- record ----

func (d recDir) saveRecord(r Record) error {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(d.dir, "record.json", append(raw, '\n'))
}

func (d recDir) loadRecord() (Record, error) {
	raw, err := readBounded(filepath.Join(d.dir, "record.json"), maxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := strictDecode(raw, &r); err != nil {
		return Record{}, fmt.Errorf("record.json: %v", err)
	}
	if r.Format != RecordFormat || !idPattern.MatchString(r.ID) || r.ID != filepath.Base(d.dir) || !review.ValidSHA256(r.SHA) ||
		!review.ValidUnitName(r.Unit) || len(r.PolicyHash) != 64 || r.Genesis != genesisOf(r.ID, r.PolicyHash, r.MachineID) {
		return Record{}, fmt.Errorf("record.json is not a valid shadow record")
	}
	return r, nil
}

// ---- windows ----

func windowName(hour time.Time) string { return "w-" + strconv.FormatInt(hour.Unix(), 10) + ".json" }

func (d recDir) writeWindow(w Window) error {
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	if len(raw) > maxWindowBytes {
		return fmt.Errorf("window exceeds %d bytes", maxWindowBytes)
	}
	return writeAtomic(d.dir, windowName(w.Hour), append(raw, '\n'))
}

var windowFile = regexp.MustCompile(`^w-([0-9]{1,12})\.json$`)

// loadWindows reads and verifies every window of the record: strict form,
// own hash, hour identity, chain from the record genesis. It returns the
// windows sorted by hour, the head hash and a non-empty problem string when
// anything fails verification (the windows read so far are still returned so
// status can be shown, but the caller must treat the record as untrusted).
func (d recDir) loadWindows(r Record) (ws []Window, head string, problem string) {
	ents, err := os.ReadDir(d.dir)
	if err != nil {
		return nil, "", err.Error()
	}
	var hours []int64
	for _, e := range ents {
		if m := windowFile.FindStringSubmatch(e.Name()); m != nil {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			hours = append(hours, n)
		}
	}
	if len(hours) > maxWindowsLoaded {
		return nil, "", fmt.Sprintf("more than %d window files", maxWindowsLoaded)
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
	prev := r.Genesis
	for _, h := range hours {
		raw, err := readBounded(filepath.Join(d.dir, "w-"+strconv.FormatInt(h, 10)+".json"), maxWindowBytes)
		if err != nil {
			return ws, head, err.Error()
		}
		var w Window
		if err := strictDecode(raw, &w); err != nil {
			return ws, head, fmt.Sprintf("window %d: %v", h, err)
		}
		switch {
		case w.Format != WindowFormat || w.Hour.Unix() != h || !w.Hour.Equal(w.Hour.Truncate(time.Hour)):
			return ws, head, fmt.Sprintf("window %d: wrong format or hour", h)
		case w.Hash != w.ComputeHash():
			return ws, head, fmt.Sprintf("window %d: hash mismatch (modified)", h)
		case w.PrevHash != prev:
			return ws, head, fmt.Sprintf("window %d: chain broken (a window was removed, replaced or reordered)", h)
		case w.State != StateComplete && w.State != StateDegraded && w.State != StateIncomplete:
			return ws, head, fmt.Sprintf("window %d: unknown state", h)
		}
		ws = append(ws, w)
		prev, head = w.Hash, w.Hash
	}
	return ws, head, ""
}

// ---- audit log ----

// AuditEntry is one line of the append-only hash-chained shadow log.
type AuditEntry struct {
	Seq    uint64    `json:"seq"`
	Time   time.Time `json:"time"`
	Event  string    `json:"event"` // start | stop | window | restart | binary_replaced | clock | healed | evidence_lost
	Detail string    `json:"detail,omitempty"`
	Prev   string    `json:"prev"`
	Hash   string    `json:"hash"`
}

func (e AuditEntry) compute() string {
	e.Hash = ""
	raw, _ := json.Marshal(e)
	h := sha256.Sum256(append([]byte("xhelix.shadow.audit.v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

func (d recDir) auditPath() string { return filepath.Join(d.dir, "audit.jsonl") }

// loadAudit verifies the audit chain and returns its entries and head.
func (d recDir) loadAudit(r Record) (es []AuditEntry, head string, problem string) {
	raw, err := readBounded(d.auditPath(), maxAuditBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, r.Genesis, ""
	}
	if err != nil {
		return nil, "", err.Error()
	}
	prev := r.Genesis
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), maxAuditEntry*2)
	for n := uint64(1); sc.Scan(); n++ {
		var e AuditEntry
		if err := strictDecode(sc.Bytes(), &e); err != nil {
			return es, prev, fmt.Sprintf("audit entry %d: %v", n, err)
		}
		if e.Seq != n || e.Prev != prev || e.Hash != e.compute() {
			return es, prev, fmt.Sprintf("audit entry %d: chain broken or modified", n)
		}
		es = append(es, e)
		prev = e.Hash
	}
	if err := sc.Err(); err != nil {
		return es, prev, err.Error()
	}
	return es, prev, ""
}

// appendAudit appends one entry (O_APPEND + fsync). The caller serialises
// appends per record.
func (d recDir) appendAudit(r Record, event, detail string, at time.Time) (AuditEntry, error) {
	es, head, problem := d.loadAudit(r)
	if problem != "" {
		return AuditEntry{}, fmt.Errorf("shadow audit log does not verify: %s", problem)
	}
	e := AuditEntry{Seq: uint64(len(es)) + 1, Time: at.UTC(), Event: event, Detail: review.CleanText(detail, 200), Prev: head}
	e.Hash = e.compute()
	line, err := json.Marshal(e)
	if err != nil {
		return AuditEntry{}, err
	}
	line = append(line, '\n')
	if len(line) > maxAuditEntry {
		return AuditEntry{}, fmt.Errorf("audit entry too large")
	}
	if st, err := os.Stat(d.auditPath()); err == nil && st.Size()+int64(len(line)) > maxAuditBytes {
		return AuditEntry{}, fmt.Errorf("shadow audit log is full (%d bytes): restart the shadow", maxAuditBytes)
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return AuditEntry{}, err
	}
	f, err := os.OpenFile(d.auditPath(), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return AuditEntry{}, err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return AuditEntry{}, err
	}
	if fsyncEnabled {
		if err := f.Sync(); err != nil {
			f.Close()
			return AuditEntry{}, err
		}
	}
	if err := f.Close(); err != nil {
		return AuditEntry{}, err
	}
	return e, syncDir(d.dir)
}

func windowDetail(w Window) string {
	return strconv.FormatInt(w.Hour.Unix(), 10) + " " + w.Hash
}

// verify cross-checks the windows against the audit log: every window must
// have its "window" audit entry (the newest one may be missing after a
// crash and is healed by the service), and every audit window entry must
// still have its window file with the same hash (a deleted or replaced
// window is detected).
func verifyWindowsAgainstAudit(ws []Window, es []AuditEntry) (missingLast bool, problem string) {
	logged := map[string]bool{}
	for _, e := range es {
		if e.Event == "window" {
			logged[e.Detail] = true
		}
	}
	have := map[string]bool{}
	for _, w := range ws {
		have[windowDetail(w)] = true
	}
	for k := range logged {
		if !have[k] {
			return false, "a window recorded in the audit log is missing or was replaced"
		}
	}
	miss := 0
	for i, w := range ws {
		if !logged[windowDetail(w)] {
			if i != len(ws)-1 {
				return false, "a window has no audit log entry"
			}
			miss++
		}
	}
	return miss == 1, ""
}

// listRecords returns the record directories of (unit, sha), newest first.
func listRecords(root, unit, sha string) ([]recDir, error) {
	td, err := targetDir(root, unit, sha)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(td)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range ents {
		if e.IsDir() && idPattern.MatchString(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	// ids end in the start unix time: order by it numerically, newest first
	sort.Slice(ids, func(i, j int) bool { return idStart(ids[i]) > idStart(ids[j]) })
	out := make([]recDir, len(ids))
	for i, id := range ids {
		out[i] = recDir{dir: filepath.Join(td, id)}
	}
	return out, nil
}

func idStart(id string) int64 {
	i := strings.LastIndexByte(id, '-')
	n, _ := strconv.ParseInt(id[i+1:], 10, 64)
	return n
}
