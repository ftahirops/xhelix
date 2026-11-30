package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rec(i int) Rec {
	return Rec{Type: RecDecision, ReviewID: "r1", Unit: tUnit, SHA256: tSHA, ItemID: "id" + string(rune('a'+i%20)), Reason: strings.Repeat("x", 100)}
}

func appendN(t *testing.T, l *Log, n int, at time.Time) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append([]Rec{rec(i)}, at); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLogAppendVerifyReopen(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLog(dir, LogOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, l, 5, t0)
	v, err := VerifyLog(dir)
	if err != nil || !v.OK || v.Records != 5 || v.LastSeq != 5 || v.LastHash == "" {
		t.Fatalf("verify %+v %v", v, err)
	}
	var seen int
	l2, err := OpenLog(dir, LogOptions{}, func(*Rec) { seen++ })
	if err != nil || seen != 5 {
		t.Fatalf("reopen %v seen %d", err, seen)
	}
	if seq, h := l2.Head(); seq != 5 || h != v.LastHash {
		t.Fatal("head mismatch")
	}
	appendN(t, l2, 1, t0)
	if v, _ := VerifyLog(dir); !v.OK || v.Records != 6 {
		t.Fatalf("after reopen %+v", v)
	}
}

func segPath(t *testing.T, dir string) string {
	t.Helper()
	segs, err := listSegs(dir)
	if err != nil || len(segs) == 0 {
		t.Fatalf("segments %v %v", segs, err)
	}
	return filepath.Join(dir, segs[len(segs)-1])
}

func TestLogTamperDetected(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenLog(dir, LogOptions{}, nil)
	appendN(t, l, 4, t0)
	p := segPath(t, dir)
	raw, _ := os.ReadFile(p)
	// modify a decision reason inside a record
	bad := strings.Replace(string(raw), `"action":""`, `"action":"accept"`, 1)
	bad = strings.Replace(bad, "xxxxxxxxxx", "yyyyyyyyyy", 1)
	os.WriteFile(p, []byte(bad), 0o600)
	v, _ := VerifyLog(dir)
	if v.OK || !strings.Contains(v.Error, "modified") {
		t.Fatalf("modified record not detected: %+v", v)
	}
	if _, err := OpenLog(dir, LogOptions{}, nil); err == nil {
		t.Fatal("tampered log must not open")
	}
	// delete a middle record
	os.WriteFile(p, raw, 0o600)
	lines := strings.SplitAfter(string(raw), "\n")
	os.WriteFile(p, []byte(lines[0]+lines[2]+lines[3]), 0o600)
	if v, _ := VerifyLog(dir); v.OK || !strings.Contains(v.Error, "sequence gap") {
		t.Fatalf("deleted record: %+v", v)
	}
	// reorder
	os.WriteFile(p, []byte(lines[1]+lines[0]+lines[2]+lines[3]), 0o600)
	if v, _ := VerifyLog(dir); v.OK {
		t.Fatal("reorder accepted")
	}
	// truncate tail records but keep the head
	os.WriteFile(p, []byte(lines[0]+lines[1]), 0o600)
	if v, _ := VerifyLog(dir); v.OK || !strings.Contains(v.Error, "tail truncated") {
		t.Fatalf("tail truncation: %+v", v)
	}
}

func TestLogMissingHeadFails(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenLog(dir, LogOptions{}, nil)
	appendN(t, l, 1, t0) // only the genesis segment: itemlog would accept this
	os.Remove(filepath.Join(dir, headFile))
	if v, _ := VerifyLog(dir); v.OK || !strings.Contains(v.Error, "head file missing") {
		t.Fatalf("missing head must fail: %+v", v)
	}
	if _, err := OpenLog(dir, LogOptions{}, nil); err == nil {
		t.Fatal("log with a deleted head must not open")
	}
	// all segments deleted while the head records progress
	dir2 := t.TempDir()
	l2, _ := OpenLog(dir2, LogOptions{}, nil)
	appendN(t, l2, 2, t0)
	for _, s := range mustSegs(t, dir2) {
		os.Remove(filepath.Join(dir2, s))
	}
	if v, _ := VerifyLog(dir2); v.OK || !strings.Contains(v.Error, "truncation") {
		t.Fatalf("all segments deleted: %+v", v)
	}
}

func mustSegs(t *testing.T, dir string) []string {
	s, err := listSegs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLogTornTailPreservedInSidecar(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenLog(dir, LogOptions{}, nil)
	appendN(t, l, 3, t0)
	p := segPath(t, dir)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"v":1,"seq":4,"type":"decision","review_id":"torn-evidence`)
	f.Close()
	if v, _ := VerifyLog(dir); v.OK {
		t.Fatal("torn tail must fail offline verify")
	}
	l2, err := OpenLog(dir, LogOptions{}, nil)
	if err != nil {
		t.Fatalf("torn tail from a crash must be repaired at open: %v", err)
	}
	in := l2.Info()
	if in.RepairedTorn == 0 || in.TornSidecar == "" {
		t.Fatalf("no sidecar: %+v", in)
	}
	side, err := os.ReadFile(in.TornSidecar)
	if err != nil || !strings.Contains(string(side), "torn-evidence") {
		t.Fatalf("torn evidence not preserved: %q %v", side, err)
	}
	if v, _ := VerifyLog(dir); !v.OK || v.Records != 3 {
		t.Fatalf("after repair %+v", v)
	}
	// the sidecar is never read as a segment
	appendN(t, l2, 1, t0)
	if v, _ := VerifyLog(dir); !v.OK || v.Records != 4 {
		t.Fatalf("append after repair %+v", v)
	}
}

func TestLogPruneRotationAndRestart(t *testing.T) {
	dir := t.TempDir()
	opt := LogOptions{SegmentBytes: 1500, MaxTotalBytes: 3000, Retention: 24 * time.Hour}
	l, _ := OpenLog(dir, opt, nil)
	appendN(t, l, 40, t0)
	if segs := mustSegs(t, dir); len(segs) < 2 || len(segs) > 4 {
		t.Fatalf("segments %v", segs)
	}
	v, _ := VerifyLog(dir)
	if !v.OK || !v.Pruned || v.FirstSeq <= 1 || v.LastSeq != 40 {
		t.Fatalf("pruned verify %+v", v)
	}
	// reopen after prune works; appends continue the chain
	l2, err := OpenLog(dir, opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, l2, 2, t0)
	if v, _ := VerifyLog(dir); !v.OK || v.LastSeq != 42 {
		t.Fatalf("after reopen %+v", v)
	}
	// deleting the head's prune pin (head rewritten without it) fails
	os.WriteFile(filepath.Join(dir, headFile), []byte(`{"seq":42,"hash":"`+v.LastHash+`"}`), 0o600)
	if v, _ := VerifyLog(dir); v.OK {
		t.Fatal("head without the prune point must fail")
	}
}

func TestLogPruneCrashBeforeRemoveIsFinished(t *testing.T) {
	dir := t.TempDir()
	opt := LogOptions{SegmentBytes: 1500, MaxTotalBytes: 100 << 20, Retention: 24 * time.Hour}
	l, _ := OpenLog(dir, opt, nil)
	appendN(t, l, 12, t0.Add(-72*time.Hour)) // old
	segs := mustSegs(t, dir)
	if len(segs) < 2 {
		t.Fatalf("need rotation: %v", segs)
	}
	// simulate: head pinned the prune point of the first segment, removal crashed
	last, err := lastRec(filepath.Join(dir, segs[0]))
	if err != nil {
		t.Fatal(err)
	}
	l.head.PrunedThroughSeq, l.head.PrunedThroughHash = last.Seq, last.Hash
	if err := l.writeHead(); err != nil {
		t.Fatal(err)
	}
	if v, _ := VerifyLog(dir); !v.OK || !v.PruneIncomplete {
		t.Fatalf("incomplete prune must verify: %+v", v)
	}
	if _, err := OpenLog(dir, opt, nil); err != nil {
		t.Fatal(err)
	}
	if got := mustSegs(t, dir); len(got) != len(segs)-1 {
		t.Fatalf("leftover segment not removed: %v", got)
	}
}

func TestLogRecordBound(t *testing.T) {
	l, _ := OpenLog(t.TempDir(), LogOptions{}, nil)
	r := rec(0)
	r.Owner = &OwnerSpec{Kind: "exec", Path: strings.Repeat("a", 20000)}
	if _, err := l.Append([]Rec{r}, t0); err == nil {
		t.Fatal("oversized record accepted")
	}
	if _, err := l.Append([]Rec{rec(1)}, t0); err != nil {
		t.Fatalf("log wedged by a rejected record: %v", err)
	}
}
