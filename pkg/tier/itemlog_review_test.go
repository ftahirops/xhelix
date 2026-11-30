package tier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Review fix 5: a sticky CRITICAL whose record is pruned by retention/size
// survives restart (critical_snapshot at the start of each rotated segment).
func TestItemLogCriticalSurvivesPruneAndRestart(t *testing.T) {
	dir := t.TempDir()
	opt := LogOptions{SegmentBytes: 1000, MaxTotalBytes: 3000, Retention: 48 * time.Hour}
	l := openLog(t, dir, opt)
	crit := rec("egress:203.0.113.9|443", Critical)
	crit.IncidentID = "01INCIDENT"
	if _, err := l.Append([]Record{crit}, t0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ {
		appendN(t, l, 1, i, t0.Add(time.Duration(i)*time.Minute))
	}
	if v := mustVerify(t, dir); !v.OK || !v.Pruned || v.FirstSeq <= 1 {
		t.Fatalf("expected the CRITICAL record pruned: %+v", v)
	}
	l2 := openLog(t, dir, opt)
	st, ok := l2.State(crit.Unit, crit.SHA256, crit.Key)
	if !ok || st.Tier != Critical || st.CriticalSeq != 1 {
		t.Fatalf("sticky CRITICAL lost after prune+restart: ok=%v %+v", ok, st)
	}
	// Another prune/restart cycle keeps carrying it.
	for i := 0; i < 60; i++ {
		appendN(t, l2, 1, 100+i, t0.Add(time.Duration(100+i)*time.Minute))
	}
	l3 := openLog(t, dir, opt)
	if st, ok := l3.State(crit.Unit, crit.SHA256, crit.Key); !ok || st.Tier != Critical || st.CriticalSeq != 1 {
		t.Fatalf("second cycle: ok=%v %+v", ok, st)
	}
}

// Review fix 4 (log part): critical_released clears the sticky state; the
// item then re-tiers on current evidence.
func TestItemLogCriticalReleased(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{})
	crit := rec("egress:203.0.113.9|443", Critical)
	crit.IncidentID = "01A"
	if _, err := l.Append([]Record{crit}, t0); err != nil {
		t.Fatal(err)
	}
	rel := crit
	rel.Tier, rel.PrevTier, rel.Change, rel.IncidentID = Untiered, Critical, "critical_released", "01A"
	if _, err := l.Append([]Record{rel}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, lg := range []*ItemLog{l, openLog(t, dir, LogOptions{})} {
		st, ok := lg.State(crit.Unit, crit.SHA256, crit.Key)
		if !ok || st.CriticalSeq != 0 || st.Tier == Critical {
			t.Fatalf("release not honoured: %+v", st)
		}
	}
}

// Review fix 9a: a missing head with segments beyond genesis fails Verify.
func TestItemLogMissingHeadBeyondGenesisFails(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{SegmentBytes: 1000})
	for i := 0; i < 20; i++ {
		appendN(t, l, 1, i, t0)
	}
	if len(segFiles(t, dir)) < 2 {
		t.Fatal("need several segments")
	}
	if err := os.Remove(filepath.Join(dir, headName)); err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, dir); v.OK {
		t.Fatalf("missing head accepted: %+v", v)
	}
	if _, err := OpenItemLog(dir, LogOptions{SegmentBytes: 1000}); err == nil {
		t.Fatal("open accepted a missing head")
	}
}

// Review fix 9b: a crash after pinning the prune point but before removing
// the segment must not wedge the log.
func TestItemLogPruneCrashNoWedge(t *testing.T) {
	dir := t.TempDir()
	opt := LogOptions{SegmentBytes: 1000, MaxTotalBytes: 3000, Retention: 48 * time.Hour}
	l := openLog(t, dir, opt)
	for i := 0; i < 40; i++ {
		appendN(t, l, 1, i, t0)
	}
	segs := segFiles(t, dir)
	if v := mustVerify(t, dir); !v.OK || !v.Pruned || len(segs) < 2 {
		t.Fatalf("setup: %+v %v", v, segs)
	}
	// Simulate the crash: pin the prune point at the end of the first
	// retained segment without removing it.
	last, err := lastRecord(filepath.Join(dir, segs[0]))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, headName))
	var h map[string]any
	_ = json.Unmarshal(raw, &h)
	h["pruned_through_seq"], h["pruned_through_hash"] = last.Seq, last.Hash
	raw, _ = json.Marshal(h)
	if err := os.WriteFile(filepath.Join(dir, headName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, dir); !v.OK {
		t.Fatalf("prune crash wedged verification: %+v", v)
	}
	l2, err := OpenItemLog(dir, opt)
	if err != nil {
		t.Fatalf("prune crash wedged open: %v", err)
	}
	appendN(t, l2, 1, 500, t0)
	if v := mustVerify(t, dir); !v.OK || v.FirstSeq != last.Seq+1 {
		t.Fatalf("after recovery: %+v", v)
	}
	// A prune point that is NOT a segment boundary is still tampering.
	raw, _ = os.ReadFile(filepath.Join(dir, headName))
	_ = json.Unmarshal(raw, &h)
	h["pruned_through_seq"] = last.Seq + 2
	raw, _ = json.Marshal(h)
	_ = os.WriteFile(filepath.Join(dir, headName), raw, 0o600)
	if v := mustVerify(t, dir); v.OK {
		t.Fatalf("mid-segment prune point accepted: %+v", v)
	}
}

// Review fix 9c: torn tail bytes are preserved in a sidecar and reported.
func TestItemLogTornTailSidecar(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{})
	appendN(t, l, 3, 1, t0)
	seg := filepath.Join(dir, segFiles(t, dir)[0])
	torn := `{"v":1,"seq":4,"partial`
	f, _ := os.OpenFile(seg, os.O_WRONLY|os.O_APPEND, 0)
	_, _ = f.WriteString(torn)
	f.Close()
	l2 := openLog(t, dir, LogOptions{})
	m, _ := filepath.Glob(filepath.Join(dir, "torn-*.partial"))
	if len(m) != 1 {
		t.Fatalf("sidecar files %v", m)
	}
	if b, _ := os.ReadFile(m[0]); string(b) != torn {
		t.Fatalf("sidecar %q", b)
	}
	raw, _ := json.Marshal(l2.Stats())
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	if st["torn_sidecar"] != m[0] || st["repaired_torn_bytes"] == nil {
		t.Fatalf("not reported: %s", raw)
	}
	if v := mustVerify(t, dir); !v.OK {
		t.Fatalf("%+v", v)
	}
}
