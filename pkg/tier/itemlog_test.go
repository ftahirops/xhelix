package tier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

func rec(key string, t Tier) Record {
	return Record{Unit: "nginx.service", SHA256: strings.Repeat("a", 64), Kind: KindEgress, Key: key, Tier: t, Change: ChangeFirstSeen,
		Reasons: []Reason{{Signal: "dest_class", Value: "unknown", Effect: EffectNeutral}}, Evidence: map[string]string{"dest": key}}
}

func openLog(t *testing.T, dir string, o LogOptions) *ItemLog {
	t.Helper()
	l, err := OpenItemLog(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func appendN(t *testing.T, l *ItemLog, n, from int, at time.Time) {
	t.Helper()
	var recs []Record
	for i := 0; i < n; i++ {
		recs = append(recs, rec(fmt.Sprintf("egress:10.0.0.%d|443", from+i), Neutral))
	}
	if _, err := l.Append(recs, at); err != nil {
		t.Fatal(err)
	}
}

func mustVerify(t *testing.T, dir string) VerifyResult {
	t.Helper()
	v, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func segFiles(t *testing.T, dir string) []string {
	t.Helper()
	s, err := listSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestItemLogChainAndState(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{})
	appendN(t, l, 5, 1, t0)
	out, err := l.Append([]Record{{Unit: "nginx.service", SHA256: strings.Repeat("a", 64), Kind: KindEgress, Key: "egress:10.0.0.1|443", Tier: Critical, PrevTier: Neutral, Change: ChangeTierChanged}}, t0.Add(time.Hour))
	if err != nil || len(out) != 1 || out[0].Seq != 6 || out[0].PrevHash == "" || out[0].Hash == "" {
		t.Fatalf("append: %v %+v", err, out)
	}
	v := mustVerify(t, dir)
	if !v.OK || v.Records != 6 || v.FirstSeq != 1 || v.LastSeq != 6 {
		t.Fatalf("verify: %+v", v)
	}
	// Reopen rebuilds state from the chain.
	l2 := openLog(t, dir, LogOptions{})
	st, ok := l2.State("nginx.service", strings.Repeat("a", 64), "egress:10.0.0.1|443")
	if !ok || st.Tier != Critical || st.CriticalSeq != 6 || st.Seq != 6 {
		t.Fatalf("state %+v %v", st, ok)
	}
	st, ok = l2.State("nginx.service", strings.Repeat("a", 64), "egress:10.0.0.2|443")
	if !ok || st.Tier != Neutral || st.CriticalSeq != 0 {
		t.Fatalf("state2 %+v", st)
	}
	appendN(t, l2, 1, 50, t0.Add(2*time.Hour))
	if v := mustVerify(t, dir); !v.OK || v.LastSeq != 7 {
		t.Fatalf("after reopen append: %+v", v)
	}
}

func rewriteLine(t *testing.T, path string, idx int, f func(string) string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	lines[idx] = f(lines[idx])
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestItemLogTamperDetection(t *testing.T) {
	cases := map[string]struct {
		mut     func(t *testing.T, dir, seg string)
		wantSeq uint64
		wantErr string
	}{
		"modified middle record": {func(t *testing.T, _ string, seg string) {
			rewriteLine(t, seg, 4, func(s string) string { return strings.Replace(s, `"tier":"NEUTRAL"`, `"tier":"SAFE"`, 1) })
		}, 5, "hash mismatch"},
		"deleted middle record": {func(t *testing.T, _ string, seg string) {
			rewriteLine(t, seg, 3, func(string) string { return "" })
		}, 4, "sequence gap"},
		"reordered records": {func(t *testing.T, _ string, seg string) {
			raw, _ := os.ReadFile(seg)
			lines := strings.SplitAfter(string(raw), "\n")
			lines[2], lines[3] = lines[3], lines[2]
			_ = os.WriteFile(seg, []byte(strings.Join(lines, "")), 0o600)
		}, 3, "sequence gap"},
		"tail truncated": {func(t *testing.T, _ string, seg string) {
			raw, _ := os.ReadFile(seg)
			lines := strings.SplitAfter(string(raw), "\n")
			_ = os.WriteFile(seg, []byte(strings.Join(lines[:7], "")), 0o600)
		}, 10, "tail truncated"},
		"recomputed hash but broken link": {func(t *testing.T, _ string, seg string) {
			// An editor who recomputes the record hash still breaks the next link.
			rewriteLine(t, seg, 4, func(s string) string {
				var r Record
				_ = jsonUnmarshal([]byte(s), &r)
				r.Tier = Safe
				r.Hash = recordHash(r)
				b, _ := jsonMarshal(r)
				return string(b) + "\n"
			})
		}, 6, "prev_hash"},
		"head segment deleted without prune point": {func(t *testing.T, dir, _ string) {
			segs, _ := listSegments(dir)
			_ = os.Remove(filepath.Join(dir, segs[0]))
		}, 0, "records removed from the head"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			opt := LogOptions{}
			if strings.Contains(name, "head segment") {
				opt.SegmentBytes = 600 // several segments
			}
			l := openLog(t, dir, opt)
			appendN(t, l, 10, 1, t0)
			segs := segFiles(t, dir)
			c.mut(t, dir, filepath.Join(dir, segs[0]))
			v := mustVerify(t, dir)
			if v.OK || !strings.Contains(v.Error, c.wantErr) {
				t.Fatalf("want failure %q, got %+v", c.wantErr, v)
			}
			if c.wantSeq != 0 && v.BadSeq != c.wantSeq {
				t.Fatalf("bad seq %d want %d (%s)", v.BadSeq, c.wantSeq, v.Error)
			}
			// A chain that fails verification is never opened for append.
			if _, err := OpenItemLog(dir, opt); err == nil {
				t.Fatal("tampered log opened")
			}
		})
	}
}

func TestItemLogRotationRetentionAndSizeCap(t *testing.T) {
	dir := t.TempDir()
	opt := LogOptions{SegmentBytes: 1000, MaxTotalBytes: 4000, Retention: 48 * time.Hour}
	l := openLog(t, dir, opt)
	for i := 0; i < 40; i++ {
		appendN(t, l, 1, i, t0.Add(time.Duration(i)*time.Minute))
	}
	segs := segFiles(t, dir)
	var total int64
	for _, s := range segs {
		st, _ := os.Stat(filepath.Join(dir, s))
		total += st.Size()
		if st.Size() > opt.SegmentBytes {
			t.Fatalf("segment %s %d bytes > cap", s, st.Size())
		}
	}
	if total > opt.MaxTotalBytes {
		t.Fatalf("total %d > cap", total)
	}
	v := mustVerify(t, dir)
	if !v.OK || !v.Pruned || v.LastSeq != 40 || v.FirstSeq <= 1 {
		t.Fatalf("size-capped chain: %+v", v)
	}
	// Retention: everything older than 48h goes, newest segment stays.
	appendN(t, l, 1, 100, t0.Add(30*24*time.Hour))
	v = mustVerify(t, dir)
	if !v.OK || !v.Pruned || v.LastSeq != 41 {
		t.Fatalf("retention chain: %+v", v)
	}
	if n := len(segFiles(t, dir)); n > 2 {
		t.Fatalf("retention left %d segments", n)
	}
	if l.Stats().PrunedSegs == 0 {
		t.Fatal("no prune counted")
	}
	// Reopen after pruning works and keeps appending the same chain.
	l2 := openLog(t, dir, opt)
	appendN(t, l2, 1, 200, t0.Add(30*24*time.Hour+time.Minute))
	if v := mustVerify(t, dir); !v.OK || v.LastSeq != 42 {
		t.Fatalf("%+v", v)
	}
}

func TestItemLogTornTailRepairAndStaleHead(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{})
	appendN(t, l, 3, 1, t0)
	seg := filepath.Join(dir, segFiles(t, dir)[0])
	f, _ := os.OpenFile(seg, os.O_WRONLY|os.O_APPEND, 0)
	_, _ = f.WriteString(`{"v":1,"seq":4,"partial`)
	f.Close()
	if v := mustVerify(t, dir); v.OK {
		t.Fatal("torn tail verified")
	}
	l2 := openLog(t, dir, LogOptions{})
	if l2.Stats().RepairedTornBytes == 0 {
		t.Fatal("torn tail not repaired")
	}
	appendN(t, l2, 1, 9, t0)
	if v := mustVerify(t, dir); !v.OK || v.LastSeq != 4 {
		t.Fatalf("%+v", v)
	}
	// A head lagging the tail (crash after fsync, before head write) is
	// advanced, not treated as tampering.
	if err := os.WriteFile(filepath.Join(dir, headName), []byte(`{"seq":2,"hash":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, dir); !v.OK || !v.HeadStale {
		t.Fatalf("stale head: %+v", v)
	}
	if _, err := OpenItemLog(dir, LogOptions{}); err != nil {
		t.Fatal(err)
	}
	if v := mustVerify(t, dir); !v.OK || v.HeadStale {
		t.Fatalf("head not advanced: %+v", v)
	}
}

func TestItemLogBoundsRecord(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{})
	r := rec("egress:1.2.3.4|443", Warn)
	for i := 0; i < 100; i++ {
		r.Reasons = append(r.Reasons, Reason{Signal: "s", Value: strings.Repeat("v", 2000), Effect: EffectInfo})
		r.Evidence[fmt.Sprintf("k%03d", i)] = strings.Repeat("e", 2000)
	}
	out, err := l.Append([]Record{r}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(out[0].Reasons) > maxReasons || len(out[0].Evidence) > maxEvidence {
		t.Fatalf("unbounded record: %d reasons %d evidence", len(out[0].Reasons), len(out[0].Evidence))
	}
	raw, _ := os.ReadFile(filepath.Join(dir, segFiles(t, dir)[0]))
	if len(raw) > maxRecordBytes+1 || bytes.Count(raw, []byte("\n")) != 1 {
		t.Fatalf("record bytes %d", len(raw))
	}
	if v := mustVerify(t, dir); !v.OK {
		t.Fatalf("%+v", v)
	}
}

func TestItemLogStateCap(t *testing.T) {
	dir := t.TempDir()
	l := openLog(t, dir, LogOptions{MaxStates: 2})
	appendN(t, l, 2, 1, t0)
	if l.CanTrack("u.service", "s", "new", Neutral) {
		t.Fatal("state cap not enforced")
	}
	if !l.CanTrack("u.service", "s", "new", Critical) {
		t.Fatal("CRITICAL must always be trackable")
	}
	if l.Stats().StateOverflow == 0 {
		t.Fatal("overflow not counted")
	}
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }
