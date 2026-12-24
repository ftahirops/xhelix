package coldstore

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func ownedEvent(owner string, i int, at time.Time) *model.Event {
	e := realisticEvent(i, at)
	e.Comm = owner
	return e
}

func byComm(e *model.Event) string { return e.Comm }

func newOwnerStore(t *testing.T, maxBytes int64, owner func(*model.Event) string) *Store {
	t.Helper()
	s, err := New(Options{Path: filepath.Join(t.TempDir(), "cold.db"), MaxBytes: maxBytes, MinFreeBytes: -1, RetentionDays: -1, Owner: owner})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func countOwner(t *testing.T, s *Store, owner string, at time.Time) int {
	t.Helper()
	got, err := s.Query(EventFilter{SinceUnixNS: at.Add(-time.Hour).UnixNano(), UntilUnixNS: at.Add(time.Hour).UnixNano(), Severity: -1, Limit: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range got {
		if e.Comm == owner {
			n++
		}
	}
	return n
}

// flood writes quiet events first, then a flood far past the budget, checking
// after every batch that the directory never exceeds the hard cap.
func floodScenario(t *testing.T, s *Store, maxBytes int64) (at time.Time, quiet int) {
	t.Helper()
	at = time.Now()
	quiet = 300
	batch := make([]*model.Event, 0, 100)
	for i := 0; i < quiet; i++ {
		batch = append(batch, ownedEvent("quiet", i, at.Add(time.Duration(i)*time.Millisecond)))
		if len(batch) == 100 {
			if err := s.writeBatch(batch); err != nil {
				t.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	for b := 0; b < 400; b++ { // 40000 flood events, several times the budget
		for i := 0; i < 100; i++ {
			n := b*100 + i
			batch = append(batch, ownedEvent("noisy", n, at.Add(time.Second+time.Duration(n)*time.Microsecond)))
		}
		if err := s.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
		batch = batch[:0]
		if got := dirBytes(t, s.dir); got > maxBytes {
			t.Fatalf("batch %d: archive is %d bytes, hard cap %d", b, got, maxBytes)
		}
	}
	return at, quiet
}

func TestOwnerFloodDoesNotEvictQuietHistoryAndCapHolds(t *testing.T) {
	const max = 1 << 20
	s := newOwnerStore(t, max, byComm)
	at, quiet := floodScenario(t, s, max)
	if got := countOwner(t, s, "quiet", at); got != quiet {
		t.Fatalf("quiet owner kept %d of %d events", got, quiet)
	}
	st := s.Stats()
	if st.Bytes > max || st.PrunedSegments == 0 {
		t.Fatalf("budget not exercised: bytes %d pruned %d", st.Bytes, st.PrunedSegments)
	}
	var noisy, quietStat *OwnerStat
	for i := range st.Owners {
		switch st.Owners[i].Owner {
		case "noisy":
			noisy = &st.Owners[i]
		case "quiet":
			quietStat = &st.Owners[i]
		}
	}
	if noisy == nil || quietStat == nil || noisy.EvictedSegs == 0 || quietStat.EvictedSegs != 0 {
		t.Fatalf("eviction not charged to the flooder: %+v", st.Owners)
	}
	// the flooder keeps its NEWEST history within its share
	got, _ := s.Query(EventFilter{SinceUnixNS: at.Add(-time.Hour).UnixNano(), UntilUnixNS: at.Add(time.Hour).UnixNano(), Severity: -1, Limit: 1})
	if len(got) != 1 || got[0].Comm != "noisy" || got[0].PID != uint32(1000+39999%5000) {
		t.Fatalf("newest flood event missing: %+v", got)
	}
}

// Control: the same scenario without owners (the old single-pool behaviour)
// loses the quiet workload's history. This is what the change fixes.
func TestWithoutOwnersFloodEvictsQuietHistory(t *testing.T) {
	const max = 1 << 20
	s := newOwnerStore(t, max, nil)
	at, quiet := floodScenario(t, s, max)
	if got := countOwner(t, s, "quiet", at); got >= quiet {
		t.Fatalf("control did not lose the quiet history (%d of %d): scenario proves nothing", got, quiet)
	}
}

func TestManyQuietOwnersAllKeepHistory(t *testing.T) {
	const max = 1 << 20
	s := newOwnerStore(t, max, byComm)
	at := time.Now()
	owners := []string{"a", "b", "c"}
	for k, o := range owners {
		var batch []*model.Event
		for i := 0; i < 200; i++ {
			batch = append(batch, ownedEvent(o, i, at.Add(time.Duration(k*1000+i)*time.Millisecond)))
		}
		if err := s.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
	}
	for b := 0; b < 500; b++ {
		var batch []*model.Event
		for i := 0; i < 100; i++ {
			batch = append(batch, ownedEvent("noisy", b*100+i, at.Add(time.Minute+time.Duration(b*100+i)*time.Microsecond)))
		}
		if err := s.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
		if got := dirBytes(t, s.dir); got > max {
			t.Fatalf("archive %d > cap %d", got, max)
		}
	}
	for _, o := range owners {
		if got := countOwner(t, s, o, at); got != 200 {
			t.Fatalf("owner %s kept %d of 200", o, got)
		}
	}
}

// An owner that is itself the biggest does lose its own oldest data, and a
// sole owner behaves exactly like the old store.
func TestSoleOwnerStillBoundedOldestFirst(t *testing.T) {
	const max = 1 << 20
	s := newOwnerStore(t, max, byComm)
	at := time.Now()
	for b := 0; b < 300; b++ {
		var batch []*model.Event
		for i := 0; i < 100; i++ {
			batch = append(batch, ownedEvent("only", b*100+i, at.Add(time.Duration(b*100+i)*time.Microsecond)))
		}
		if err := s.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
		if got := dirBytes(t, s.dir); got > max {
			t.Fatalf("archive %d > cap %d", got, max)
		}
	}
	if s.Stats().PrunedSegments == 0 {
		t.Fatal("budget never exercised")
	}
}

func TestOwnerSegmentNamesRoundTripAndSurviveRestart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner string
		ok    bool
	}{
		{"ev-00000000000000000005.jsonl.gz", "", true},
		{"ev-00000000000000000005.web-1_a.jsonl.gz", "web-1_a", true},
		{"ev-00000000000000000005..jsonl.gz", "", false},
		{"ev-00000000000000000005.we b.jsonl.gz", "", false},
		{"ev-x.jsonl.gz", "", false},
	} {
		_, owner, ok := parseSegment(tc.name)
		if ok != tc.ok || owner != tc.owner {
			t.Errorf("%s: owner %q ok %v", tc.name, owner, ok)
		}
	}
	if got := sanitizeOwner("a/b c.d"); got != "a_b_c_d" {
		t.Fatalf("sanitize: %q", got)
	}
	if segmentName(7, "w") != "ev-00000000000000000007.w.jsonl.gz" {
		t.Fatal(segmentName(7, "w"))
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cold.db")
	s1, _ := New(Options{Path: path, MinFreeBytes: -1, Owner: byComm})
	at := time.Now()
	if err := s1.writeBatch([]*model.Event{ownedEvent("web", 1, at), ownedEvent("db", 2, at), ownedEvent("web", 3, at)}); err != nil {
		t.Fatal(err)
	}
	s2, err := New(Options{Path: path, MinFreeBytes: -1, Owner: byComm})
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string]int{}
	for _, o := range s2.Stats().Owners {
		owners[o.Owner] = o.Segments
	}
	if owners["web"] != 1 || owners["db"] != 1 {
		t.Fatalf("owners after restart: %v", owners)
	}
	if got := countOwner(t, s2, "web", at); got != 2 {
		t.Fatalf("web events after restart: %d", got)
	}
}

func TestOwnerOverflowIsBounded(t *testing.T) {
	s := newOwnerStore(t, 64<<20, func(e *model.Event) string { return fmt.Sprintf("w%d", e.PID) })
	var batch []*model.Event
	for i := 0; i < maxOwners+50; i++ {
		e := realisticEvent(i, time.Now())
		e.PID = uint32(i)
		batch = append(batch, e)
	}
	if err := s.writeBatch(batch); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Stats().Owners); n > maxOwners+1 {
		t.Fatalf("%d owners, bound is %d (+overflow)", n, maxOwners)
	}
}

func TestDropOldDaysPerOwner(t *testing.T) {
	s := newOwnerStore(t, 64<<20, byComm)
	s.retentionDays = 1
	old := time.Now().Add(-72 * time.Hour)
	for _, o := range []string{"a", "b"} {
		if err := s.writeBatch([]*model.Event{ownedEvent(o, 1, old)}); err != nil {
			t.Fatal(err)
		}
		s.segMu.Lock()
		for i := range s.segs {
			s.segs[i].open = false
		}
		s.segMu.Unlock()
	}
	if err := s.writeBatch([]*model.Event{ownedEvent("a", 2, time.Now())}); err != nil {
		t.Fatal(err)
	}
	dropped, _ := s.DropOldDays(time.Now())
	if len(dropped) != 2 {
		t.Fatalf("dropped %v, want the two old sealed segments (one per owner)", dropped)
	}
	if segmentCount(s) != 1 {
		t.Fatalf("segments left: %d", segmentCount(s))
	}
}
