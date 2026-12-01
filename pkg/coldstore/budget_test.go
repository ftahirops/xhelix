package coldstore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// realisticEvent has the tag volume of a real enriched process event.
func realisticEvent(i int, at time.Time) *model.Event {
	e := makeEvent(at, "ebpf.spawn", model.SeverityInfo)
	e.PID, e.ParentPID, e.UID, e.CGroupID = uint32(1000+i%5000), uint32(900+i%300), 33, uint64(4000+i%40)
	e.Comm, e.Image, e.Host = "php-fpm8.3", "/usr/sbin/php-fpm8.3", "vps1"
	e.Tags = map[string]string{
		"kind": "proc_spawn", "path": "/usr/sbin/php-fpm8.3", "argv": fmt.Sprintf("php-fpm: pool www request %d /index.php?id=%d", i, i*7),
		"exe_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "exe_hash_status": "verified_process_generation",
		"executable_identity": "verified_process_generation", "exe_digest_source": "exec_bound", "cgroup_class": "system",
		"cgroup_unit": "php8.3-fpm.service", "cgroup_path": "/system.slice/php8.3-fpm.service", "ppid_comm": "php-fpm8.3",
		"root_kind": "request", "root_id": fmt.Sprint(900000 + i), "chain_id": fmt.Sprintf("c:%016x", i*2654435761),
		"attribution_confidence": "kernel_cgroup", "attribution_fidelity": "process_observed", "session_id": "0", "loginuid": "4294967295",
		"boot_id": "5b2c1c5e-6f0a-4c59-9f0e-2a3b4c5d6e7f", "start_boot_ns": fmt.Sprint(8_000_000_000_000 + int64(i)*913),
	}
	return e
}

func dirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			n += info.Size()
		}
	}
	return n
}

// THE incident test: write far more than the budget and check, after every
// batch, that the archive directory never exceeds MaxBytes plus one segment,
// that the newest events survive, and that the oldest were pruned.
func TestArchiveNeverExceedsByteBudget(t *testing.T) {
	const budget = 2 << 20 // 2 MiB
	s := tmpStore(t, Options{MaxBytes: budget, MinFreeBytes: -1, BatchSize: 500})
	base := time.Now().Add(-2 * time.Hour).UTC()
	var peak int64
	total := 0
	for round := 0; round < 400; round++ {
		batch := make([]*model.Event, 500)
		for i := range batch {
			batch[i] = realisticEvent(total, base.Add(time.Duration(total)*time.Millisecond))
			total++
		}
		if err := s.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
		if on := dirBytes(t, s.dir); on > peak {
			peak = on
		}
	}
	limit := int64(budget) + s.segBytes
	if peak > limit {
		t.Fatalf("archive peaked at %d bytes, budget %d (+ one segment %d)", peak, budget, s.segBytes)
	}
	st := s.Stats()
	if st.Bytes != dirBytes(t, s.dir) || st.Bytes > budget {
		t.Fatalf("accounted %d bytes, on disk %d, budget %d", st.Bytes, dirBytes(t, s.dir), budget)
	}
	if st.PrunedSegments == 0 {
		t.Fatal("200k events fitted in 2 MiB without pruning: the test did not exceed the budget")
	}
	t.Logf("wrote %d events; on disk %d bytes (budget %d); pruned %d segments; %.1f bytes/event retained", total, st.Bytes, budget, st.PrunedSegments, float64(peak)/float64(total))
	newest := base.Add(time.Duration(total-1) * time.Millisecond)
	got, err := s.Query(EventFilter{SinceUnixNS: newest.Add(-time.Second).UnixNano(), UntilUnixNS: newest.Add(time.Second).UnixNano(), Severity: -1, Limit: 5})
	if err != nil || len(got) == 0 || !got[0].Time.Equal(newest) {
		t.Fatalf("newest event not retrievable: %d results, err=%v", len(got), err)
	}
	if got[0].Tags["exe_sha256"] == "" || got[0].Comm != "php-fpm8.3" || got[0].PID == 0 {
		t.Fatalf("event did not round-trip: %+v", got[0])
	}
	oldest, err := s.Query(EventFilter{SinceUnixNS: base.Add(-time.Second).UnixNano(), UntilUnixNS: base.Add(time.Second).UnixNano(), Severity: -1})
	if err != nil || len(oldest) != 0 {
		t.Fatalf("the oldest events should have been pruned, got %d (err=%v)", len(oldest), err)
	}
}

// A restart keeps the archive, its accounting and its budget, and events
// written before the restart stay queryable.
func TestArchiveSurvivesRestartWithinBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cold.db")
	const budget = 1 << 20
	at := time.Now().Add(-time.Hour).UTC()
	s1, err := New(Options{Path: path, MaxBytes: budget, MinFreeBytes: -1})
	if err != nil {
		t.Fatal(err)
	}
	for b := 0; b < 20; b++ {
		batch := make([]*model.Event, 300)
		for i := range batch {
			batch[i] = realisticEvent(b*300+i, at.Add(time.Duration(b*300+i)*time.Millisecond))
		}
		if err := s1.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
	}
	before := s1.Stats()
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := New(Options{Path: path, MaxBytes: budget, MinFreeBytes: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	after := s2.Stats()
	if after.Bytes != before.Bytes || after.Segments != before.Segments || after.Bytes > budget {
		t.Fatalf("restart changed the archive: before %+v after %+v", before, after)
	}
	last := at.Add(time.Duration(20*300-1) * time.Millisecond)
	got, err := s2.Query(EventFilter{SinceUnixNS: last.Add(-time.Second).UnixNano(), UntilUnixNS: last.Add(time.Second).UnixNano(), Severity: -1, Limit: 3})
	if err != nil || len(got) == 0 || !got[0].Time.Equal(last) {
		t.Fatalf("pre-restart event not found after restart: %d err=%v", len(got), err)
	}
	// A smaller budget on reopen is enforced immediately.
	_ = s2.Close()
	s3, err := New(Options{Path: path, MaxBytes: budget / 4, MinFreeBytes: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if st := s3.Stats(); st.Bytes > budget/4+s3.segBytes {
		t.Fatalf("reopen with a smaller budget left %d bytes (budget %d)", st.Bytes, budget/4)
	}
}

// With the filesystem below the free-space floor the store deletes its own
// segments and then refuses to write. It never adds to a nearly full disk.
func TestArchiveRefusesToWriteBelowFreeSpaceFloor(t *testing.T) {
	// An impossible floor (more than any disk has free) simulates a full disk.
	s := tmpStore(t, Options{MaxBytes: 1 << 20, MinFreeBytes: 1 << 60})
	at := time.Now().UTC()
	err := s.writeBatch([]*model.Event{realisticEvent(1, at)})
	if err == nil {
		t.Fatal("wrote to a filesystem below the free-space floor")
	}
	if n := dirBytes(t, s.dir); n != 0 {
		t.Fatalf("archive holds %d bytes on a 'full' disk", n)
	}
	s.Submit(realisticEvent(2, at))
	_ = s.flushOnce()
	st := s.Stats()
	if st.Written != 0 || st.Dropped == 0 || st.DiskLowRefused == 0 {
		t.Fatalf("stats on a full disk: %+v", st)
	}
	// With existing data, the store frees ITS OWN space first.
	ok := tmpStore(t, Options{MaxBytes: 1 << 20, MinFreeBytes: -1})
	seedSegments(t, ok, at.Add(-3*time.Hour), at.Add(-2*time.Hour), at.Add(-time.Hour))
	ok.minFree = 1 << 60
	if err := ok.writeBatch([]*model.Event{realisticEvent(3, at)}); err == nil {
		t.Fatal("wrote below the floor")
	}
	if n := dirBytes(t, ok.dir); n != 0 || segmentCount(ok) != 0 {
		t.Fatalf("store kept %d bytes / %d segments while the disk was below the floor", n, segmentCount(ok))
	}
}

// A crash can leave a half-written last batch. Everything before it stays readable.
func TestArchiveToleratesTruncatedTail(t *testing.T) {
	s := tmpStore(t, Options{MaxBytes: 4 << 20, MinFreeBytes: -1})
	at := time.Now().Add(-time.Minute).UTC()
	for b := 0; b < 3; b++ {
		batch := make([]*model.Event, 50)
		for i := range batch {
			batch[i] = realisticEvent(b*50+i, at.Add(time.Duration(b*50+i)*time.Millisecond))
		}
		if err := s.writeBatch(batch); err != nil {
			t.Fatal(err)
		}
	}
	s.segMu.Lock()
	name := filepath.Join(s.dir, s.segs[len(s.segs)-1].name)
	s.segMu.Unlock()
	info, _ := os.Stat(name)
	if err := os.Truncate(name, info.Size()-40); err != nil { // cut into the last gzip member
		t.Fatal(err)
	}
	got, err := s.Query(EventFilter{SinceUnixNS: at.Add(-time.Hour).UnixNano(), UntilUnixNS: at.Add(time.Hour).UnixNano(), Severity: -1, Limit: 1000})
	if err != nil {
		t.Fatalf("query failed on a truncated segment: %v", err)
	}
	if len(got) < 100 || len(got) >= 150 {
		t.Fatalf("recovered %d events, want the 100 of the two intact batches (and at most part of the third)", len(got))
	}
}

// The old SQLite database next to the archive is reported and never touched.
func TestLegacyDatabaseIsReportedNotTouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cold.db")
	legacy := []byte(strings.Repeat("old sqlite bytes ", 1000))
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Path: path, MinFreeBytes: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.writeBatch([]*model.Event{realisticEvent(1, time.Now())}); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.LegacyDBBytes != int64(len(legacy)) || st.Path != strings.TrimSuffix(path, ".db") {
		t.Fatalf("stats: %+v", st)
	}
	if now, _ := os.ReadFile(path); string(now) != string(legacy) {
		t.Fatal("the legacy database file was modified")
	}
}
