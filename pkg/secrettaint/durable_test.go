package secrettaint

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPersistentStoreRestoresOnlyExactObservedGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	generation := ProcessGeneration{BootID: boot, PID: 8123, StartBootNS: nowBoot - 10, PIDNamespaceID: 9, CGroupID: 44}
	first, err := openPersistentStore(path, 24*time.Hour, 8, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	if !first.ObserveTouchForGeneration(Touch{LineageID: 91, SecretClass: SecretCloudCreds, At: time.Now()}, generation) {
		t.Fatal("generation-scoped touch was not committed")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	afterRestart, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := openPersistentStore(path, 24*time.Hour, 8, boot, afterRestart)
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.StateForGeneration(generation, true, 7001); got != TaintSecretTouched {
		t.Fatalf("exact generation restored state %s, want secret_touched", got)
	}
	if got := restarted.ClassesForGeneration(generation, true, 7001); len(got) != 1 || got[0] != SecretCloudCreds {
		t.Fatalf("exact generation restored classes %v", got)
	}
	// First use binds the current run's lineage key so later promotions persist.
	restarted.PromoteOutboundRestricted(7001, time.Now(), "test promotion")
	if got := restarted.StateForGeneration(generation, true, 7001); got != TaintOutboundRestricted {
		t.Fatalf("promotion did not apply to restored generation: %s", got)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
	thirdBoundary, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	restartedAgain, err := openPersistentStore(path, 24*time.Hour, 8, boot, thirdBoundary)
	if err != nil {
		t.Fatal(err)
	}
	defer restartedAgain.Close()
	if got := restartedAgain.StateForGeneration(generation, true, 7002); got != TaintOutboundRestricted {
		t.Fatalf("incident restriction after second restart = %s, want outbound_restricted", got)
	}

	reusedPID := generation
	reusedPID.StartBootNS++
	if got := restartedAgain.StateForGeneration(reusedPID, true, 7001); got != TaintTrackingOverflow {
		t.Fatalf("unmatched pre-start generation state %s, want tracking_overflow", got)
	}
	if got := restartedAgain.StateForGeneration(ProcessGeneration{}, false, 7001); got != TaintTrackingOverflow {
		t.Fatalf("missing process generation state %s, want tracking_overflow", got)
	}

	newGeneration := generation
	newGeneration.StartBootNS = thirdBoundary + 1
	if got := restartedAgain.StateForGeneration(newGeneration, true, 0); got != TaintClean {
		t.Fatalf("unseen post-start generation state %s, want clean", got)
	}
	before := restartedAgain.Stats().TrackedGenerations
	foreignBoot := generation
	foreignBoot.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	if got := restartedAgain.StateForGeneration(foreignBoot, true, 0); got != TaintTrackingOverflow {
		t.Fatalf("foreign-boot generation state %s, want tracking_overflow", got)
	}
	if after := restartedAgain.Stats().TrackedGenerations; after != before {
		t.Fatalf("foreign-boot identity was journaled: generations before=%d after=%d", before, after)
	}
}

func TestPersistentStoreRejectsCorruptGenerationJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openPersistentStore(path, time.Hour, 4, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	g := ProcessGeneration{BootID: boot, PID: 91, StartBootNS: nowBoot - 20, CGroupID: 8}
	if !s.ObserveTouchForGeneration(Touch{LineageID: 5, SecretClass: SecretMetadata}, g) {
		t.Fatal("setup touch failed")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE secret_taint_generation SET checksum=?`, "bad"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	if _, err := openPersistentStore(path, time.Hour, 4, boot, nowBoot+1); err == nil {
		t.Fatal("corrupt taint journal was accepted")
	}
}

func TestPersistentStoreSharedLineageSurvivesSiblingExitAndPromotion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openPersistentStore(path, 24*time.Hour, 8, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	parent := ProcessGeneration{BootID: boot, PID: 10, StartBootNS: nowBoot - 20, CGroupID: 7}
	child := ProcessGeneration{BootID: boot, PID: 11, StartBootNS: nowBoot + 1, CGroupID: 7}
	if !s.ObserveTouchForGeneration(Touch{LineageID: 42, SecretClass: SecretSecretFile}, parent) {
		t.Fatal("parent secret touch not committed")
	}
	if got := s.StateForGeneration(child, true, 42); got != TaintSecretTouched {
		t.Fatalf("child did not inherit shared-lineage taint: %s", got)
	}
	if !s.ForgetGeneration(parent) {
		t.Fatal("parent generation was not removed")
	}
	if got := s.StateForGeneration(child, true, 42); got != TaintSecretTouched {
		t.Fatalf("parent exit removed sibling taint: %s", got)
	}
	s.PromoteOutboundRestricted(42, time.Now(), "shared-lineage test")
	if got := s.StateForGeneration(child, true, 42); got != TaintOutboundRestricted {
		t.Fatalf("shared-lineage promotion did not reach child: %s", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	boundary, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := openPersistentStore(path, 24*time.Hour, 8, boot, boundary)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if got := restarted.StateForGeneration(child, true, 4200); got != TaintOutboundRestricted {
		t.Fatalf("sibling promotion did not survive restart: %s", got)
	}
}

func TestPersistentStoreTTLBecomesStickyUncertaintyUntilGenerationExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openPersistentStore(path, time.Nanosecond, 8, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	g := ProcessGeneration{BootID: boot, PID: 81, StartBootNS: nowBoot + 1, CGroupID: 18}
	if !s.ObserveTouchForGeneration(Touch{LineageID: 9, SecretClass: SecretMetadata}, g) {
		t.Fatal("post-start generation touch failed")
	}
	s.mu.Lock()
	e := s.generations[g]
	e.lastSeen = nowBoot - 5
	if err := s.durable.put(g, e); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	s.Sweep(time.Now())
	if got := s.StateForGeneration(g, true, 9); got != TaintTrackingOverflow {
		t.Fatalf("expired live generation state %s, want tracking_overflow", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	boundary, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := openPersistentStore(path, time.Nanosecond, 8, boot, boundary)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if got := restarted.StateForGeneration(g, true, 90); got != TaintTrackingOverflow {
		t.Fatalf("TTL uncertainty did not survive restart: %s", got)
	}
	if !restarted.ForgetGeneration(g) {
		t.Fatal("confirmed generation exit did not clear tombstone")
	}
}

func TestPersistentStoreGenerationAssociationCapacityFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openPersistentStore(path, 24*time.Hour, 8, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.maxGenerationAssociations = 1
	first := ProcessGeneration{BootID: boot, PID: 21, StartBootNS: nowBoot + 1, CGroupID: 4}
	second := ProcessGeneration{BootID: boot, PID: 22, StartBootNS: nowBoot + 2, CGroupID: 4}
	if !s.ObserveTouchForGeneration(Touch{LineageID: 70, SecretClass: SecretMetadata}, first) {
		t.Fatal("first generation touch failed")
	}
	if got := s.StateForGeneration(second, true, 70); got != TaintTrackingOverflow {
		t.Fatalf("association capacity returned %s, want tracking_overflow", got)
	}
	health := s.Stats()
	if !health.OverflowActive || health.GenerationAssociations != 1 || health.MaxGenerationAssociations != 1 {
		t.Fatalf("association overflow not surfaced in health: %+v", health)
	}
}

func TestPersistentStoreCgroupMoveForSameProcessIsUncertain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openPersistentStore(path, 24*time.Hour, 8, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	original := ProcessGeneration{BootID: boot, PID: 31, StartBootNS: nowBoot - 10, PIDNamespaceID: 4, CGroupID: 81}
	if !s.ObserveTouchForGeneration(Touch{LineageID: 91, SecretClass: SecretCloudCreds}, original) {
		t.Fatal("original generation touch failed")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	boundary, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := openPersistentStore(path, 24*time.Hour, 8, boot, boundary)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	live := ProcessGeneration{BootID: boot, PID: 32, StartBootNS: boundary + 1, CGroupID: 91}
	if !restarted.ObserveTouchForGeneration(Touch{LineageID: 93, SecretClass: SecretCloudCreds}, live) {
		t.Fatal("post-start process touch failed")
	}
	liveMoved := live
	liveMoved.CGroupID = 92
	if got := restarted.StateForGeneration(liveMoved, true, 94); got != TaintTrackingOverflow {
		t.Fatalf("post-start cgroup move returned %s, want tracking_overflow", got)
	}
	if !restarted.ForgetGeneration(liveMoved) {
		t.Fatal("post-start process exit did not clear its cgroup bindings")
	}
	moved := original
	moved.CGroupID = 82
	if got := restarted.StateForGeneration(moved, true, 92); got != TaintTrackingOverflow {
		t.Fatalf("same process generation with changed cgroup returned %s, want tracking_overflow", got)
	}
	if health := restarted.Stats(); !health.OverflowActive {
		t.Fatalf("cgroup identity mismatch did not degrade tracking health: %+v", health)
	}
	if !restarted.ForgetGeneration(moved) {
		t.Fatal("exact process exit did not clear every cgroup binding")
	}
	if stats := restarted.Stats(); stats.TrackedGenerations != 0 {
		t.Fatalf("process exit left stale cgroup generation records: %+v", stats)
	}
}

func TestPersistentStoreEnforcesJournalCustodyAndBounds(t *testing.T) {
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	unsafe := filepath.Join(dir, "unsafe.sqlite")
	if err := os.WriteFile(unsafe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openPersistentStore(unsafe, time.Hour, 4, boot, nowBoot); err == nil {
		t.Fatal("world-readable taint journal accepted")
	}
	if _, err := openPersistentStore(filepath.Join(dir, "bounded.sqlite"), time.Hour, 1, boot, nowBoot); err != nil {
		t.Fatal(err)
	}
}

// Every journal write is an fsync on the pipeline's single dispatch goroutine.
// Re-reading the state of an already-tracked generation must not re-journal it
// on each event (it did, one fsync per event, and starved the sensor consumer).
func TestStateForGenerationDoesNotJournalPerEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-taint.sqlite")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	nowBoot, err := secretBootNS()
	if err != nil {
		t.Fatal(err)
	}
	st, err := openPersistentStore(path, 24*time.Hour, 64, boot, nowBoot)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ms := st

	touched := ProcessGeneration{BootID: boot, PID: 4001, StartBootNS: nowBoot + 1, PIDNamespaceID: 9, CGroupID: 44}
	if !st.ObserveTouchForGeneration(Touch{LineageID: 91, SecretClass: SecretCloudCreds, At: time.Now()}, touched) {
		t.Fatal("touch not committed")
	}
	// A process that pre-dates the daemon: first sight journals one unmatched
	// (tracking_overflow) record, later events must not.
	preexisting := ProcessGeneration{BootID: boot, PID: 4002, StartBootNS: nowBoot - 5, PIDNamespaceID: 9, CGroupID: 45}

	st.StateForGeneration(touched, true, 91)
	st.StateForGeneration(preexisting, true, 92)
	base := ms.durable.puts.Load()
	for i := 0; i < 5000; i++ {
		if got := st.StateForGeneration(touched, true, 91); got != TaintSecretTouched {
			t.Fatalf("touched state %s", got)
		}
		if got := st.StateForGeneration(preexisting, true, 92); got != TaintTrackingOverflow {
			t.Fatalf("preexisting state %s", got)
		}
	}
	if extra := ms.durable.puts.Load() - base; extra > 2 {
		t.Fatalf("10000 unchanged state reads caused %d journal writes, want <= 2 (liveness throttle)", extra)
	}

	// A real state change must still be journaled immediately.
	before := ms.durable.puts.Load()
	st.PromoteOutboundRestricted(91, time.Now(), "test promotion")
	if got := st.StateForGeneration(touched, true, 91); got != TaintOutboundRestricted {
		t.Fatalf("promotion not applied: %s", got)
	}
	if ms.durable.puts.Load() == before {
		t.Fatal("promotion was not journaled")
	}
}
