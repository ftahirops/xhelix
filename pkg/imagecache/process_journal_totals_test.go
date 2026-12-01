package imagecache

import (
	"fmt"
	"strings"
	"testing"
)

// fullJournalTotals is the authoritative full-table aggregate the journal used
// to run on every exec/exit.
func fullJournalTotals(t *testing.T, c *Cache) (int, int) {
	t.Helper()
	var rows, bytes int
	err := c.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(length(boot_id)+length(start_ns)+length(cgroup_id)+length(exec_ns)+length(path)+length(sha256)+length(checksum)+160),0) FROM process_journal`).Scan(&rows, &bytes)
	if err != nil {
		t.Fatal(err)
	}
	return rows, bytes
}

// TestProcessJournalIncrementalTotalsMatchFullAggregate churns inserts,
// same-exec replacements, history pruning past maxProcessExecutions, and exits
// across many identities and checks, after every operation, that the
// incrementally maintained totals equal the full-table aggregate.
func TestProcessJournalIncrementalTotalsMatchFullAggregate(t *testing.T) {
	c, err := openForBoot(t.TempDir()+"/images.db", "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	check := func(step string) {
		t.Helper()
		rows, bytes := fullJournalTotals(t, c)
		if c.processBudgetRows != rows || c.processBudgetBytes != bytes {
			t.Fatalf("%s: incremental totals rows=%d bytes=%d, full aggregate rows=%d bytes=%d", step, c.processBudgetRows, c.processBudgetBytes, rows, bytes)
		}
	}
	ids := make([]ProcessIdentity, 12)
	for i := range ids {
		ids[i] = ProcessIdentity{BootID: "boot-a", PID: uint32(100 + i), StartBootNS: uint64(1000 + i), CGroupID: uint64(i%3 + 1)}
	}
	for round := 0; round < maxProcessExecutions+3; round++ {
		for i, id := range ids {
			path := fmt.Sprintf("/usr/bin/%s-%d", strings.Repeat("p", i+1), round)
			if err := c.BindProcessExecutable(id, id.StartBootNS+uint64(round+1)*10, journalImage(path, string(rune('a'+i%6)))); err != nil {
				t.Fatalf("bind round %d id %d: %v", round, i, err)
			}
			check(fmt.Sprintf("bind round %d id %d", round, i))
		}
	}
	// Re-bind the same exec generation with a different image (REPLACE).
	if err := c.BindProcessExecutable(ids[0], ids[0].StartBootNS+10, journalImage("/usr/bin/replaced-with-a-much-longer-path-name", "f")); err != nil {
		t.Fatal(err)
	}
	check("replace same exec")
	for i, id := range ids {
		if err := c.ForgetProcessExecutable(id); err != nil {
			t.Fatal(err)
		}
		check(fmt.Sprintf("forget %d", i))
	}
	// Forgetting an identity that has no rows must be a no-op for the totals.
	if err := c.ForgetProcessExecutable(ids[0]); err != nil {
		t.Fatal(err)
	}
	check("forget absent")
	if c.processBudgetRows != 0 || c.processBudgetBytes != 0 {
		t.Fatalf("totals after all exits = %d/%d, want 0/0", c.processBudgetRows, c.processBudgetBytes)
	}
}

// TestProcessJournalIncrementalTotalsSurviveReopen proves a restart reloads the
// exact totals the incremental path would have produced.
func TestProcessJournalIncrementalTotalsSurviveReopen(t *testing.T) {
	path := t.TempDir() + "/images.db"
	c, err := openForBoot(path, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		id := ProcessIdentity{BootID: "boot-a", PID: uint32(10 + i), StartBootNS: uint64(500 + i), CGroupID: 9}
		if err := c.BindProcessExecutable(id, id.StartBootNS+5, journalImage(fmt.Sprintf("/bin/x%d", i), "c")); err != nil {
			t.Fatal(err)
		}
	}
	wantRows, wantBytes := c.processBudgetRows, c.processBudgetBytes
	_ = c.Close()
	c, err = openForBoot(path, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.processBudgetRows != wantRows || c.processBudgetBytes != wantBytes {
		t.Fatalf("reopened totals %d/%d, want %d/%d", c.processBudgetRows, c.processBudgetBytes, wantRows, wantBytes)
	}
	extra := ProcessIdentity{BootID: "boot-a", PID: 99, StartBootNS: 900, CGroupID: 9}
	if err := c.BindProcessExecutable(extra, 905, journalImage("/bin/after-reopen", "d")); err != nil {
		t.Fatal(err)
	}
	rows, bytes := fullJournalTotals(t, c)
	if c.processBudgetRows != rows || c.processBudgetBytes != bytes {
		t.Fatalf("after reopen+bind totals %d/%d != full %d/%d", c.processBudgetRows, c.processBudgetBytes, rows, bytes)
	}
}
