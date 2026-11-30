package imagecache

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/budget"
)

func journalImage(path, ch string) *Image {
	return &Image{Path: path, Size: int64(len(path)), SHA256: strings.Repeat(ch, 64), Verified: true}
}

func TestProcessJournalRestoresOnlyCurrentBootAndExecGenerations(t *testing.T) {
	path := t.TempDir() + "/images.db"
	id := ProcessIdentity{BootID: "boot-a", PID: 42, StartBootNS: 100, CGroupID: 7}
	c, err := openForBoot(path, id.BootID)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.BindProcessExecutable(id, 200, journalImage("/bin/first", "a")); err != nil {
		t.Fatal(err)
	}
	if err := c.BindProcessExecutable(id, 400, journalImage("/bin/second", "b")); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	c, err = openForBoot(path, id.BootID)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, ok := c.ProcessExecutableAt(id, 300)
	if !ok || got.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("restored pre-exec binding = %+v, found=%v", got, ok)
	}
	got, ok = c.ProcessExecutableAt(id, 500)
	if !ok || got.SHA256 != strings.Repeat("b", 64) {
		t.Fatalf("restored post-exec binding = %+v, found=%v", got, ok)
	}
	reused := id
	reused.StartBootNS = 101
	if _, ok := c.ProcessExecutableAt(reused, 500); ok {
		t.Fatal("PID reuse inherited prior binding")
	}

	other, err := openForBoot(path, "boot-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := other.ProcessExecutableAt(id, 500); ok {
		t.Fatal("prior-boot binding restored")
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	c2, err := openForBoot(path, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, ok := c2.ProcessExecutableAt(id, 500); ok {
		t.Fatal("cross-boot prune did not persist")
	}
}

func TestProcessJournalRejectsCorruptAndUnsupportedState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Cache) error
	}{
		{name: "checksum", mutate: func(c *Cache) error {
			_, err := c.db.Exec(`UPDATE process_journal SET sha256=?`, strings.Repeat("c", 64))
			return err
		}},
		{name: "version", mutate: func(c *Cache) error { _, err := c.db.Exec(`UPDATE process_journal_meta SET version=999`); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := t.TempDir() + "/images.db"
			c, err := openForBoot(path, "boot-a")
			if err != nil {
				t.Fatal(err)
			}
			id := ProcessIdentity{BootID: "boot-a", PID: 9, StartBootNS: 10, CGroupID: 11}
			if err := c.BindProcessExecutable(id, 20, journalImage("/bin/app", "d")); err != nil {
				t.Fatal(err)
			}
			if err := tc.mutate(c); err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			if reopened, err := openForBoot(path, "boot-a"); err == nil {
				_ = reopened.Close()
				t.Fatal("corrupt journal opened successfully")
			}
		})
	}
}

func TestProcessJournalWriteFailureDoesNotAdmitMemoryBinding(t *testing.T) {
	path := t.TempDir() + "/images.db"
	c, err := openForBoot(path, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	id := ProcessIdentity{BootID: "boot-a", PID: 19, StartBootNS: 20, CGroupID: 21}
	if err := c.BindProcessExecutable(id, 25, journalImage("/bin/old", "a")); err != nil {
		t.Fatal(err)
	}
	if err := c.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.BindProcessExecutable(id, 30, journalImage("/bin/app", "e")); err == nil {
		t.Fatal("binding succeeded after durable store was closed")
	}
	if _, ok := c.ProcessExecutableAt(id, 30); ok {
		t.Fatal("failed durable write became an in-memory attribution")
	}
	if _, ok := c.ProcessExecutableAt(id, 25); ok {
		t.Fatal("journal write failure did not fail closed for prior bindings")
	}
}

func TestProcessJournalCapacityRejectsWithoutPartialAdmission(t *testing.T) {
	c, err := openForBoot(t.TempDir()+"/images.db", "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.processJournalMaxRows = 1
	id := ProcessIdentity{BootID: "boot-a", PID: 1, StartBootNS: 2, CGroupID: 3}
	if err := c.BindProcessExecutable(id, 4, journalImage("/bin/one", "a")); err != nil {
		t.Fatal(err)
	}
	id2 := id
	id2.PID = 2
	if err := c.BindProcessExecutable(id2, 5, journalImage("/bin/two", "b")); err == nil {
		t.Fatal("capacity overflow accepted")
	}
	if _, ok := c.ProcessExecutableAt(id2, 5); ok {
		t.Fatal("capacity failure admitted in-memory identity")
	}
	if _, ok := c.ProcessExecutableAt(id, 4); !ok {
		t.Fatal("capacity failure discarded prior valid binding")
	}
}

func TestProcessJournalChargesSharedInventoryAndReleasesOnExit(t *testing.T) {
	inv := budget.NewInventory(8)
	path := filepath.Join(t.TempDir(), "images.db")
	id := ProcessIdentity{BootID: "boot-budget", PID: 52, StartBootNS: 100, CGroupID: 9}
	c, err := openForBootWithInventory(path, id.BootID, inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.BindProcessExecutable(id, 200, journalImage("/usr/bin/xhelix-worker", "b")); err != nil {
		t.Fatal(err)
	}
	rows := inventoryByName(inv.Snapshot())
	if rows[processJournalRowsResource].Used != 1 || rows[processJournalBytesResource].Used == 0 || rows[budget.EngineEstimatedBytesResource].Used == 0 {
		t.Fatalf("process journal was not charged to component and shared budgets: %+v", rows)
	}
	if err := c.ForgetProcessExecutable(id); err != nil {
		t.Fatal(err)
	}
	rows = inventoryByName(inv.Snapshot())
	if rows[processJournalRowsResource].Used != 0 || rows[processJournalBytesResource].Used != 0 || rows[budget.EngineEstimatedBytesResource].Used != 0 {
		t.Fatalf("process exit did not release durable budget reservation: %+v", rows)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessJournalSharedBudgetRejectsBeforeDurableAdmission(t *testing.T) {
	inv := budget.NewInventory(8)
	if err := inv.Register(budget.EngineEstimatedBytesResource, budget.EngineEstimatedBytesUnit, budget.DefaultEngineEstimatedBytes); err != nil {
		t.Fatal(err)
	}
	reserved := uint64(budget.DefaultEngineEstimatedBytes - 1)
	if err := inv.Acquire(map[string]uint64{budget.EngineEstimatedBytesResource: reserved}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "images.db")
	id := ProcessIdentity{BootID: "boot-budget", PID: 53, StartBootNS: 100, CGroupID: 9}
	c, err := openForBootWithInventory(path, id.BootID, inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.BindProcessExecutable(id, 200, journalImage("/usr/bin/xhelix-worker", "c")); err == nil {
		t.Fatal("shared estimated-state exhaustion admitted process identity")
	}
	if _, ok := c.ProcessExecutableAt(id, 250); ok {
		t.Fatal("failed shared-budget admission became attributable")
	}
	rows := inventoryByName(inv.Snapshot())
	if rows[budget.EngineEstimatedBytesResource].Used != reserved || rows[processJournalRowsResource].Used != 0 {
		t.Fatalf("failed admission changed reservations: %+v", rows)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	check, err := openForBoot(path, id.BootID)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	if _, ok := check.ProcessExecutableAt(id, 250); ok {
		t.Fatal("failed shared-budget admission was persisted despite rejection")
	}
}

func inventoryByName(rows []budget.ResourceSnapshot) map[string]budget.ResourceSnapshot {
	out := make(map[string]budget.ResourceSnapshot, len(rows))
	for _, row := range rows {
		out[row.Name] = row
	}
	return out
}

func TestProcessJournalByteCapRejectsWithoutPartialAdmission(t *testing.T) {
	c, err := openForBoot(t.TempDir()+"/images.db", "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.processJournalMaxBytes = 1
	id := ProcessIdentity{BootID: "boot-a", PID: 1, StartBootNS: 2, CGroupID: 3}
	if err := c.BindProcessExecutable(id, 4, journalImage("/bin/app", "a")); err == nil {
		t.Fatal("byte capacity overflow accepted")
	}
	if _, ok := c.ProcessExecutableAt(id, 4); ok {
		t.Fatal("byte capacity failure admitted binding")
	}
}

func TestProcessJournalRejectsUntrustedDatabasePaths(t *testing.T) {
	root := t.TempDir()
	target := root + "/target.db"
	if err := os.WriteFile(target, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := root + "/link.db"
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if c, err := openForBoot(link, "boot-a"); err == nil {
		_ = c.Close()
		t.Fatal("symlink database accepted")
	}
	writable := root + "/writable"
	if err := os.Mkdir(writable, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	if c, err := openForBoot(writable+"/images.db", "boot-a"); err == nil {
		_ = c.Close()
		t.Fatal("untrusted writable parent accepted")
	}
}

func TestProcessJournalExitDeletionSurvivesRestartAndFailurePoisonsCache(t *testing.T) {
	path := t.TempDir() + "/images.db"
	c, err := openForBoot(path, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	id := ProcessIdentity{BootID: "boot-a", PID: 7, StartBootNS: 8, CGroupID: 9}
	if err := c.BindProcessExecutable(id, 10, journalImage("/bin/app", "a")); err != nil {
		t.Fatal(err)
	}
	if err := c.ForgetProcessExecutable(id); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err = openForBoot(path, "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.ProcessExecutableAt(id, 10); ok {
		t.Fatal("exited process binding restored")
	}
	if err := c.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.ForgetProcessExecutable(id); err == nil {
		t.Fatal("failed durable exit deletion was ignored")
	}
	if _, ok := c.ProcessExecutableAt(id, 10); ok {
		t.Fatal("journal failure left attribution enabled")
	}
	if err := c.BindProcessExecutable(id, 11, journalImage("/bin/app", "b")); err == nil {
		t.Fatal("bind accepted after journal failure")
	}
}

func TestProcessJournalRejectsForeignBootBinding(t *testing.T) {
	c, err := openForBoot(t.TempDir()+"/images.db", "boot-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id := ProcessIdentity{BootID: "boot-b", PID: 1, StartBootNS: 2, CGroupID: 3}
	if err := c.BindProcessExecutable(id, 4, journalImage("/bin/app", "f")); err == nil {
		t.Fatal("foreign-boot identity accepted")
	}
}
