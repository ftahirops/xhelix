package contractarm

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDropInDir_JailsUnitTraversal proves a malicious unit name cannot
// escape the systemd dir.
func TestDropInDir_JailsUnitTraversal(t *testing.T) {
	a := &Armorer{SystemdDir: "/etc/systemd/system"}
	got := a.dropInDir("../../etc/cron.d/root")
	if !strings.HasPrefix(got, "/etc/systemd/system/") {
		t.Errorf("unit traversal escaped jail: %q", got)
	}
	if strings.Contains(got, "cron.d") && !strings.Contains(got, "system/") {
		t.Errorf("traversal not contained: %q", got)
	}
	// Base component only.
	if filepath.Dir(got) != "/etc/systemd/system" {
		t.Errorf("drop-in dir not under systemd dir: %q", got)
	}
}

// TestRestart_PassesDoubleDashAndSafeUnit verifies the flag-injection
// guard: "--" precedes the unit and the unit is base-sanitized.
func TestRestart_PassesDoubleDashAndSafeUnit(t *testing.T) {
	var calls [][]string
	a := &Armorer{Runner: func(args ...string) error {
		calls = append(calls, args)
		return nil
	}}
	if err := a.Restart([]string{"../../-q", "nginx.service"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		if len(c) != 3 || c[0] != "try-restart" || c[1] != "--" {
			t.Errorf("expected [try-restart -- <unit>], got %v", c)
		}
		if strings.ContainsAny(c[2], "/") || strings.HasPrefix(c[2], "-") {
			t.Errorf("unit not sanitized: %q", c[2])
		}
	}
}

// TestArm_RollsBackOnPartialFailure proves a mid-loop write failure
// removes the drop-ins already written this call.
func TestArm_RollsBackOnPartialFailure(t *testing.T) {
	dir := t.TempDir()
	var reloads int
	a := &Armorer{
		SystemdDir: dir, ApparmorDir: t.TempDir(), Apparmor: false,
		Runner: func(args ...string) error { reloads++; return nil },
		Now:    func() time.Time { return time.Unix(1700000000, 0) },
	}
	// Second unit's name forces a write failure: make its drop-in dir a
	// FILE so MkdirAll fails.
	badDir := filepath.Join(dir, "bad.service.d")
	if err := os.WriteFile(badDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	specs := []ServiceSpec{
		{Unit: "good.service", SeccompDirective: "SystemCallFilter=~ptrace"},
		{Unit: "bad.service", SeccompDirective: "SystemCallFilter=~bpf"},
	}
	if _, err := a.Arm("app", "locked", specs); err == nil {
		t.Fatal("expected arm to fail on the bad unit")
	}
	// The good drop-in must have been rolled back.
	goodPath := filepath.Join(dir, "good.service.d", DropInName("app"))
	if _, err := os.Stat(goodPath); !os.IsNotExist(err) {
		t.Errorf("good drop-in should have been rolled back, still exists: %v", err)
	}
}

func TestArm_DaemonReloadFailureRestoresPriorDropIn(t *testing.T) {
	dir := t.TempDir()
	existingDir := filepath.Join(dir, "existing.service.d")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingPath := filepath.Join(existingDir, DropInName("app"))
	prior := []byte("# previously reviewed contract\n[Service]\nSystemCallFilter=~mount\n")
	if err := os.WriteFile(existingPath, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	var reloads int
	a := &Armorer{
		SystemdDir: dir, Apparmor: false, Now: fixedNow,
		Runner: func(args ...string) error {
			if len(args) > 0 && args[0] == "daemon-reload" {
				reloads++
				if reloads == 1 {
					return errors_New("injected reload failure")
				}
			}
			return nil
		},
	}
	_, err := a.Arm("app", "locked", []ServiceSpec{
		{Unit: "existing.service", SeccompDirective: "SystemCallFilter=~ptrace"},
		{Unit: "new.service", SeccompDirective: "SystemCallFilter=~bpf"},
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected reload failure with successful rollback, got %v", err)
	}
	got, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(prior) {
		t.Fatalf("previous reviewed drop-in was not restored: %q", got)
	}
	info, err := os.Stat(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("previous mode not restored: got %o, want 600", info.Mode().Perm())
	}
	newPath := filepath.Join(dir, "new.service.d", DropInName("app"))
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatalf("new policy remained after rollback: %v", err)
	}
	if reloads != 2 {
		t.Fatalf("expected failed apply reload and restore reload, got %d calls", reloads)
	}
}

func TestArm_RejectsSymlinkAtManagedDropInPath(t *testing.T) {
	dir := t.TempDir()
	unitDir := filepath.Join(dir, "nginx.service.d")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside.conf")
	prior := []byte("protected external content\n")
	if err := os.WriteFile(target, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(unitDir, DropInName("app"))
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	a := &Armorer{SystemdDir: dir, Apparmor: false, Now: fixedNow, Runner: func(...string) error { return nil }}
	if _, err := a.Arm("app", "locked", []ServiceSpec{{Unit: "nginx.service", SeccompDirective: "SystemCallFilter=~bpf"}}); err == nil {
		t.Fatal("symlink at managed drop-in path accepted")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(prior) {
		t.Fatalf("symlink target was modified: %q", got)
	}
}

func TestRecover_RestoresInterruptedArmTransaction(t *testing.T) {
	dir := t.TempDir()
	unitDir := filepath.Join(dir, "nginx.service.d")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	priorPath := filepath.Join(unitDir, DropInName("app"))
	prior := []byte("# approved before interrupted arm\n[Service]\nSystemCallFilter=~mount\n")
	if err := os.WriteFile(priorPath, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(dir, "worker.service.d", DropInName("app"))
	if err := os.MkdirAll(filepath.Dir(newPath), 0o755); err != nil {
		t.Fatal(err)
	}
	var reloads int
	a := &Armorer{SystemdDir: dir, Runner: func(args ...string) error {
		if len(args) == 1 && args[0] == "daemon-reload" {
			reloads++
		}
		return nil
	}}
	priorSnapshot, err := snapshotDropIn(priorPath)
	if err != nil {
		t.Fatal(err)
	}
	afterSnapshot := dropInSnapshot{}
	if err := a.writeRecoveryJournal(map[string]dropInSnapshot{priorPath: priorSnapshot, newPath: afterSnapshot}, []string{priorPath}, newPath); err != nil {
		t.Fatal(err)
	}
	// Simulate power loss after both replacements, before daemon-reload or
	// transaction commit. Recovery must restore prior state and delete new files.
	if err := os.WriteFile(priorPath, []byte("new partial policy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPath, []byte("new partial policy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(priorPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(prior) {
		t.Fatalf("prior contract not restored: %q", got)
	}
	info, err := os.Stat(priorPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("prior mode not restored: info=%v err=%v", info, err)
	}
	if _, err := os.Lstat(newPath); !os.IsNotExist(err) {
		t.Fatalf("new policy should have been removed, err=%v", err)
	}
	if reloads != 1 {
		t.Fatalf("recovery should re-sync systemd once, got %d reloads", reloads)
	}
	if _, err := os.Lstat(a.journalPath()); !os.IsNotExist(err) {
		t.Fatalf("recovery journal should be cleared after success, err=%v", err)
	}
}

func TestRecover_RejectsJournalTraversalAndKeepsJournal(t *testing.T) {
	dir := t.TempDir()
	a := &Armorer{SystemdDir: dir, Runner: func(...string) error { return nil }}
	raw := []byte(`{"version":1,"entries":[{"path":"../../etc/passwd","exists":false}]}`)
	if err := os.WriteFile(a.journalPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("unsafe path in recovery journal accepted")
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatalf("failed recovery must preserve journal for operator repair: %v", err)
	}
}

func TestRecover_RejectsNoncanonicalJournalWithoutMutatingTargets(t *testing.T) {
	dir := t.TempDir()
	a := &Armorer{SystemdDir: dir, Runner: func(...string) error { t.Fatal("invalid journal reached systemd"); return nil }}
	path := filepath.Join(dir, "nginx.service.d", DropInName("app"))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	prior := []byte("keep this policy\n")
	if err := os.WriteFile(path, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"version":1,"version":1,"entries":[{"path":"nginx.service.d/50-xhelix-app.conf","exists":false}]}`)
	if err := os.WriteFile(a.journalPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("duplicate-key journal accepted")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(prior) {
		t.Fatalf("invalid journal changed target: got=%q err=%v", got, err)
	}
}

func TestArmAndRecoverSerializeConcurrentTransactions(t *testing.T) {
	a := &Armorer{SystemdDir: t.TempDir(), Apparmor: false, Now: fixedNow, Runner: func(...string) error { return nil }}
	spec := []ServiceSpec{{Unit: "worker.service", SeccompDirective: "SystemCallFilter=~bpf"}}
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := a.Arm("app", "locked", spec)
			if err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if err := a.Recover(); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

// TestRestartAndVerify_RollsBackBrickedService proves auto-rollback fires
// when a service does not become active after arming.
func TestRestartAndVerify_RollsBackBrickedService(t *testing.T) {
	dir := t.TempDir()
	// Pre-arm: write a drop-in for the unit that will "fail" to start.
	unitDir := filepath.Join(dir, "broken.service.d")
	_ = os.MkdirAll(unitDir, 0o755)
	dropin := filepath.Join(unitDir, DropInName("app"))
	_ = os.WriteFile(dropin, []byte("[Service]\nSystemCallFilter=~bpf\n"), 0o644)

	var calls []string
	a := &Armorer{
		SystemdDir: dir, Apparmor: false, SettleDelay: 0, SettleTries: 1,
		Runner: func(args ...string) error {
			joined := args[0]
			for _, x := range args[1:] {
				joined += " " + x
			}
			calls = append(calls, joined)
			// is-active on broken.service → non-zero (inactive).
			if args[0] == "is-active" {
				return errors_New("inactive")
			}
			return nil
		},
	}
	rolled, err := a.RestartAndVerify("app", []string{"broken.service"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rolled) != 1 || rolled[0].Unit != "broken.service" {
		t.Fatalf("expected broken.service rolled back, got %v", rolled)
	}
	// Drop-in must be gone (reverted).
	if _, err := os.Stat(dropin); !os.IsNotExist(err) {
		t.Error("drop-in should be removed after auto-rollback")
	}
}

func errors_New(s string) error { return &simpleErr{s} }

type simpleErr struct{ s string }

func (e *simpleErr) Error() string { return e.s }
