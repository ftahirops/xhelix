package contractarm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/prevent/apparmor"
)

func TestAppArmorProfileLoadedReadbackMatchesExactKernelEntry(t *testing.T) {
	for _, tt := range []struct {
		name string
		body string
		want bool
	}{
		{name: "enforce", body: "other (enforce)\nxhelix.nginx (enforce)\n", want: true},
		{name: "complain", body: "xhelix.nginx (complain)\n", want: true},
		{name: "prefix is not exact", body: "xhelix.nginx-extra (enforce)\n", want: false},
		{name: "missing", body: "other (enforce)\n", want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := appArmorProfileLoadedIn(strings.NewReader(tt.body), "xhelix.nginx")
			if err != nil || got != tt.want {
				t.Fatalf("loaded=%v err=%v want=%v", got, err, tt.want)
			}
		})
	}
	if _, err := appArmorProfileLoadedIn(strings.NewReader("xhelix.nginx (enforce)\n"), "../nginx"); err == nil {
		t.Fatal("invalid profile selector was accepted")
	}
	if _, err := appArmorProfileLoadedIn(strings.NewReader(strings.Repeat("x", 4097)), "xhelix.nginx"); err == nil {
		t.Fatal("oversized profile-state line was accepted")
	}
}

func TestParseSystemdServiceActivationUsesInvocationIDAndMonotonicFallback(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
		want ServiceActivation
		fail bool
	}{
		{name: "invocation id", data: "ActiveState=active\nInvocationID=0123456789abcdef0123456789abcdef\nActiveEnterTimestampMonotonic=42\n", want: ServiceActivation{Active: true, Generation: "invocation:0123456789abcdef0123456789abcdef"}},
		{name: "monotonic fallback", data: "ActiveState=active\nInvocationID=00000000000000000000000000000000\nActiveEnterTimestampMonotonic=42000000\n", want: ServiceActivation{Active: true, Generation: "active-enter:42000000"}},
		{name: "inactive", data: "ActiveState=inactive\nInvocationID=0123456789abcdef0123456789abcdef\nActiveEnterTimestampMonotonic=42\n", want: ServiceActivation{}},
		{name: "active without generation", data: "ActiveState=active\n", fail: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSystemdServiceActivation("worker.service", []byte(tt.data))
			if (err != nil) != tt.fail || got != tt.want {
				t.Fatalf("activation=%+v err=%v want=%+v fail=%v", got, err, tt.want, tt.fail)
			}
		})
	}
}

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

func TestArm_AppArmorLoadFailureRestoresExactPriorArtifactAndMode(t *testing.T) {
	aaDir := t.TempDir()
	systemdDir := t.TempDir()
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	prior := []byte("profile xhelix.nginx { # reviewed prior policy\n}\n")
	if err := os.WriteFile(profilePath, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	var loads int
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir, Apparmor: true, Now: fixedNow,
		Runner: func(...string) error { return nil },
		AppArmorLoad: func(path string) error {
			loads++
			if loads == 1 {
				return errors_New("injected parser failure")
			}
			return nil
		},
		AppArmorUnload: func(string) error { return nil },
	}
	_, err := a.Arm("app", "locked", []ServiceSpec{{
		Unit: "nginx.service", AppArmor: &apparmor.Profile{Name: "xhelix.nginx", Body: "profile xhelix.nginx { # new\n}\n"},
	}})
	if err == nil || !strings.Contains(err.Error(), "AppArmor activation failed") {
		t.Fatalf("expected activation failure: %v", err)
	}
	got, err := os.ReadFile(profilePath)
	if err != nil || string(got) != string(prior) {
		t.Fatalf("prior AppArmor file not restored: got=%q err=%v", got, err)
	}
	info, err := os.Stat(profilePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("prior AppArmor mode not restored: info=%v err=%v", info, err)
	}
	if loads != 2 {
		t.Fatalf("expected failed new load plus prior reload, got %d loads", loads)
	}
	if _, err := os.Stat(filepath.Join(systemdDir, "nginx.service.d", DropInName("app"))); !os.IsNotExist(err) {
		t.Fatalf("drop-in remained after failed AppArmor transaction: %v", err)
	}
	if _, err := os.Lstat(a.journalPath()); !os.IsNotExist(err) {
		t.Fatalf("successful rollback should clear journal, err=%v", err)
	}
}

func TestRecover_RestoresInterruptedAppArmorArtifactAndMode(t *testing.T) {
	aaDir, systemdDir := t.TempDir(), t.TempDir()
	path := filepath.Join(aaDir, "xhelix.nginx")
	prior := []byte("prior profile\n")
	if err := os.WriteFile(path, prior, 0o640); err != nil {
		t.Fatal(err)
	}
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(...string) error { return nil },
		AppArmorLoad: func(gotPath string) error {
			got, err := os.ReadFile(gotPath)
			if err != nil || string(got) != string(prior) {
				return fmt.Errorf("loaded wrong restored profile: %q err=%v", got, err)
			}
			return nil
		},
	}
	snapshot, err := snapshotDropIn(path)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := a.makeRecoveryEntry("apparmor", path, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	entry.Applied = true
	if err := a.writeRecoveryJournalEntries([]recoveryEntry{entry}); err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(path, []byte("interrupted replacement"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || string(got) != string(prior) || info.Mode().Perm() != 0o640 {
		t.Fatalf("interrupted AppArmor artifact not restored exactly: bytes=%q info=%v read=%v stat=%v", got, info, err, statErr)
	}
}

func TestRecover_AppArmorRestoreFailureKeepsJournalAndBlocksRearm(t *testing.T) {
	aaDir, systemdDir := t.TempDir(), t.TempDir()
	path := filepath.Join(aaDir, "xhelix.nginx")
	if err := os.WriteFile(path, []byte("new profile"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner:         func(...string) error { return nil },
		AppArmorUnload: func(string) error { return errors_New("injected unload failure") },
		AppArmorLoaded: func(string) (bool, error) { return true, nil },
	}
	entry, err := a.makeRecoveryEntry("apparmor", path, dropInSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	entry.Applied = true
	if err := a.writeRecoveryJournalEntries([]recoveryEntry{entry}); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("failed AppArmor restore reported success")
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatalf("failed restore must retain journal: %v", err)
	}
	if _, err := a.Arm("app", "locked", []ServiceSpec{{Unit: "other.service", SeccompDirective: "SystemCallFilter=~bpf"}}); err == nil {
		t.Fatal("re-arm proceeded despite unresolved AppArmor recovery")
	}
	if _, err := os.Stat(filepath.Join(systemdDir, "other.service.d", DropInName("app"))); !os.IsNotExist(err) {
		t.Fatalf("re-arm mutated drop-in before recovery: %v", err)
	}
}

func TestRecover_AmbiguousMissingActivatedAppArmorFileFailsClosed(t *testing.T) {
	aaDir, systemdDir := t.TempDir(), t.TempDir()
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner:         func(...string) error { return nil },
		AppArmorLoaded: func(string) (bool, error) { return true, nil },
	}
	entry, err := a.makeRecoveryEntry("apparmor", filepath.Join(aaDir, "xhelix.nginx"), dropInSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	entry.Applied = true
	if err := a.writeRecoveryJournalEntries([]recoveryEntry{entry}); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("missing file after recorded activation was treated as safely absent")
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatalf("ambiguous recovery must preserve journal: %v", err)
	}
}

func TestRecover_RejectsUnsafeAppArmorJournalPathWithoutMutation(t *testing.T) {
	aaDir, systemdDir := t.TempDir(), t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	prior := []byte("must remain unchanged")
	if err := os.WriteFile(outside, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	a := &Armorer{SystemdDir: systemdDir, ApparmorDir: aaDir, Runner: func(...string) error {
		t.Fatal("unsafe journal reached systemd reload")
		return nil
	}}
	raw, err := json.Marshal(recoveryJournal{Version: 2, Entries: []recoveryEntry{{
		Root: "apparmor", Path: "../outside", Exists: false, Data: []byte{},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.journalPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("AppArmor traversal journal accepted")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != string(prior) {
		t.Fatalf("unsafe recovery changed outside file: %q err=%v", got, err)
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatalf("failed recovery must preserve journal: %v", err)
	}
}

func TestDisarm_AppArmorAndDropInReloadFailureRestoresBothArtifacts(t *testing.T) {
	aaDir, systemdDir := t.TempDir(), t.TempDir()
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	priorProfile := []byte("profile xhelix.nginx { # prior\n}\n")
	if err := os.WriteFile(profilePath, priorProfile, 0o600); err != nil {
		t.Fatal(err)
	}
	dropinPath := filepath.Join(systemdDir, "nginx.service.d", DropInName("app"))
	priorDropIn := []byte("[Service]\nAppArmorProfile=xhelix.nginx\n")
	if err := os.MkdirAll(filepath.Dir(dropinPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropinPath, priorDropIn, 0o640); err != nil {
		t.Fatal(err)
	}
	var reloads int
	profileLoaded := true
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir, Apparmor: true,
		Runner: func(args ...string) error {
			if len(args) == 1 && args[0] == "daemon-reload" {
				reloads++
				if reloads == 1 {
					return errors_New("injected reload failure")
				}
			}
			return nil
		},
		AppArmorUnload: func(string) error { profileLoaded = false; return nil },
		AppArmorLoaded: func(string) (bool, error) { return profileLoaded, nil },
		AppArmorLoad: func(path string) error {
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(priorProfile) {
				return fmt.Errorf("wrong restored profile: %q err=%v", got, err)
			}
			return nil
		},
	}
	_, err := a.Disarm("app", []ServiceSpec{{Unit: "nginx.service", AppArmor: &apparmor.Profile{Name: "xhelix.nginx"}}})
	if err == nil {
		t.Fatal("injected daemon-reload failure was ignored")
	}
	gotProfile, err := os.ReadFile(profilePath)
	if err != nil || string(gotProfile) != string(priorProfile) {
		t.Fatalf("AppArmor artifact not restored: %q err=%v", gotProfile, err)
	}
	gotDropIn, err := os.ReadFile(dropinPath)
	if err != nil || string(gotDropIn) != string(priorDropIn) {
		t.Fatalf("systemd artifact not restored: %q err=%v", gotDropIn, err)
	}
	if reloads != 2 {
		t.Fatalf("expected failed reload and recovery reload, got %d", reloads)
	}
}

func TestDisarmUnits_RecoversInterruptedDropInAndAppArmorRemoval(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropinPath := filepath.Join(systemdDir, "nginx.service.d", DropInName("gone"))
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	dropin := []byte("[Service]\nAppArmorProfile=xhelix.nginx\n")
	profile := []byte("prior AppArmor policy\n")
	if err := os.MkdirAll(filepath.Dir(dropinPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropinPath, dropin, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, profile, 0o600); err != nil {
		t.Fatal(err)
	}
	var loads, unloads, reloads int
	profileLoaded := true
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(args ...string) error {
			if len(args) == 1 && args[0] == "daemon-reload" {
				reloads++
			}
			return nil
		},
		AppArmorLoad: func(path string) error {
			loads++
			profileLoaded = true
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(profile) {
				return fmt.Errorf("recovery loaded wrong profile: %q err=%v", got, err)
			}
			return nil
		},
		AppArmorUnload: func(string) error { unloads++; profileLoaded = false; return nil },
		AppArmorLoaded: func(string) (bool, error) { return profileLoaded, nil },
	}
	dropSnapshot, _ := snapshotDropIn(dropinPath)
	aaSnapshot, _ := snapshotDropIn(profilePath)
	dropEntry, err := a.makeRecoveryEntry("systemd", dropinPath, dropSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	aaEntry, err := a.makeRecoveryEntry("apparmor", profilePath, aaSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeRecoveryJournalEntries([]recoveryEntry{dropEntry, aaEntry}); err != nil {
		t.Fatal(err)
	}
	if err := removeManagedFile(dropinPath); err != nil {
		t.Fatal(err)
	}
	if err := removeManagedFile(profilePath); err != nil {
		t.Fatal(err)
	}
	removed, err := a.DisarmUnits("gone", []string{"nginx.service"})
	if err != nil || removed != 1 {
		t.Fatalf("cleanup after interrupted removal failed: removed=%d err=%v", removed, err)
	}
	if loads != 1 || unloads != 1 || reloads != 2 {
		t.Fatalf("expected recovery then committed cleanup; loads=%d unloads=%d reloads=%d", loads, unloads, reloads)
	}
	for _, path := range []string{dropinPath, profilePath, a.journalPath()} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("orphan cleanup left %s: %v", path, err)
		}
	}
}

func TestRestartAndVerify_RestartFailureRetainsRecoveryIntentUntilRetry(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropinPath := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	if err := os.MkdirAll(filepath.Dir(dropinPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropinPath, []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, []byte("armed profile"), 0o644); err != nil {
		t.Fatal(err)
	}
	var unloads int
	profileLoaded := true
	activation := ServiceActivation{Active: true, Generation: "before-restart"}
	restartFails := true
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir, SettleDelay: 0, SettleTries: 1,
		Runner: func(args ...string) error {
			switch args[0] {
			case "is-active":
				return errors_New("inactive")
			case "restart":
				if restartFails {
					restartFails = false
					return errors_New("injected restart failure")
				}
				activation.Generation = "after-restart"
			default:
				return nil
			}
			return nil
		},
		AppArmorUnload:        func(string) error { unloads++; profileLoaded = false; return nil },
		AppArmorLoaded:        func(string) (bool, error) { return profileLoaded, nil },
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
	}
	_, err := a.RestartAndVerify("app", []string{"broken.service"})
	if err == nil || !strings.Contains(err.Error(), "restart broken.service") {
		t.Fatalf("restart failure was not returned: %v", err)
	}
	if unloads != 1 {
		t.Fatalf("associated AppArmor profile was not unloaded, calls=%d", unloads)
	}
	for _, path := range []string{dropinPath, profilePath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("policy rollback left %s: %v", path, err)
		}
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatalf("service recovery intent was not retained after restart failure: %v", err)
	}
	restarted := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(args ...string) error {
			if args[0] == "restart" {
				activation.Generation = "after-restart"
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
	}
	if err := restarted.Recover(); err != nil {
		t.Fatalf("retained service recovery intent did not complete on retry: %v", err)
	}
	if _, err := os.Stat(restarted.journalPath()); !os.IsNotExist(err) {
		t.Fatalf("verified recovery did not clear journal: %v", err)
	}
}

func TestRestartAndVerifyRecoveryDoesNotRepeatRestartAfterCheckpointFailure(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropIn := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Service]\nSystemCallFilter=~ptrace\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	activation := ServiceActivation{}
	restarts := 0
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(args ...string) error {
			switch args[0] {
			case "is-active":
				return errors_New("inactive")
			case "restart":
				restarts++
				activation = ServiceActivation{Active: true, Generation: fmt.Sprintf("activation-%d", restarts)}
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
	}
	a.checkpointServiceRecovery = func(intent serviceRecoveryIntent) error {
		if intent.Units[0].Recovered {
			return errors_New("injected crash before recovered checkpoint")
		}
		return a.writeServiceRecoveryIntent(intent)
	}
	if _, err := a.RestartAndVerify("app", []string{"broken.service"}); err == nil {
		t.Fatal("checkpoint failure after successful restart was not surfaced")
	}
	if restarts != 1 {
		t.Fatalf("first recovery restart count=%d want=1", restarts)
	}
	var persisted recoveryJournal
	raw, err := os.ReadFile(a.journalPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	unit := persisted.ServiceRecovery.Units[0]
	if !unit.RestartPrepared || unit.Recovered || unit.RestartWasActive || unit.RestartActivationGeneration != "" {
		t.Fatalf("unexpected durable pre-restart checkpoint after simulated crash: %+v", unit)
	}

	restarted := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(args ...string) error {
			if args[0] == "restart" {
				restarts++
				activation = ServiceActivation{Active: true, Generation: fmt.Sprintf("activation-%d", restarts)}
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
	}
	if err := restarted.Recover(); err != nil {
		t.Fatalf("recovery did not recognize the already-applied restart: %v", err)
	}
	if restarts != 1 {
		t.Fatalf("retry repeated a successfully applied restart: total restarts=%d", restarts)
	}
	if _, err := os.Stat(restarted.journalPath()); !os.IsNotExist(err) {
		t.Fatalf("successful restart reconciliation left journal: %v", err)
	}
}

func TestRecoverMigratesV3ServiceRecoveryIntents(t *testing.T) {
	for _, recovered := range []bool{false, true} {
		name := "unfinished"
		if recovered {
			name = "already recovered"
		}
		t.Run(name, func(t *testing.T) {
			systemdDir := t.TempDir()
			activation := ServiceActivation{}
			restarts := 0
			a := &Armorer{
				SystemdDir: systemdDir,
				Runner: func(args ...string) error {
					if args[0] == "restart" {
						restarts++
						activation = ServiceActivation{Active: true, Generation: "new-activation"}
					}
					return nil
				},
				ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
			}
			legacy := recoveryJournal{
				Version: 3, Phase: "restart-and-verify",
				ServiceRecovery: &serviceRecoveryIntent{App: "app", Units: []serviceRecoveryUnit{{Unit: "legacy.service", Recovered: recovered}}},
			}
			raw, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(a.journalPath(), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := a.Recover(); err != nil {
				t.Fatalf("legacy v3 recovery failed: %v", err)
			}
			wantRestarts := 1
			if recovered {
				wantRestarts = 0
			}
			if restarts != wantRestarts {
				t.Fatalf("restarts=%d want=%d", restarts, wantRestarts)
			}
			if _, err := os.Stat(a.journalPath()); !os.IsNotExist(err) {
				t.Fatalf("legacy recovery left journal: %v", err)
			}
		})
	}
}

func TestServiceRecoveryDoesNotAcceptChangedButInactiveActivation(t *testing.T) {
	systemdDir := t.TempDir()
	activation := ServiceActivation{}
	restarts := 0
	a := &Armorer{
		SystemdDir: systemdDir,
		Runner: func(args ...string) error {
			if args[0] == "restart" {
				restarts++
				activation = ServiceActivation{Active: true, Generation: "new-active-generation"}
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
	}
	intent := serviceRecoveryIntent{
		App: "app",
		Units: []serviceRecoveryUnit{{
			Unit: "worker.service", RestartPrepared: true, RestartWasActive: true,
			RestartActivationGeneration: "old-active-generation",
		}},
	}
	if err := a.writeServiceRecoveryIntent(intent); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err != nil {
		t.Fatalf("recovery failed after retrying inactive service: %v", err)
	}
	if restarts != 1 {
		t.Fatalf("inactive service was incorrectly accepted without restart, calls=%d", restarts)
	}
}

func TestServiceRecoverySkipsRepeatedAppArmorUnloadWhenKernelReportsAbsent(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropIn := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
	profile := filepath.Join(aaDir, "xhelix.nginx")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, []byte("profile body"), 0o644); err != nil {
		t.Fatal(err)
	}
	intent := serviceRecoveryIntent{App: "app", Units: []serviceRecoveryUnit{{Unit: "broken.service"}}, Profiles: []string{"xhelix.nginx"}}
	unloads := 0
	activation := ServiceActivation{}
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(args ...string) error {
			if args[0] == "restart" {
				activation = ServiceActivation{Active: true, Generation: "started"}
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
		AppArmorLoaded: func(name string) (bool, error) {
			if name != "xhelix.nginx" {
				t.Fatalf("unexpected AppArmor profile query: %s", name)
			}
			return false, nil // prior attempt unloaded it before interruption.
		},
		AppArmorUnload: func(string) error { unloads++; return errors_New("must not unload twice") },
	}
	if err := a.writeServiceRecoveryIntent(intent); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err != nil {
		t.Fatalf("recovery did not resume from kernel loaded-state evidence: %v", err)
	}
	if unloads != 0 {
		t.Fatalf("recovery repeated an already-completed AppArmor unload %d times", unloads)
	}
	for _, path := range []string{dropIn, profile, a.journalPath()} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("recovery left %s: %v", path, err)
		}
	}
}

func TestServiceRecoveryFailsClosedWhenProfileFileIsMissingButKernelStillHasProfile(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropIn := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var systemdCalls, unloads int
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(...string) error { systemdCalls++; return nil },
		AppArmorLoaded: func(name string) (bool, error) {
			if name != "xhelix.nginx" {
				t.Fatalf("unexpected AppArmor profile query: %s", name)
			}
			return true, nil
		},
		AppArmorUnload: func(string) error { unloads++; return nil },
	}
	intent := serviceRecoveryIntent{App: "app", Units: []serviceRecoveryUnit{{Unit: "broken.service"}}, Profiles: []string{"xhelix.nginx"}}
	if err := a.writeServiceRecoveryIntent(intent); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil || !strings.Contains(err.Error(), "policy file is missing") {
		t.Fatalf("expected fail-closed missing policy error, got %v", err)
	}
	for _, path := range []string{dropIn, a.journalPath()} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("failed recovery changed or cleared %s: %v", path, err)
		}
	}
	if systemdCalls != 0 || unloads != 0 {
		t.Fatalf("recovery caused effects without a safe unload source: systemd=%d unloads=%d", systemdCalls, unloads)
	}
}

func TestServiceRecoveryPreservesProfileReferencedByOtherSystemdUnitSources(t *testing.T) {
	for _, tt := range []struct {
		name string
		path string
	}{
		{name: "unit file", path: "nginx.service"},
		{name: "unit drop-in", path: filepath.Join("nginx.service.d", "vendor.conf")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			systemdDir, vendorDir, aaDir := t.TempDir(), t.TempDir(), t.TempDir()
			dropIn := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
			profile := filepath.Join(aaDir, "xhelix.nginx")
			external := filepath.Join(vendorDir, tt.path)
			for _, dir := range []string{filepath.Dir(dropIn), filepath.Dir(external)} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for path, data := range map[string][]byte{
				dropIn:   []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"),
				profile:  []byte("profile body"),
				external: []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"),
			} {
				if err := os.WriteFile(path, data, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var unloads int
			activation := ServiceActivation{}
			a := &Armorer{
				SystemdDir: systemdDir, SystemdUnitDirs: []string{vendorDir}, ApparmorDir: aaDir,
				Runner: func(args ...string) error {
					if args[0] == "restart" {
						activation = ServiceActivation{Active: true, Generation: "started"}
					}
					return nil
				},
				ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
				AppArmorUnload:        func(string) error { unloads++; return nil },
				AppArmorLoaded:        func(string) (bool, error) { return true, nil },
			}
			intent := serviceRecoveryIntent{App: "app", Units: []serviceRecoveryUnit{{Unit: "broken.service"}}, Profiles: []string{"xhelix.nginx"}}
			if err := a.writeServiceRecoveryIntent(intent); err != nil {
				t.Fatal(err)
			}
			if err := a.Recover(); err != nil {
				t.Fatalf("recovery should preserve a shared profile and finish service cleanup: %v", err)
			}
			if unloads != 0 {
				t.Fatalf("shared profile was unloaded %d times", unloads)
			}
			if _, err := os.Stat(profile); err != nil {
				t.Fatalf("profile referenced by another unit was removed: %v", err)
			}
			if _, err := os.Stat(dropIn); !os.IsNotExist(err) {
				t.Fatalf("target recovery drop-in remains: %v", err)
			}
		})
	}
}

func TestServiceRecoveryFailsClosedWhenAppArmorStateCannotBeRead(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropIn := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
	profile := filepath.Join(aaDir, "xhelix.nginx")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, []byte("profile body"), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, allowRead := true, false
	activation := ServiceActivation{}
	var unloads, systemdCalls int
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner: func(args ...string) error {
			systemdCalls++
			if args[0] == "restart" {
				activation = ServiceActivation{Active: true, Generation: "started"}
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
		AppArmorLoaded: func(string) (bool, error) {
			if !allowRead {
				return false, errors_New("injected securityfs read failure")
			}
			return loaded, nil
		},
		AppArmorUnload: func(string) error { unloads++; loaded = false; return nil },
	}
	intent := serviceRecoveryIntent{App: "app", Units: []serviceRecoveryUnit{{Unit: "broken.service"}}, Profiles: []string{"xhelix.nginx"}}
	if err := a.writeServiceRecoveryIntent(intent); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("recovery proceeded without AppArmor loaded-state evidence")
	}
	for _, path := range []string{dropIn, profile, a.journalPath()} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("failed readback changed or cleared %s: %v", path, err)
		}
	}
	if unloads != 0 || systemdCalls != 0 {
		t.Fatalf("enforcement mutation proceeded before loaded-state readback: unloads=%d systemd=%d", unloads, systemdCalls)
	}
	allowRead = true
	if err := a.Recover(); err != nil {
		t.Fatalf("recovery did not resume after state readback became available: %v", err)
	}
	if unloads != 1 {
		t.Fatalf("expected one verified unload, got %d", unloads)
	}
}

func TestManagedProfileRemovalRequiresVerifiedKernelUnload(t *testing.T) {
	for _, tt := range []struct {
		name       string
		loadedNext bool
		readErr    bool
		wantErr    bool
		wantUnload bool
		wantRemove bool
	}{
		{name: "unload verified", wantUnload: true, wantRemove: true},
		{name: "still loaded after unload", loadedNext: true, wantErr: true, wantUnload: true},
		{name: "readback unavailable", readErr: true, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			aaDir := t.TempDir()
			path := filepath.Join(aaDir, "xhelix.nginx")
			if err := os.WriteFile(path, []byte("profile body"), 0o644); err != nil {
				t.Fatal(err)
			}
			reads, unloads := 0, 0
			a := &Armorer{
				ApparmorDir: aaDir,
				AppArmorLoaded: func(string) (bool, error) {
					reads++
					if tt.readErr {
						return false, errors_New("injected loaded-state read failure")
					}
					if reads == 1 {
						return true, nil
					}
					return tt.loadedNext, nil
				},
				AppArmorUnload: func(string) error { unloads++; return nil },
			}
			err := a.unloadAndRemoveAppArmorProfile("xhelix.nginx", path)
			if (err != nil) != tt.wantErr {
				t.Fatalf("remove error=%v wantErr=%v", err, tt.wantErr)
			}
			wantUnloads := 0
			if tt.wantUnload {
				wantUnloads = 1
			}
			if unloads != wantUnloads {
				t.Fatalf("unload count=%d want=%d", unloads, wantUnloads)
			}
			wantReads := 2
			if tt.readErr {
				wantReads = 1
			}
			if reads != wantReads {
				t.Fatalf("loaded-state reads=%d want=%d", reads, wantReads)
			}
			_, statErr := os.Lstat(path)
			if tt.wantRemove && !os.IsNotExist(statErr) {
				t.Fatalf("verified unloaded profile remains: %v", statErr)
			}
			if !tt.wantRemove && statErr != nil {
				t.Fatalf("profile removed without verified unload: %v", statErr)
			}
		})
	}
}

func TestRestartAndVerify_DaemonReloadFailureRetainsUnarmedRecoveryIntent(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	dropinPath := filepath.Join(systemdDir, "broken.service.d", DropInName("app"))
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	priorDropIn := []byte("[Service]\nAppArmorProfile=xhelix.nginx\n")
	priorProfile := []byte("armed profile\n")
	if err := os.MkdirAll(filepath.Dir(dropinPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropinPath, priorDropIn, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, priorProfile, 0o600); err != nil {
		t.Fatal(err)
	}
	var reloads, loads int
	profileLoaded := true
	activation := ServiceActivation{Active: true, Generation: "before-restart"}
	failReload := true
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir, SettleDelay: 0, SettleTries: 1,
		Runner: func(args ...string) error {
			switch args[0] {
			case "is-active":
				return errors_New("inactive")
			case "daemon-reload":
				reloads++
				if failReload {
					failReload = false
					return errors_New("injected reload failure")
				}
			case "reset-failed", "restart":
				t.Fatalf("service recovery ran after policy rollback failed: %v", args)
			}
			return nil
		},
		AppArmorUnload:        func(string) error { profileLoaded = false; return nil },
		AppArmorLoaded:        func(string) (bool, error) { return profileLoaded, nil },
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
		AppArmorLoad: func(path string) error {
			loads++
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(priorProfile) {
				return fmt.Errorf("wrong restored profile: %q err=%v", got, err)
			}
			return nil
		},
	}
	rolled, err := a.RestartAndVerify("app", []string{"broken.service"})
	if err == nil || len(rolled) != 1 || !strings.Contains(rolled[0].Reason, "remains pending") {
		t.Fatalf("failed rollback was not surfaced: rolled=%+v err=%v", rolled, err)
	}
	for _, path := range []string{dropinPath, profilePath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("policy removal was not retained for service recovery at %s: %v", path, err)
		}
	}
	if _, err := os.Stat(a.journalPath()); err != nil {
		t.Fatalf("pending recovery intent was not preserved: %v", err)
	}
	if reloads != 1 || loads != 0 {
		t.Fatalf("unexpected first-attempt calls: reloads=%d profile loads=%d", reloads, loads)
	}
	failReload = true
	newDropIn := filepath.Join(systemdDir, "next.service.d", DropInName("other"))
	if _, err := a.Arm("other", "locked", []ServiceSpec{{Unit: "next.service", SeccompDirective: "SystemCallFilter=~ptrace"}}); err == nil {
		t.Fatal("new policy mutation proceeded while recovery reload failed")
	}
	if _, err := os.Lstat(newDropIn); !os.IsNotExist(err) {
		t.Fatalf("new policy was written before pending recovery completed: %v", err)
	}
	a.Runner = func(args ...string) error {
		if args[0] == "restart" {
			activation.Generation = "after-restart"
		}
		return nil
	}
	if err := a.Recover(); err != nil {
		t.Fatalf("journaled service recovery failed after retry: %v", err)
	}
	if _, err := os.Stat(a.journalPath()); !os.IsNotExist(err) {
		t.Fatalf("verified recovery did not clear intent: %v", err)
	}
}

func TestDisarmUnits_DaemonReloadFailureRestoresPriorPolicy(t *testing.T) {
	systemdDir := t.TempDir()
	dropinPath := filepath.Join(systemdDir, "worker.service.d", DropInName("old"))
	prior := []byte("[Service]\nSystemCallFilter=~ptrace\n")
	if err := os.MkdirAll(filepath.Dir(dropinPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropinPath, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	var reloads int
	a := &Armorer{SystemdDir: systemdDir, Runner: func(args ...string) error {
		if args[0] == "daemon-reload" {
			reloads++
			if reloads == 1 {
				return errors_New("injected reload failure")
			}
		}
		return nil
	}}
	if _, err := a.DisarmUnits("old", []string{"worker.service"}); err == nil {
		t.Fatal("injected daemon-reload failure was ignored")
	}
	got, err := os.ReadFile(dropinPath)
	info, statErr := os.Stat(dropinPath)
	if err != nil || statErr != nil || string(got) != string(prior) || info.Mode().Perm() != 0o600 {
		t.Fatalf("prior policy not restored: bytes=%q info=%v read=%v stat=%v", got, info, err, statErr)
	}
	if reloads != 2 {
		t.Fatalf("expected failed apply reload plus recovery reload, got %d", reloads)
	}
}

func TestDisarmUnits_PreservesAppArmorProfileSharedByOtherManagedDropIn(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	if err := os.WriteFile(profilePath, []byte("shared profile"), 0o644); err != nil {
		t.Fatal(err)
	}
	firstDropIn := filepath.Join(systemdDir, "nginx.service.d", DropInName("first"))
	otherDropIn := filepath.Join(systemdDir, "nginx.service.d", DropInName("other"))
	if err := os.MkdirAll(filepath.Dir(firstDropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{firstDropIn, otherDropIn} {
		if err := os.WriteFile(path, []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var unloads int
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir,
		Runner:         func(...string) error { return nil },
		AppArmorUnload: func(string) error { unloads++; return nil },
	}
	removed, err := a.DisarmUnits("first", []string{"nginx.service"})
	if err != nil || removed != 1 {
		t.Fatalf("disarm failed: removed=%d err=%v", removed, err)
	}
	if unloads != 0 {
		t.Fatalf("shared profile was unloaded %d times", unloads)
	}
	if _, err := os.Stat(profilePath); err != nil {
		t.Fatalf("profile used by another managed drop-in was removed: %v", err)
	}
	if _, err := os.Stat(otherDropIn); err != nil {
		t.Fatalf("other contract drop-in was removed: %v", err)
	}
	if _, err := os.Stat(firstDropIn); !os.IsNotExist(err) {
		t.Fatalf("target drop-in remains: %v", err)
	}
}

func TestDisarm_PreservesAppArmorProfileSharedByOtherManagedDropIn(t *testing.T) {
	systemdDir, aaDir := t.TempDir(), t.TempDir()
	profilePath := filepath.Join(aaDir, "xhelix.nginx")
	profile := []byte("shared profile")
	if err := os.WriteFile(profilePath, profile, 0o640); err != nil {
		t.Fatal(err)
	}
	firstDropIn := filepath.Join(systemdDir, "nginx.service.d", DropInName("first"))
	otherDropIn := filepath.Join(systemdDir, "nginx.service.d", DropInName("other"))
	if err := os.MkdirAll(filepath.Dir(firstDropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{firstDropIn, otherDropIn} {
		if err := os.WriteFile(path, []byte("[Service]\nAppArmorProfile=xhelix.nginx\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var unloads int
	a := &Armorer{
		SystemdDir: systemdDir, ApparmorDir: aaDir, Apparmor: true,
		Runner:         func(...string) error { return nil },
		AppArmorUnload: func(string) error { unloads++; return nil },
	}
	_, err := a.Disarm("first", []ServiceSpec{{
		Unit: "nginx.service", AppArmor: &apparmor.Profile{Name: "xhelix.nginx"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if unloads != 0 {
		t.Fatalf("shared profile was unloaded %d times", unloads)
	}
	got, err := os.ReadFile(profilePath)
	if err != nil || string(got) != string(profile) {
		t.Fatalf("profile used by another managed drop-in was removed: %q err=%v", got, err)
	}
	if _, err := os.Stat(otherDropIn); err != nil {
		t.Fatalf("other contract drop-in was removed: %v", err)
	}
	if _, err := os.Stat(firstDropIn); !os.IsNotExist(err) {
		t.Fatalf("target drop-in remains: %v", err)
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
	activeChecks := 0
	activation := ServiceActivation{}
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
				activeChecks++
				if activeChecks == 1 {
					return errors_New("inactive")
				}
			}
			if args[0] == "restart" {
				activation = ServiceActivation{Active: true, Generation: "unconstrained-start"}
			}
			return nil
		},
		ReadServiceActivation: func(string) (ServiceActivation, error) { return activation, nil },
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
