package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/contractarm"
)

func newTestApplier(t *testing.T) (*liveEgressApplier, *[]string, string) {
	t.Helper()
	dir := t.TempDir()
	var ran []string
	arm := &contractarm.Armorer{SystemdDir: dir, Runner: func(a ...string) error { ran = append(ran, strings.Join(a, " ")); return nil }}
	return newLiveEgressApplier(arm), &ran, dir
}

func TestLiveApplierWritesDropInAndReloadsOnce(t *testing.T) {
	a, ran, dir := newTestApplier(t)
	if err := a.Apply("nginx.service", []string{"1.1.1.1/32", "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "nginx.service.d", "51-xhelix-egress-dynamic.conf"))
	if err != nil {
		t.Fatalf("drop-in not written: %v", err)
	}
	if !strings.Contains(string(b), "IPAddressAllow=1.1.1.1/32 10.0.0.0/8") {
		t.Errorf("bad drop-in content:\n%s", string(b))
	}
	if strings.Contains(string(b), "IPAddressDeny") || strings.Contains(string(b), "localhost") {
		t.Errorf("dynamic file must not carry deny/localhost (floor owns them):\n%s", string(b))
	}
	if len(*ran) != 1 || (*ran)[0] != "daemon-reload" {
		t.Errorf("expected exactly one daemon-reload, got %v", *ran)
	}
}

func TestLiveApplierEmptySetGuardColdStart(t *testing.T) {
	a, ran, dir := newTestApplier(t)
	// First-ever apply with an empty set must NOT write a lockout file.
	if err := a.Apply("nginx.service", nil); err != nil {
		t.Fatal(err)
	}
	a.Commit()
	if _, err := os.Stat(filepath.Join(dir, "nginx.service.d", "51-xhelix-egress-dynamic.conf")); !os.IsNotExist(err) {
		t.Error("empty set on cold start must NOT create a lockout drop-in")
	}
	if len(*ran) != 0 {
		t.Errorf("no change -> no reload; got %v", *ran)
	}
}

func TestLiveApplierEmptyAfterNonEmptyIsLockdown(t *testing.T) {
	a, _, dir := newTestApplier(t)
	a.Apply("nginx.service", []string{"1.1.1.1/32"}) // non-empty first
	a.Commit()
	a.Apply("nginx.service", nil) // now empty -> intentional lockdown allowed
	a.Commit()
	b, _ := os.ReadFile(filepath.Join(dir, "nginx.service.d", "51-xhelix-egress-dynamic.conf"))
	if !strings.Contains(string(b), "IPAddressAllow=\n") {
		t.Errorf("empty set after a non-empty set should write an empty allow line (lockdown):\n%s", string(b))
	}
}

func TestLiveApplierForgetRemovesDropIn(t *testing.T) {
	a, ran, dir := newTestApplier(t)
	a.Apply("nginx.service", []string{"1.1.1.1/32"})
	a.Commit()
	p := filepath.Join(dir, "nginx.service.d", "51-xhelix-egress-dynamic.conf")
	if _, err := os.Stat(p); err != nil {
		t.Fatal("setup: drop-in missing")
	}
	reloadsBefore := len(*ran)
	a.Forget("nginx.service")
	a.Commit()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Error("Forget should delete the unit's dynamic drop-in")
	}
	if len(*ran) <= reloadsBefore || (*ran)[len(*ran)-1] != "daemon-reload" {
		t.Errorf("Forget+Commit must trigger a daemon-reload; runner calls: %v", *ran)
	}
}

func TestLiveApplierReloadFailureRestoresFilesAndRetainsRetry(t *testing.T) {
	a, _, dir := newTestApplier(t)
	path := filepath.Join(dir, "nginx.service.d", liveEgressDropIn)
	previous := []byte("# Managed by xhelix egressrefresh. Do not edit by hand.\n[Service]\nIPAddressAllow=192.0.2.1/32\n")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, previous, 0644); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	a.arm.Runner = func(args ...string) error {
		reloads++
		if reloads == 1 {
			return fmt.Errorf("injected reload failure")
		}
		return nil
	}
	if err := a.Apply("nginx.service", []string{"203.0.113.9/32"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err == nil {
		t.Fatal("failed systemd reload was reported committed")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(previous) {
		t.Fatalf("failed reload did not restore previous file: got=%q err=%v", got, err)
	}
	if reloads != 2 {
		t.Fatalf("rollback should reload restored configuration, calls=%d", reloads)
	}
	if err := a.Commit(); err != nil {
		t.Fatalf("staged update was not retryable: %v", err)
	}
	got, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "IPAddressAllow=203.0.113.9/32") {
		t.Fatalf("retry did not install new allow-set: got=%q err=%v", got, err)
	}
}

func TestLiveApplierReportsRollbackReloadFailure(t *testing.T) {
	a, _, dir := newTestApplier(t)
	reloads := 0
	a.arm.Runner = func(...string) error {
		reloads++
		if reloads <= 2 {
			return fmt.Errorf("injected reload failure %d", reloads)
		}
		return nil
	}
	if err := a.Apply("nginx.service", []string{"203.0.113.9/32"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("rollback reload failure was not reported: %v", err)
	}
	path := filepath.Join(dir, "nginx.service.d", liveEgressDropIn)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("failed first activation left an allowlist file behind: %v", err)
	}
	if err := a.Apply("nginx.service", []string{"198.51.100.4/32"}); err == nil {
		t.Fatal("new updates were admitted while rollback recovery was unresolved")
	}
	if err := a.Commit(); err != nil {
		t.Fatalf("staged policy could not be retried after rollback failure: %v", err)
	}
}

func TestLiveApplierRejectsInvalidUnitAndCIDR(t *testing.T) {
	a, _, _ := newTestApplier(t)
	if err := a.Apply("../outside.service", []string{"203.0.113.1/32"}); err == nil {
		t.Fatal("unsafe unit accepted")
	}
	if err := a.Apply("nginx.service", []string{"203.0.113.1/32\nIPAddressDeny=any"}); err == nil {
		t.Fatal("CIDR newline injection accepted")
	}
}

func TestLiveApplierRecognizesExistingPolicyAfterRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.service.d", liveEgressDropIn)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# Managed by xhelix egressrefresh. Do not edit by hand.\n[Service]\nIPAddressAllow=203.0.113.1/32\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var reloads int
	arm := &contractarm.Armorer{SystemdDir: dir, Runner: func(...string) error { reloads++; return nil }}
	a := newLiveEgressApplier(arm)
	if err := a.Apply("nginx.service", nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "IPAddressAllow=\n") {
		t.Fatalf("empty refresh did not revoke pre-existing dynamic allow-set: got=%q err=%v", got, err)
	}
	if reloads != 1 {
		t.Fatalf("expected one reload, got %d", reloads)
	}
}

func TestLiveApplierRecoversInterruptedBatchFromJournal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.service.d", liveEgressDropIn)
	previous := []byte("# Managed by xhelix egressrefresh. Do not edit by hand.\n[Service]\nIPAddressAllow=192.0.2.1/32\n")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, previous, 0644); err != nil {
		t.Fatal(err)
	}
	snapshot, err := snapshotEgressDropIn(path)
	if err != nil {
		t.Fatal(err)
	}
	arm := &contractarm.Armorer{SystemdDir: dir, Runner: func(...string) error { return nil }}
	interrupted := newLiveEgressApplier(arm)
	if err := writeEgressDropIn(path, egressDropInChange{allow: []string{"203.0.113.7/32"}}); err != nil {
		t.Fatal(err)
	}
	if err := interrupted.writeJournal(egressRefreshJournal{Version: 1, Entries: []egressRefreshJournalEntry{journalEntry("nginx.service", snapshot)}}); err != nil {
		t.Fatal(err)
	}

	reloads := 0
	restarted := newLiveEgressApplier(&contractarm.Armorer{SystemdDir: dir, Runner: func(args ...string) error {
		reloads++
		if len(args) != 1 || args[0] != "daemon-reload" {
			t.Fatalf("unexpected recovery command: %v", args)
		}
		return nil
	}})
	if err := restarted.Recover(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(previous) {
		t.Fatalf("interrupted batch did not restore prior policy: got=%q err=%v", got, err)
	}
	if reloads != 1 {
		t.Fatalf("recovery reloads=%d, want 1", reloads)
	}
	if _, err := os.Stat(restarted.journalPath); !os.IsNotExist(err) {
		t.Fatalf("recovery journal remains after successful rollback: %v", err)
	}
}

func TestLiveApplierCorruptRecoveryJournalBlocksUpdates(t *testing.T) {
	a, _, dir := newTestApplier(t)
	if err := os.WriteFile(a.journalPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.Recover(); err == nil {
		t.Fatal("corrupt recovery journal accepted")
	}
	if err := a.Apply("nginx.service", []string{"203.0.113.1/32"}); err == nil {
		t.Fatal("updates were admitted while recovery was unresolved")
	}
	if err := a.Commit(); err == nil {
		t.Fatal("commit did not report unresolved recovery")
	}
	if _, err := os.Stat(filepath.Join(dir, "nginx.service.d", liveEgressDropIn)); !os.IsNotExist(err) {
		t.Fatalf("blocked recovery changed policy: %v", err)
	}
}

func TestLiveApplierRejectsSymlinkedRecoveryDirectory(t *testing.T) {
	root := t.TempDir()
	actual := filepath.Join(root, "actual")
	if err := os.Mkdir(actual, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(actual, alias); err != nil {
		t.Fatal(err)
	}
	if err := ensureEgressJournalDir(alias, false); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked recovery directory accepted: %v", err)
	}
}

func TestLiveApplierRejectsRelativeRecoveryDirectory(t *testing.T) {
	if err := ensureEgressJournalDir("relative/recovery", false); err == nil {
		t.Fatal("relative recovery directory accepted")
	}
}
