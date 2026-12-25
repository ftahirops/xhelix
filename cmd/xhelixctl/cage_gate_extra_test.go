package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// A root workload must be refused with the root-specific explanation, never
// a generic "armed" pass.
func TestCageGateRootReasonIsExplicit(t *testing.T) {
	sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateBroken, Reason: cagearm.RootReasonPrefix + " uid 0"}))
	err := cageGate("app1", sock, receiptDir(t, "app1"))
	if err == nil || !strings.Contains(err.Error(), "REFUSED because it runs as root") {
		t.Fatalf("root workload not explicitly refused: %v", err)
	}
}

// A daemon that answers with garbage is "cannot confirm": with a receipt the
// start is refused, and a refusal never degrades into a pass.
func TestCageGateGarbageAnswerWithReceiptRefuses(t *testing.T) {
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.verify": func(json.RawMessage) (any, error) { return []int{1, 2, 3}, nil }, // JSON array, not a Status
	})
	if err := cageGate("app1", sock, receiptDir(t, "app1")); err == nil {
		t.Fatal("garbage daemon answer + receipt allowed the start")
	}
}

func TestCageGateDaemonErrorWithReceiptRefuses(t *testing.T) {
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.verify": func(json.RawMessage) (any, error) { return nil, errors.New("kernel readback failed") },
	})
	err := cageGate("app1", sock, receiptDir(t, "app1"))
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("daemon error + receipt: %v", err)
	}
}

// Every non-armed state is a refusal when a receipt exists.
func TestCageGateEveryNonArmedStateRefuses(t *testing.T) {
	for _, st := range []cagearm.State{cagearm.StateUnarmed, cagearm.StateBroken, "", "ARMED", "armed "} {
		sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: st}))
		err := cageGate("app1", sock, receiptDir(t, "app1"))
		if st == cagearm.StateArmed {
			continue
		}
		if err == nil {
			t.Errorf("state %q with a receipt allowed the start", st)
		}
	}
}

// A receipt that is a dangling symlink still counts as a receipt (Lstat), so
// a daemon outage cannot be used to bypass the gate by breaking the link.
func TestCageGateDanglingSymlinkReceiptCounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "app1.json")); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "no-daemon.sock")
	if err := cageGate("app1", missing, dir); err == nil {
		t.Fatal("dangling receipt symlink treated as never caged")
	}
}

func TestCageGateRejectsEmptyName(t *testing.T) {
	if err := cageGate("", "x", t.TempDir()); err == nil {
		t.Fatal("empty workload name accepted")
	}
}

// Terminal control characters in a daemon-provided reason must not reach the
// operator's terminal verbatim.
func TestCageGateSanitisesReason(t *testing.T) {
	sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateBroken, Reason: "bad\x1b[31mRED\x07"}))
	err := cageGate("app1", sock, receiptDir(t, "app1"))
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Fatalf("escape characters leaked: %q", err)
	}
}

func TestCageStatusJSONAndHostnamesError(t *testing.T) {
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.status": func(json.RawMessage) (any, error) {
			return []map[string]any{{"workload": "app1", "state": "armed", "hostnames_error": "policy unreadable"}}, nil
		},
	})
	out, err := runCageCmd("status", "--sock", sock, "--json")
	if err != nil || !strings.Contains(out, `"app1"`) {
		t.Fatalf("json: %v %q", err, out)
	}
	out, err = runCageCmd("status", "--sock", sock)
	if err != nil || !strings.Contains(out, "? (policy unreadable)") {
		t.Fatalf("hostnames error not shown: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Denied connections: not available") {
		t.Fatalf("missing denial table must be said, not hidden:\n%s", out)
	}
}

func TestCageStatusEmpty(t *testing.T) {
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.status": func(json.RawMessage) (any, error) { return []cagearm.Status{}, nil },
	})
	out, err := runCageCmd("status", "--sock", sock)
	if err != nil || !strings.Contains(out, "No workloads registered") {
		t.Fatalf("%v %q", err, out)
	}
}

func TestCageStatusDaemonDownIsAnError(t *testing.T) {
	if _, err := runCageCmd("status", "--sock", filepath.Join(t.TempDir(), "none.sock")); err == nil {
		t.Fatal("status with no daemon exited 0")
	}
}

func TestCageRemoveDaemonRefusalIsAnError(t *testing.T) {
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){
		"cage.disarm": func(json.RawMessage) (any, error) { return nil, errors.New("slice not empty") },
	})
	out, err := runCageCmd("remove", "app1", "--sock", sock)
	if err == nil || strings.Contains(out, "Removed the cage") {
		t.Fatalf("refused removal reported success: %v %q", err, out)
	}
}

// For a launcher workload no systemd drop-in is printed; the unit text of a
// systemd workload must not appear.
func TestCageAddLauncherPrintsNoDropIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workloads.d")
	if err := cageworkload.Add(dir, cageworkload.Workload{Name: "l1", Kind: cageworkload.KindLauncher, User: "nobody"}); err != nil {
		t.Fatal(err)
	}
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){"cage.arm": func(json.RawMessage) (any, error) {
		return cagearm.Record{Version: 1, Workload: "l1", PolicyVersion: 1, Entries: 1, SliceID: 5}, nil
	}})
	out, err := runCageCmd("add", "l1", "--sock", sock, "--dir", dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "ExecCondition") || !strings.Contains(out, "through its launcher") {
		t.Fatalf("launcher output:\n%s", out)
	}
}

// If the registry cannot be read after arming, the command must fail rather
// than print a half-instruction.
func TestCageAddUnreadableRegistryFails(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sock := fakeCageDaemon(t, map[string]func(json.RawMessage) (any, error){"cage.arm": func(json.RawMessage) (any, error) {
		return cagearm.Record{Version: 1, Workload: "l1", PolicyVersion: 1}, nil
	}})
	if _, err := runCageCmd("add", "l1", "--sock", sock, "--dir", bad); err == nil {
		t.Fatal("unreadable registry did not fail the command")
	}
}

func TestCageAddRequiresExactlyOneArg(t *testing.T) {
	if _, err := runCageCmd("add"); err == nil {
		t.Error("add without a workload accepted")
	}
	if _, err := runCageCmd("verify", "a", "b"); err == nil {
		t.Error("verify with two workloads accepted")
	}
}
