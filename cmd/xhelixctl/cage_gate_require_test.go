package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
)

// F6: the rendered gate means "this workload MUST be caged". With no receipt
// (deleted, or never written) or an Unarmed answer it must refuse, while the
// plain gate keeps its never-caged behaviour.
func TestRequireCagedFailsClosedWithoutReceipt(t *testing.T) {
	sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateUnarmed}))
	empty := receiptDir(t)
	if err := cageGateMode("app1", sock, empty, false); err != nil {
		t.Fatalf("plain gate must allow a never-caged workload: %v", err)
	}
	if err := cageGateMode("app1", sock, empty, true); err == nil || !strings.Contains(err.Error(), "no receipt") {
		t.Fatalf("--require-caged allowed a workload with no receipt: %v", err)
	}
	// receipt present but the daemon says Unarmed
	if err := cageGateMode("app1", sock, receiptDir(t, "app1"), true); err == nil {
		t.Fatal("--require-caged allowed an Unarmed workload")
	}
}

func TestRequireCagedStillPassesWhenArmed(t *testing.T) {
	sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateArmed}))
	if err := cageGateMode("app1", sock, receiptDir(t, "app1"), true); err != nil {
		t.Fatalf("armed workload refused: %v", err)
	}
}

func TestRequireCagedRefusesWhenDaemonDownEvenWithoutReceipt(t *testing.T) {
	if err := cageGateMode("app1", filepath.Join(t.TempDir(), "none.sock"), receiptDir(t), true); err == nil {
		t.Fatal("daemon unreachable and no receipt: must refuse under --require-caged")
	}
}

// F6: a receipt directory that others can write (or that a non-root user owns)
// lets them delete a receipt and open the plain gate.
func TestGateRefusesAnInsecureReceiptDir(t *testing.T) {
	sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateArmed}))
	dir := receiptDir(t, "app1")
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := cageGateMode("app1", sock, dir, false); err == nil || !strings.Contains(err.Error(), "receipt directory") {
		t.Fatalf("world-writable receipt dir accepted: %v", err)
	}
	if err := cagearm.CheckReceiptDir(dir); err == nil {
		t.Fatal("CheckReceiptDir accepted 0777")
	}
}
