package main

import (
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cageworkload"
)

// Unit tests never run systemctl: the identity source is a stub that says
// "non-root" unless a test overrides it.
func init() {
	cageIdentity = func(cageworkload.Workload) (cagearm.UnitIdentity, error) {
		return cagearm.UnitIdentity{User: "1001", Props: cagearm.SafeSandbox()}, nil
	}
}

func TestGateSaysWhenItRefusesBecauseOfRoot(t *testing.T) {
	sock := fakeCageDaemon(t, answer(cagearm.Status{Workload: "app1", State: cagearm.StateBroken,
		Reason: cagearm.RootReasonPrefix + ": the unit has no User=, so systemd runs it as root"}))
	err := cageGate("app1", sock, receiptDir(t, "app1"))
	if err == nil || !strings.Contains(err.Error(), "REFUSED because it runs as root") || !strings.Contains(err.Error(), "User=") {
		t.Fatalf("gate error = %v", err)
	}
}

func TestWorkloadShowWarnsAboutRoot(t *testing.T) {
	dir := t.TempDir()
	if out, err := runCageCmd("workload", "--dir", dir, "add", "--name", "app1", "--kind", "systemd", "--unit", "app1.service"); err != nil || strings.Contains(out, "WARNING") {
		t.Fatalf("a non-root workload warned: %v\n%s", err, out)
	}
	old := cageIdentity
	defer func() { cageIdentity = old }()
	cageIdentity = func(cageworkload.Workload) (cagearm.UnitIdentity, error) { return cagearm.UnitIdentity{}, nil }
	out, err := runCageCmd("workload", "--dir", dir, "show", "app1")
	if err != nil || !strings.Contains(out, "WARNING") || !strings.Contains(out, "REFUSE") || !strings.Contains(out, "no User=") {
		t.Fatalf("show did not warn about root: %v\n%s", err, out)
	}
}
