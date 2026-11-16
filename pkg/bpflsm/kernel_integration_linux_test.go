//go:build linux

package bpflsm

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

func requireLSMIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv("XHELIX_KERNEL_TESTS") != "1" {
		t.Skip("opt in to load-only BPF-LSM verification with XHELIX_KERNEL_TESTS=1")
	}
	if err := features.HaveProgramType(ebpf.LSM); err != nil {
		if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("kernel BPF-LSM capability unavailable: %v", err)
		}
		t.Fatalf("BPF-LSM capability probe: %+v", err)
	}
	active, err := Probe()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			t.Skipf("cannot inspect active LSM chain: %v", err)
		}
		t.Fatal(err)
	}
	if !active {
		t.Skip("bpf is absent from /sys/kernel/security/lsm active chain")
	}
}

func TestKernelIntegrationLSMFreshProgram(t *testing.T) {
	requireLSMIntegration(t)
	// Resolve the real hook through kernel BTF and verify a fresh minimal
	// LSM program without attaching it or creating any deny policy.
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "xh_test_lsm", Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac,
		AttachTo: "bprm_check_security", License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	if err != nil {
		t.Fatalf("load fresh unattached LSM program: %+v", err)
	}
	defer prog.Close()
}

func TestKernelIntegrationLSMLoadOnly(t *testing.T) {
	if os.Getenv("XHELIX_KERNEL_TESTS") != "1" {
		t.Skip("opt in to load-only BPF-LSM verification with XHELIX_KERNEL_TESTS=1")
	}
	path := os.Getenv("XHELIX_BPFLSM_TEST_OBJECT")
	if path == "" {
		t.Skip("optional fresh artifact absent: set XHELIX_BPFLSM_TEST_OBJECT to an explicitly rebuilt xhelix-lsm.o")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("explicit artifact: %v", err)
	}
	requireLSMIntegration(t)
	// Exercise the production Apply/loadAndAttach path. ModeLoad never
	// attaches any hook; no deny entries or host paths are supplied.
	loader, err := Apply(path, ModeLoad, nil)
	if err != nil {
		t.Fatalf("load-only fresh BPF-LSM artifact (verifier errors are failures): %+v", err)
	}
	if loader == nil {
		t.Fatal("load-only Apply returned no loader")
	}
	defer loader.Close()
	if loader.Mode() != ModeLoad || loader.updater == nil || loader.remover == nil {
		t.Fatalf("incomplete load-only loader: %+v", loader)
	}
	if err := loader.Close(); err != nil {
		t.Fatal(err)
	}
}
