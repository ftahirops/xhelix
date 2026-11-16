//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// These tests create private, unpinned objects. They never reuse installed or
// ignored ELF files, alter network configuration, or attach enforcement hooks.
func requireKernelIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv("XHELIX_KERNEL_TESTS") != "1" {
		t.Skip("opt in to temporary kernel objects with XHELIX_KERNEL_TESTS=1")
	}
	for _, probe := range []struct {
		name string
		err  error
	}{
		{"tracepoint programs", features.HaveProgramType(cebpf.TracePoint)},
		{"ring buffer maps", features.HaveMapType(cebpf.RingBuf)},
	} {
		if probe.err == nil {
			continue
		}
		if errors.Is(probe.err, cebpf.ErrNotSupported) || errors.Is(probe.err, unix.EPERM) || errors.Is(probe.err, unix.EACCES) {
			t.Skipf("kernel capability probe for %s unavailable: %v", probe.name, probe.err)
		}
		t.Fatalf("probe %s: %+v", probe.name, probe.err)
	}
}

func TestKernelIntegrationTracepointRingBuffer(t *testing.T) {
	requireKernelIntegration(t)
	// This is assembled fresh, so it exercises load/attach/read even on hosts
	// without clang and without trusting a possibly stale project object.
	m, err := cebpf.NewMap(&cebpf.MapSpec{Name: "xh_test_events", Type: cebpf.RingBuf, MaxEntries: uint32(os.Getpagesize())})
	if err != nil {
		t.Fatalf("create ring buffer: %+v", err)
	}
	defer m.Close()
	reader, err := ringbuf.NewReader(m)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	const marker = 0x58484c58
	prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Name: "xh_test_getpid", Type: cebpf.TracePoint, License: "GPL",
		Instructions: asm.Instructions{
			asm.FnGetCurrentPidTgid.Call(),
			asm.RSh.Imm(asm.R0, 32),
			asm.JNE.Imm(asm.R0, int32(os.Getpid()), "done"),
			asm.StoreImm(asm.RFP, -8, marker, asm.DWord),
			asm.LoadMapPtr(asm.R1, m.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.Mov.Imm(asm.R3, 8),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnRingbufOutput.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
			asm.Return(),
		},
	})
	if err != nil {
		t.Fatalf("load fresh tracepoint program (verifier errors are failures): %+v", err)
	}
	defer prog.Close()
	attached, err := link.Tracepoint("syscalls", "sys_enter_getpid", prog, nil)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			t.Skipf("syscalls/sys_enter_getpid tracepoint inaccessible (tracefs/perf permissions): %v", err)
		}
		t.Fatalf("attach getpid tracepoint: %+v", err)
	}
	defer attached.Close()
	reader.SetDeadline(time.Now().Add(3 * time.Second))
	unix.RawSyscall(unix.SYS_GETPID, 0, 0, 0)
	record, err := reader.Read()
	if err != nil {
		t.Fatalf("read after getpid: %v", err)
	}
	if len(record.RawSample) != 8 || binary.NativeEndian.Uint64(record.RawSample) != marker {
		t.Fatalf("unexpected ring sample: %x", record.RawSample)
	}
	if err := attached.Close(); err != nil {
		t.Fatal(err)
	}
	// Detachment must stop delivery; this also exercises reader deadlines.
	reader.SetDeadline(time.Now().Add(50 * time.Millisecond))
	unix.RawSyscall(unix.SYS_GETPID, 0, 0, 0)
	if _, err := reader.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read after detach: %v; want deadline", err)
	}
}

func TestKernelIntegrationFreshObjectLoad(t *testing.T) {
	requireKernelIntegration(t)
	path := os.Getenv("XHELIX_EBPF_TEST_OBJECT")
	if path == "" {
		t.Skip("optional fresh artifact absent: set XHELIX_EBPF_TEST_OBJECT to an explicitly rebuilt xhelix-progs.o")
	}
	spec, err := cebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatalf("read explicitly supplied artifact %s: %v", path, err)
	}
	if spec.Maps["xh_events"] == nil || len(spec.Programs) == 0 {
		t.Fatal("artifact lacks xh_events or programs")
	}
	coll, err := cebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("load fresh project collection (including verifier/CO-RE): %+v", err)
	}
	defer coll.Close()
	// No links are created: even objects containing XDP or LSM programs are
	// only verified and loaded. All maps are new and remain unpinned.
	if stats := coll.Maps["xh_reserve_stats"]; stats != nil {
		info, err := stats.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Type != cebpf.PerCPUArray || info.MaxEntries != 2 || info.ValueSize != 8 {
			t.Fatalf("unexpected reserve stats layout: %+v", info)
		}
		for key := uint32(0); key < 2; key++ {
			var values []uint64
			if err := stats.Lookup(key, &values); err != nil {
				t.Fatal(err)
			}
			for cpu, value := range values {
				if value != 0 {
					t.Fatalf("unattached stats[%d] cpu %d = %d", key, cpu, value)
				}
			}
		}
	} else {
		t.Log("artifact has no optional xh_reserve_stats map")
	}
	t.Run("production exec tracepoint and decoder", func(t *testing.T) {
		prog := coll.Programs["tp_proc_spawn"]
		if prog == nil {
			t.Fatal("fresh artifact lacks tp_proc_spawn")
		}
		reader, err := ringbuf.NewReader(coll.Maps["xh_events"])
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		attached, err := link.Tracepoint("sched", "sched_process_exec", prog, nil)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				t.Skipf("sched/sched_process_exec tracepoint inaccessible: %v", err)
			}
			t.Fatalf("attach production exec tracepoint: %+v", err)
		}
		defer attached.Close()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		// Execute only this test binary with no selected tests. This creates
		// a real exec event without depending on a shell or host workload.
		cmd := exec.Command(exe, "-test.run=^$")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v: %s", err, output)
		}
		reader.SetDeadline(time.Now().Add(3 * time.Second))
		for {
			record, err := reader.Read()
			if err != nil {
				t.Fatalf("read production exec event: %v", err)
			}
			event, err := Decode(record.RawSample)
			if err != nil {
				t.Fatalf("decode real kernel event: %v", err)
			}
			if event.PID == uint32(cmd.Process.Pid) {
				if event.ParentPID != uint32(os.Getpid()) {
					t.Fatalf("unexpected parent PID: %+v", event)
				}
				break
			}
		}
		if stats := coll.Maps["xh_reserve_stats"]; stats != nil {
			var values []uint64
			if err := stats.Lookup(uint32(0), &values); err != nil {
				t.Fatal(err)
			}
			var attempted uint64
			for _, value := range values {
				attempted += value
			}
			if attempted == 0 {
				t.Fatal("exec event emitted without incrementing reserve attempts")
			}
		}
	})
}
