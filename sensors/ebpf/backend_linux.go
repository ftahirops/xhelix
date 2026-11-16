//go:build linux

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/xhelix/xhelix/pkg/libssldiscover"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/sensors"
)

// linuxBackend is the production backend.
//
// It loads eBPF programs from an ELF object file at runtime. The C
// source lives in sensors/ebpf/progs/ and must be compiled separately
// (clang + llvm-objcopy into a .o). If the ELF is missing the backend
// refuses to report ready.
type linuxBackend struct {
	bootID string
	cfg    Config

	mu             sync.Mutex
	started        atomic.Bool
	healthy        atomic.Bool
	last           atomic.Int64
	status         sensors.Health // protected by mu
	readers        sync.WaitGroup
	received       atomic.Uint64
	kernelAttempts atomic.Uint64
	dropKernel     atomic.Uint64
	readerFailed   atomic.Bool

	dropRingbuf      atomic.Uint64 // ringbuf read error (incl. overflow/lost samples)
	dropConsumerFull atomic.Uint64 // downstream channel full — consumer too slow
	dropDecode       atomic.Uint64 // event decode failure

	cancel context.CancelFunc
	out    chan<- model.Event

	// eBPF objects (nil when ELF not loaded)
	coll   *ebpf.Collection
	events *ringbuf.Reader
	links  []link.Link
}

func newPlatformBackend(cfg Config) Backend {
	return &linuxBackend{cfg: cfg}
}

func (b *linuxBackend) Start(ctx context.Context, out chan<- model.Event) (err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.started.CompareAndSwap(false, true) {
		return errors.New("ebpf: backend already started")
	}
	b.out = out
	if raw, readErr := os.ReadFile("/proc/sys/kernel/random/boot_id"); readErr == nil {
		b.bootID = strings.TrimSpace(string(raw))
	}
	b.status = sensors.Health{}
	b.last.Store(0)
	b.received.Store(0)
	b.kernelAttempts.Store(0)
	b.dropKernel.Store(0)
	b.readerFailed.Store(false)
	defer func() {
		if err != nil {
			b.closeResources()
			b.started.Store(false)
			b.status.Reason = err.Error()
		}
	}()
	if err := preflight(); err != nil {
		b.started.Store(false)
		return err
	}
	// Remove memlock limit for eBPF maps
	if err := rlimit.RemoveMemlock(); err != nil {
		b.started.Store(false)
		return fmt.Errorf("ebpf rlimit: %w", err)
	}

	// Resolve before reporting readiness: preflight alone observes nothing.
	elfPaths := []string{
		"/usr/lib/xhelix/xhelix-progs.o",
		"/var/lib/xhelix/xhelix-progs.o",
		"sensors/ebpf/progs/xhelix-progs.o",
	}
	if b.cfg.ObjectPath != "" {
		elfPaths = []string{b.cfg.ObjectPath}
	}
	path, err := resolveObject(elfPaths)
	if err != nil {
		return err
	}
	b.status.ObjectPath = path
	if err := b.loadELF(ctx, path); err != nil {
		return fmt.Errorf("ebpf load %s: %w", path, err)
	}
	return nil
}

func (b *linuxBackend) Stop(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeResources()
	b.started.Store(false)
	b.status.Reason = "stopped"
	return nil
}

func (b *linuxBackend) closeResources() {
	b.healthy.Store(false)
	if b.cancel != nil {
		b.cancel()
	}
	if b.events != nil {
		_ = b.events.Close()
		b.events = nil
	}
	b.readers.Wait()
	for _, l := range b.links {
		_ = l.Close()
	}
	b.links = nil
	if b.coll != nil {
		b.coll.Close()
		b.coll = nil
	}
}

func (b *linuxBackend) Healthy() bool { return b.healthy.Load() }

func (b *linuxBackend) Health() sensors.Health {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := b.status
	h.ProcessAncestryAvailable = false
	h.ProcessAncestryReason = "eBPF event ABI lacks kernel PID-namespace and parent-generation fields; verified ancestry is omitted"
	h.KernelLossKnown = b.readKernelCounters()
	h.Healthy = b.healthy.Load()
	h.DropRingbuf, h.DropConsumerFull, h.DropDecode = b.DropRingbuf(), b.DropConsumerFull(), b.DropDecode()
	h.DropCount = b.Drops()
	h.EventsReceived = b.received.Load()
	h.KernelAttempts = b.kernelAttempts.Load()
	h.DropKernel = b.dropKernel.Load()
	if last := b.last.Load(); last != 0 {
		h.LastEvent = time.Unix(0, last).UTC()
	}
	if !h.Healthy && h.Reason == "" {
		h.Reason = "telemetry reader is not running"
	}
	if b.readerFailed.Load() {
		h.Reason = appendHealthReason(h.Reason, "ring buffer reader failed")
	} else if h.Healthy && !h.KernelLossKnown {
		h.Reason = appendHealthReason(h.Reason, "kernel loss accounting unavailable; rebuild the eBPF object")
	}
	return h
}

func appendHealthReason(current, next string) string {
	if next == "" || strings.Contains(current, next) {
		return current
	}
	if current == "" {
		return next
	}
	return current + "; " + next
}

func (b *linuxBackend) recordCoverageGap(skipped int, reason string) {
	if skipped > 0 {
		b.status.SkippedPrograms += skipped
	}
	if reason != "" {
		b.status.Reason = appendHealthReason(b.status.Reason, reason)
	}
}

// Caller holds mu so collection teardown cannot race map lookup.
func (b *linuxBackend) readKernelCounters() bool {
	if b.coll == nil {
		return false
	}
	m := b.coll.Maps["xh_reserve_stats"]
	if m == nil {
		return false
	}
	var attempted, dropped []uint64
	if err := m.Lookup(uint32(0), &attempted); err != nil {
		return false
	}
	if err := m.Lookup(uint32(1), &dropped); err != nil {
		return false
	}
	b.kernelAttempts.Store(sumPerCPU(attempted))
	b.dropKernel.Store(sumPerCPU(dropped))
	return true
}

func sumPerCPU(values []uint64) uint64 {
	var total uint64
	for _, value := range values {
		total += value
	}
	return total
}

func resolveObject(paths []string) (string, error) {
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("ebpf object %s: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("ebpf object %s is not a regular file", path)
		}
		return path, nil
	}
	return "", fmt.Errorf("ebpf object missing (searched %v); build and install xhelix-progs.o", paths)
}

func (b *linuxBackend) Drops() uint64 {
	return b.dropRingbuf.Load() + b.dropConsumerFull.Load() + b.dropDecode.Load() + b.dropKernel.Load()
}
func (b *linuxBackend) DropRingbuf() uint64      { return b.dropRingbuf.Load() }
func (b *linuxBackend) DropConsumerFull() uint64 { return b.dropConsumerFull.Load() }
func (b *linuxBackend) DropDecode() uint64       { return b.dropDecode.Load() }

// loadELF loads a compiled eBPF object and attaches programs.
func (b *linuxBackend) loadELF(parent context.Context, path string) error {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return fmt.Errorf("load spec: %w", err)
	}

	// Override map sizes from config
	if b.cfg.RingbufSizeMB > 0 {
		if m := spec.Maps["xh_events"]; m != nil {
			m.MaxEntries = uint32(b.cfg.RingbufSizeMB) * 1024 * 1024
		}
	}

	// Detect BPF LSM availability; strip LSM programs if unavailable
	lsmAvailable := false
	if lsmData, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil {
		lsmAvailable = contains(string(lsmData), "bpf")
	}
	if !lsmAvailable {
		for name, p := range spec.Programs {
			if strings.HasPrefix(p.SectionName, "lsm/") {
				delete(spec.Programs, name)
			}
		}
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("new collection: %w", err)
	}
	b.coll = coll

	// Populate self-pid map so probes suppress their own activity
	if m := coll.Maps["xh_self_pid"]; m != nil {
		pid := uint32(os.Getpid())
		_ = m.Update(uint32(0), pid, ebpf.UpdateAny)
	}

	// EO.5c: enable the gated QUIC payload peek only when DeepCapture is set.
	// Default (false) leaves the in-kernel peek a no-op.
	if m := coll.Maps["xh_deepcapture"]; m != nil {
		var v uint8
		if b.cfg.DeepCapture {
			v = 1
		}
		_ = m.Update(uint32(0), v, ebpf.UpdateAny)
	}

	// Populate bad-ips map from config
	if m := coll.Maps["xh_bad_ips"]; m != nil && len(b.cfg.BadIPs) > 0 {
		for _, ipStr := range b.cfg.BadIPs {
			key := ipToU64(ipStr)
			if key != 0 {
				_ = m.Update(key, uint8(1), ebpf.UpdateAny)
			}
		}
	}

	// Attach tracepoint and kprobe programs by name pattern
	for name, prog := range coll.Programs {
		ps := spec.Programs[name]
		if ps == nil {
			b.status.SkippedPrograms++
			fmt.Fprintf(os.Stderr, "ebpf: program %q has no spec; skipping\n", name)
			continue
		}
		sec := ps.SectionName
		var lnk link.Link
		var err error
		switch {
		case sec == "tp/sched/sched_process_exec":
			lnk, err = link.Tracepoint("sched", "sched_process_exec", prog, nil)
		case sec == "tp/sched/sched_process_exit":
			lnk, err = link.Tracepoint("sched", "sched_process_exit", prog, nil)
		case sec == "tp/syscalls/sys_enter_connect":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_connect", prog, nil)
		case sec == "tp/syscalls/sys_enter_bind":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_bind", prog, nil)
		case sec == "tp/syscalls/sys_enter_mprotect":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_mprotect", prog, nil)
		case sec == "tp/syscalls/sys_enter_openat":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_openat", prog, nil)
		case sec == "kprobe/security_kernel_module_from_file":
			lnk, err = link.Kprobe("security_kernel_module_from_file", prog, nil)
		case sec == "kprobe/__x64_sys_finit_module":
			lnk, err = link.Kprobe("__x64_sys_finit_module", prog, nil)
		case sec == "kprobe/__x64_sys_init_module":
			lnk, err = link.Kprobe("__x64_sys_init_module", prog, nil)
		case sec == "kprobe/__x64_sys_bpf":
			lnk, err = link.Kprobe("__x64_sys_bpf", prog, nil)
		case sec == "kprobe/__x64_sys_ptrace":
			lnk, err = link.Kprobe("__x64_sys_ptrace", prog, nil)
		case sec == "kprobe/do_mount":
			lnk, err = link.Kprobe("do_mount", prog, nil)
		case sec == "kprobe/mprotect_fixup":
			lnk, err = link.Kprobe("mprotect_fixup", prog, nil)
		case sec == "kprobe/tcp_connect":
			lnk, err = link.Kprobe("tcp_connect", prog, nil)
		case sec == "kprobe/tcp_sendmsg":
			lnk, err = link.Kprobe("tcp_sendmsg", prog, nil)
		case sec == "kprobe/tcp_recvmsg":
			lnk, err = link.Kprobe("tcp_recvmsg", prog, nil)
		case sec == "kretprobe/tcp_recvmsg":
			lnk, err = link.Kretprobe("tcp_recvmsg", prog, nil)
		case sec == "kprobe/udp_sendmsg":
			lnk, err = link.Kprobe("udp_sendmsg", prog, nil)
		case sec == "kprobe/udp_recvmsg":
			lnk, err = link.Kprobe("udp_recvmsg", prog, nil)
		case sec == "tp/syscalls/sys_enter_socket":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_socket", prog, nil)
		case sec == "tp/syscalls/sys_enter_capset":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_capset", prog, nil)
		case sec == "tp/syscalls/sys_enter_pivot_root":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_pivot_root", prog, nil)
		case sec == "tp/syscalls/sys_enter_unshare":
			lnk, err = link.Tracepoint("syscalls", "sys_enter_unshare", prog, nil)
		case sec == "uprobe/SSL_read":
			// uprobe attach happens after the for-loop so we can
			// iterate the libssldiscover.Discover() results, which
			// may yield zero, one, or many targets.
			continue
		case sec == "uretprobe/SSL_read":
			continue
		default:
			b.status.SkippedPrograms++
			continue
		}
		if err != nil {
			b.status.SkippedPrograms++
			// Per-kernel symbols can be absent (e.g.,
			// security_kernel_module_from_file was renamed).
			// Skip the program and keep going — the rest of the
			// agent should not die over one missing kprobe.
			fmt.Fprintf(os.Stderr, "ebpf: skip %s (%s): %v\n", name, sec, err)
			continue
		}
		if lnk != nil {
			b.links = append(b.links, lnk)
			b.status.AttachedPrograms++
		}
	}

	// libssl uprobe attachment — best-effort across every
	// discovered TLS library on the host. Failures are logged
	// and skipped; xhelix never refuses to start because one
	// libssl is missing or unreadable.
	b.attachLibsslUprobes(coll, spec)
	if b.status.AttachedPrograms == 0 {
		return errors.New("ebpf: no telemetry programs attached")
	}
	if b.status.SkippedPrograms > 0 {
		b.status.Reason = appendHealthReason(b.status.Reason, fmt.Sprintf("partial coverage: %d programs skipped", b.status.SkippedPrograms))
	}

	// Start ringbuf reader
	eventsMap := coll.Maps["xh_events"]
	if eventsMap == nil {
		return errors.New("ebpf: xh_events map not found")
	}
	reader, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return fmt.Errorf("ringbuf reader: %w", err)
	}
	b.events = reader

	ctx, cancel := context.WithCancel(parent)
	b.cancel = cancel
	b.healthy.Store(true)
	b.readers.Add(1)
	go b.readLoop(ctx, reader)
	return nil
}

func (b *linuxBackend) readLoop(ctx context.Context, reader *ringbuf.Reader) {
	defer b.readers.Done()
	defer b.healthy.Store(false)
	for ctx.Err() == nil {
		rec, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			b.dropRingbuf.Add(1)
			b.readerFailed.Store(true)
			return
		}
		b.received.Add(1)
		ev, err := Decode(rec.RawSample)
		if err != nil {
			b.dropDecode.Add(1)
			continue
		}
		if ev.KernelIdentity != nil {
			ev.KernelIdentity.BootID = b.bootID
			ev.KernelIdentity.Observed = b.bootID != ""
		}
		b.last.Store(time.Now().UnixNano())
		select {
		case b.out <- ev:
		case <-ctx.Done():
			return
		default:
			b.dropConsumerFull.Add(1)
		}
	}
}

func ipToU64(s string) uint64 {
	// Simple IPv4 parser: pack into upper 4 bytes of uint64
	var ip [4]byte
	n, _ := fmt.Sscanf(s, "%d.%d.%d.%d", &ip[0], &ip[1], &ip[2], &ip[3])
	if n != 4 {
		return 0
	}
	return binary.BigEndian.Uint64([]byte{0, 0, 0, 0, ip[0], ip[1], ip[2], ip[3]})
}

// preflight verifies the kernel exposes BTF. BPF LSM is optional
// — tracepoints and kprobes work without it.
func preflight() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("ebpf preflight: BTF missing (/sys/kernel/btf/vmlinux): %w", err)
	}
	body, err := os.ReadFile("/sys/kernel/security/lsm")
	if err == nil && !contains(string(body), "bpf") {
		// warn only — LSM hooks will be skipped at attach time
		// tracepoints/kprobes still work
	}
	return nil
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// attachLibsslUprobes discovers libssl-class libraries on the
// host and attaches the up_ssl_read_entry / up_ssl_read_ret
// programs at the resolved symbol offsets. Failures are non-fatal.
func (b *linuxBackend) attachLibsslUprobes(coll *ebpf.Collection, spec *ebpf.CollectionSpec) {
	entry := coll.Programs["up_ssl_read_entry"]
	ret := coll.Programs["up_ssl_read_ret"]
	if entry == nil || ret == nil {
		b.recordCoverageGap(2, "TLS plaintext uprobe coverage unavailable: object lacks the SSL_read entry/return program pair")
		return
	}
	targets := libssldiscover.Discover(nil)
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "ebpf: no libssl-class library found; SSL_read uprobe disabled")
		b.recordCoverageGap(2, "TLS plaintext uprobe coverage unavailable: no supported libssl library found")
		return
	}
	attachedPairs := 0
	for _, tgt := range targets {
		exe, err := link.OpenExecutable(tgt.LibPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ebpf: open %s: %v\n", tgt.LibPath, err)
			b.recordCoverageGap(2, "TLS plaintext uprobe coverage incomplete: a discovered library could not be opened")
			continue
		}
		// Entry uprobe — captures buf+num at call time.
		l1, err := exe.Uprobe(tgt.Symbol, entry, &link.UprobeOptions{Address: tgt.Offset})
		if err != nil {
			fmt.Fprintf(os.Stderr, "ebpf: uprobe %s @ %s: %v\n", tgt.Symbol, tgt.LibPath, err)
			b.recordCoverageGap(2, "TLS plaintext uprobe coverage incomplete: SSL_read entry or return probe could not be attached")
			continue
		}
		b.links = append(b.links, l1)
		b.status.AttachedPrograms++
		// Return uprobe — reads bytes back when SSL_read returns.
		l2, err := exe.Uretprobe(tgt.Symbol, ret, &link.UprobeOptions{Address: tgt.Offset})
		if err != nil {
			fmt.Fprintf(os.Stderr, "ebpf: uretprobe %s @ %s: %v\n", tgt.Symbol, tgt.LibPath, err)
			b.recordCoverageGap(1, "TLS plaintext uprobe coverage incomplete: SSL_read return probe could not be attached")
			continue
		}
		b.links = append(b.links, l2)
		b.status.AttachedPrograms++
		attachedPairs++
		fmt.Fprintf(os.Stderr, "ebpf: attached %s @ %s +0x%x (%s)\n",
			tgt.Symbol, tgt.LibPath, tgt.Offset, tgt.Family)
	}
	if attachedPairs == 0 && len(targets) > 0 {
		b.recordCoverageGap(0, "TLS plaintext uprobe coverage unavailable: no discovered library had a complete SSL_read probe pair")
	}
}
