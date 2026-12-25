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
	"syscall"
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

	scope scopeState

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

	lanes    *lanes        // consumer-side priority lanes (set in Start)
	kinds    kindStats     // per-record-kind reader accounting
	kernLow  atomic.Uint64 // LOW shed at kernel admission + LOW reserve failures
	kernHigh atomic.Uint64 // HIGH reserve failures (evasion signal)
	floodMu  sync.Mutex
	flood    *floodTracker

	dropRingbuf      atomic.Uint64  // ringbuf read error (incl. overflow/lost samples)
	dropConsumerFull atomic.Uint64  // downstream channel full — consumer too slow
	dropDecode       atomic.Uint64  // event decode failure
	forkRateLimited  atomic.Uint64  // fork events suppressed in-kernel by the per-CPU fork guard
	dnsRateLimited   atomic.Uint64  // DNS captures suppressed in-kernel by the per-CPU DNS guard
	dnsAdmission     atomic.Uint64  // DNS socket/context map admission failures
	fcgiPorts        []uint16       // ports written to xh_fcgi_ports (guarded by mu)
	unixIDs          *UnixIDSet     // P2b-F listener-identity allow set (nil = not armed)
	deferredUnix     []deferredProg // unix probes not attached yet (guarded by mu)
	unixOverSeen     map[uint64]uint64 // refused unix-connect reports already alerted per slice (scope refresh goroutine only)
	unixHiOverSeen   map[uint64]uint64 // same for refused host-authority look-alike reports
	unixProbes       string         // "eager", "lazy_pending", "lazy_attached" (guarded by mu)
	fc               *fcState       // P2b-G file-chain loader state (guarded by mu)
	dnsCapture       atomic.Bool    // xh_dnscap_cfg_map enabled the capture
	dnsAttrBroken    atomic.Bool    // a DNS-capture hook failed to attach (not n/a_no_ipv6) or lost its pair
	lineageABI       atomic.Bool    // a v3 (parent generation + PID namespace) header was decoded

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
	b.forkRateLimited.Store(0)
	b.dnsRateLimited.Store(0)
	b.dnsAdmission.Store(0)
	b.dnsCapture.Store(false)
	b.dnsAttrBroken.Store(false)
	b.lineageABI.Store(false)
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
	h.Programs = append([]sensors.ProgramHealth(nil), b.status.Programs...)
	h.Kinds = b.kinds.snapshot()
	h.ScopeMode, h.ScopeSlices, h.ScopedOut, h.ScopeInScope, h.ScopeWorkloads = b.scopeHealth()
	h.KernelLossKnown = b.readKernelCounters()
	h.ProcessAncestryAvailable = b.lineageABI.Load()
	if h.ProcessAncestryAvailable {
		h.ProcessAncestryReason = "v3 event header carries PID-namespace and parent-generation fields"
	} else {
		h.ProcessAncestryReason = "no v3 lineage event header decoded yet (object lacks PID-namespace and parent-generation fields, or no events); verified ancestry is omitted"
	}
	h.DropForkRateLimited = b.forkRateLimited.Load()
	h.DropDNSRateLimited = b.dnsRateLimited.Load()
	h.DropDNSAdmission = b.dnsAdmission.Load()
	h.DNSCapture = b.dnsCapture.Load()
	h.FCGI = b.readFCGIHealth()
	h.FileChain = b.readFileChainHealth()
	h.DNSAttrBroken = b.dnsAttrBroken.Load()
	h.Healthy = b.healthy.Load()
	h.DropRingbuf, h.DropConsumerFull, h.DropDecode = b.DropRingbuf(), b.DropConsumerFull(), b.DropDecode()
	h.SpawnArgvKernel, h.SpawnArgvProc, h.SpawnArgvUnavailable = SpawnArgvCounts()
	h.DropCount = b.Drops()
	h.EventsReceived = b.received.Load()
	h.KernelAttempts = b.kernelAttempts.Load()
	h.DropKernel = b.dropKernel.Load()
	h.DropKernelLow, h.DropKernelHigh = b.kernLow.Load(), b.kernHigh.Load()
	h.DropConsumerLow, h.DropConsumerHigh = b.dropConsumerLow(), b.dropConsumerHigh()
	h.HighPriorityDropsTotal = h.DropKernelHigh + h.DropConsumerHigh
	b.floodMu.Lock()
	if b.flood != nil {
		h.Flood = b.flood.snapshot()
	}
	b.floodMu.Unlock()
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
	if h.DropForkRateLimited > 0 {
		h.Reason = appendHealthReason(h.Reason, "fork rate guard suppressed fork events; fork-only process-tree nodes are incomplete")
	}
	if h.DropDNSRateLimited > 0 || h.DropDNSAdmission > 0 {
		h.Reason = appendHealthReason(h.Reason, "DNS capture suppressed or untracked some DNS traffic; DNS attribution is incomplete")
	}
	return h
}

func (b *linuxBackend) recordProgramHealth(name, hook, state, reason string) {
	for i := range b.status.Programs {
		if b.status.Programs[i].Name == name && b.status.Programs[i].Hook == hook {
			b.status.Programs[i].State = state
			b.status.Programs[i].Reason = reason
			return
		}
	}
	b.status.Programs = append(b.status.Programs, sensors.ProgramHealth{
		Name: name, Hook: hook, State: state, Reason: reason,
	})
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
	// Index 2 (fork rate guard) exists only in v3-lineage objects; older
	// objects have a 2-entry map and the lookup fails harmlessly.
	var forkLimited []uint64
	if err := m.Lookup(uint32(2), &forkLimited); err == nil {
		b.forkRateLimited.Store(sumPerCPU(forkLimited))
	}
	// Indices 3/4 (DNS capture guard / admission) exist only in L2.5 objects.
	var dnsLimited, dnsAdmission []uint64
	if err := m.Lookup(uint32(3), &dnsLimited); err == nil {
		b.dnsRateLimited.Store(sumPerCPU(dnsLimited))
	}
	if err := m.Lookup(uint32(4), &dnsAdmission); err == nil {
		b.dnsAdmission.Store(sumPerCPU(dnsAdmission))
	}
	b.readPriorityLoss(m)
	return true
}

// readPriorityLoss refreshes the per-class kernel loss from xh_reserve_stats
// indices 5 (LOW shed at admission), 6 (LOW reserve failure) and 7 (HIGH
// reserve failure). Older objects have a 5-entry map: the lookups fail and the
// per-class counters stay 0 (the aggregate DropKernel still counts).
func (b *linuxBackend) readPriorityLoss(m *ebpf.Map) (low, high uint64, ok bool) {
	var shed, lowFail, highFail []uint64
	if m.Lookup(uint32(5), &shed) != nil || m.Lookup(uint32(6), &lowFail) != nil || m.Lookup(uint32(7), &highFail) != nil {
		return 0, 0, false
	}
	low = sumPerCPU(shed) + sumPerCPU(lowFail)
	high = sumPerCPU(highFail)
	b.kernLow.Store(low)
	b.kernHigh.Store(high)
	return low, high, true
}

func (b *linuxBackend) floodWindow() time.Duration {
	if b.cfg.FloodWindow > 0 {
		return b.cfg.FloodWindow
	}
	return 5 * time.Second
}

func (b *linuxBackend) floodThreshold() uint64 {
	if b.cfg.FloodThreshold > 0 {
		return b.cfg.FloodThreshold
	}
	return 1000
}

func (b *linuxBackend) floodCooldown() time.Duration {
	if b.cfg.FloodCooldown > 0 {
		return b.cfg.FloodCooldown
	}
	return 30 * time.Second
}

// floodMonitor samples the LOW-shed counters once a second and raises the
// bounded flood alarm (floodTracker). It holds the map handle itself and is in
// the readers group, so it never races collection teardown or Stop's lock.
func (b *linuxBackend) floodMonitor(ctx context.Context, m *ebpf.Map) {
	defer b.readers.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			klow, khigh, _ := b.readPriorityLoss(m)
			b.floodMu.Lock()
			if b.flood != nil {
				b.flood.observe(now, klow, b.dropConsumerLow(), khigh+b.dropConsumerHigh())
			}
			b.floodMu.Unlock()
		}
	}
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
	return b.dropRingbuf.Load() + b.DropConsumerFull() + b.dropDecode.Load() + b.dropKernel.Load()
}
func (b *linuxBackend) DropRingbuf() uint64 { return b.dropRingbuf.Load() }

// DropConsumerFull is the aggregate of both consumer-side classes.
func (b *linuxBackend) DropConsumerFull() uint64 {
	n := b.dropConsumerFull.Load()
	if l := b.lanes; l != nil {
		n += l.dropLow.Load() + l.dropHigh.Load()
	}
	return n
}
func (b *linuxBackend) dropConsumerLow() uint64 {
	if l := b.lanes; l != nil {
		return l.dropLow.Load()
	}
	return 0
}
func (b *linuxBackend) dropConsumerHigh() uint64 {
	if l := b.lanes; l != nil {
		return l.dropHigh.Load()
	}
	return 0
}
func (b *linuxBackend) DropDecode() uint64 { return b.dropDecode.Load() }

// loadELF loads a compiled eBPF object and attaches programs.
func (b *linuxBackend) loadELF(parent context.Context, path string) error {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return fmt.Errorf("load spec: %w", err)
	}
	if err := validateObjectABI(spec); err != nil {
		return err
	}

	// Override map sizes from config
	if b.cfg.RingbufSizeMB > 0 {
		if m := spec.Maps["xh_events"]; m != nil {
			m.MaxEntries = uint32(b.cfg.RingbufSizeMB) * 1024 * 1024
		}
	}

	// Optional fork-guard override (const volatile in .rodata), applied only
	// when explicitly configured; the production default is unchanged.
	if b.cfg.ForkRatePerCPU > 0 {
		if err := spec.RewriteConstants(map[string]interface{}{"xh_fork_limit_override": b.cfg.ForkRatePerCPU}); err != nil {
			return fmt.Errorf("set fork rate limit: %w", err)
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
				b.recordProgramHealth(name, p.SectionName, "skipped", "BPF-LSM is not active in the kernel LSM chain")
				delete(spec.Programs, name)
			}
		}
	}

	// P2b-G: the file-chain hooks are fentry programs (bpf_d_path needs a
	// tracing program). A kernel without BTF/trampolines must not lose the rest
	// of the object: strip them up front, or retry once without them if the
	// load fails.
	b.fc = &fcState{}
	if !btfAvailable() {
		for _, sec := range stripFCPrograms(spec) {
			b.status.SkippedPrograms++
			b.recordProgramHealth("filechain", sec, "skipped", "no kernel BTF (/sys/kernel/btf/vmlinux): fentry hooks unavailable")
			b.fc.setHook(sec, "skipped: no kernel BTF")
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		if removed := stripFCPrograms(spec); len(removed) > 0 {
			var err2 error
			coll, err2 = ebpf.NewCollection(spec)
			if err2 == nil {
				for _, sec := range removed {
					b.status.SkippedPrograms++
					b.recordProgramHealth("filechain", sec, "skipped", "load failed, object reloaded without file-chain hooks: "+err.Error())
					b.fc.setHook(sec, "skipped: load failed")
				}
				err = nil
			}
		}
	}
	if err != nil {
		return fmt.Errorf("new collection: %w", err)
	}
	b.coll = coll
	for name, prog := range spec.Programs {
		b.recordProgramHealth(name, prog.SectionName, "loaded", "")
	}

	// Scoped collection must be armed BEFORE any program is attached, so no
	// out-of-scope event is ever emitted.
	if err := b.initScope(coll); err != nil {
		coll.Close()
		b.coll = nil
		return err
	}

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

	// Phase L2.5: enable the PID-attributed DNS capture only when configured.
	// Objects without the map simply have no DNS capture (reported false).
	if m := coll.Maps["xh_dnscap_cfg_map"]; m != nil && b.cfg.DNSCapture {
		cfgv := struct {
			Enabled    uint32
			RatePerCPU uint32
		}{Enabled: 1, RatePerCPU: b.cfg.DNSRatePerCPU}
		if err := m.Update(uint32(0), cfgv, ebpf.UpdateAny); err == nil {
			b.dnsCapture.Store(true)
		} else {
			b.status.Reason = appendHealthReason(b.status.Reason, "DNS capture could not be enabled: "+err.Error())
		}
	}

	// P2b-E: arm the FastCGI capture for the configured port set. The same set is
	// used by the pipeline, so the kernel gate and net_close handling cannot drift.
	if m := coll.Maps["xh_fcgi_ports"]; m != nil {
		ports := b.cfg.FCGIPorts
		if len(ports) == 0 {
			ports = []uint16{9000, 9001, 9002, 9003}
		}
		b.fcgiPorts = nil
		for _, port := range ports {
			if port == 0 {
				continue
			}
			if err := m.Update(port, uint8(1), ebpf.UpdateAny); err != nil {
				b.status.Reason = appendHealthReason(b.status.Reason, fmt.Sprintf("fastcgi port %d not armed: %v", port, err))
				continue
			}
			b.fcgiPorts = append(b.fcgiPorts, port)
		}
	}

	// P2b-F: arm the FastCGI AF_UNIX capture: resolve the configured listener
	// paths to socket inodes now and keep them fresh on a bounded timer.
	deferUnix := false
	if m := coll.Maps["xh_fcgi_unix_ids"]; m != nil && len(b.cfg.FCGIUnixPaths) > 0 {
		b.unixIDs = NewUnixIDSet(b.cfg.FCGIUnixPaths, bpfUnixIDMap{m, coll.Maps["xh_fcgi_unix_enabled"]})
		b.unixIDs.SetWorkerExes(b.cfg.FCGIWorkerExes)
		b.unixIDs.Refresh()
		// A host with no FastCGI-over-unix listener must not pay a kprobe +
		// kretprobe on EVERY unix stream recv/send (dbus, systemd, docker.sock):
		// the three programs are loaded but attached only once a listener is
		// resolved (and then kept).
		deferUnix = b.unixIDs.Armed() == 0
		b.unixProbes = "eager"
		if deferUnix {
			b.unixProbes = "lazy_pending"
		}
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
	secStates := map[string]string{} // section -> attach state (for kprobe/kretprobe pairing)
	var moveHooks []deferredProg     // cgroup-move: tracepoint + kprobe fallback
	for name, prog := range coll.Programs {
		ps := spec.Programs[name]
		if ps == nil {
			b.status.SkippedPrograms++
			b.recordProgramHealth(name, "", "skipped", "program has no ELF spec")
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
		case sec == "raw_tp/sched_process_fork":
			lnk, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_fork", Program: prog})
		case sec == "kretprobe/inet_csk_accept":
			lnk, err = link.Kretprobe("inet_csk_accept", prog, recvRetprobeOpts)
		case sec == "kprobe/tcp_connect":
			lnk, err = link.Kprobe("tcp_connect", prog, nil)
		case sec == "kprobe/tcp_sendmsg":
			lnk, err = link.Kprobe("tcp_sendmsg", prog, nil)
		case sec == "kprobe/tcp_close":
			lnk, err = link.Kprobe("tcp_close", prog, nil)
		case sec == "kprobe/udp_destroy_sock":
			lnk, err = link.Kprobe("udp_destroy_sock", prog, nil)
		case sec == "kprobe/udpv6_destroy_sock":
			lnk, err = link.Kprobe("udpv6_destroy_sock", prog, nil)
		case sec == "kretprobe/tcp_sendmsg":
			lnk, err = link.Kretprobe("tcp_sendmsg", prog, recvRetprobeOpts)
		case sec == "kprobe/tcp_recvmsg":
			lnk, err = link.Kprobe("tcp_recvmsg", prog, nil)
		case sec == "kretprobe/tcp_recvmsg":
			lnk, err = link.Kretprobe("tcp_recvmsg", prog, recvRetprobeOpts)
		case isUnixSection(sec) && deferUnix:
			b.deferredUnix = append(b.deferredUnix, deferredProg{name: name, sec: sec, prog: prog})
			b.recordProgramHealth(name, sec, "loaded", "deferred: attaches when a FastCGI unix listener is first resolved")
			continue
		case isUnixSection(sec):
			lnk, err = linkUnix(sec, prog)
		case sec == "kprobe/udp_sendmsg":
			lnk, err = link.Kprobe("udp_sendmsg", prog, nil)
		case sec == "kprobe/udp_recvmsg":
			lnk, err = link.Kprobe("udp_recvmsg", prog, nil)
		case sec == "kretprobe/udp_sendmsg":
			lnk, err = link.Kretprobe("udp_sendmsg", prog, recvRetprobeOpts)
		case sec == "kretprobe/udp_recvmsg":
			lnk, err = link.Kretprobe("udp_recvmsg", prog, recvRetprobeOpts)
		case sec == "kprobe/udpv6_sendmsg":
			lnk, err = link.Kprobe("udpv6_sendmsg", prog, nil)
		case sec == "kprobe/udpv6_recvmsg":
			lnk, err = link.Kprobe("udpv6_recvmsg", prog, nil)
		case sec == "kretprobe/udpv6_recvmsg":
			lnk, err = link.Kretprobe("udpv6_recvmsg", prog, recvRetprobeOpts)
		case sec == "kretprobe/udpv6_sendmsg":
			// P2b-B: UDPv6 byte accounting (return side of udpv6_sendmsg).
			lnk, err = link.Kretprobe("udpv6_sendmsg", prog, recvRetprobeOpts)
		case isFCSection(sec):
			if !b.cfg.FileChain.Enabled {
				b.recordProgramHealth(name, sec, "skipped", "sensors.filechain.enabled is false")
				b.fc.setHook(sec, "skipped: disabled")
				continue
			}
			lnk, err = attachTracing(prog)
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
		case sec == "tp/cgroup/cgroup_attach_task", sec == "kprobe/cgroup_attach_task":
			// One report, two possible hooks: the stable tracepoint is the
			// primary and the kprobe (a static function: it can be inlined or
			// renamed) only a fallback, so they are decided together after
			// the loop and never both attached (that would double-report).
			moveHooks = append(moveHooks, deferredProg{name: name, sec: sec, prog: prog})
			continue
		case sec == "tp/cgroup/cgroup_mkdir":
			// Puts a registered slice in scope at creation (scoped mode only;
			// it emits nothing in host mode, so there a missing tracepoint
			// loses no coverage). In scoped mode a failure is a skipped
			// program: coverage incomplete, and the slice-creation blind
			// window falls back to the userspace refresh interval.
			lnk, err = link.Tracepoint("cgroup", "cgroup_mkdir", prog, nil)
			if err != nil && b.cfg.ScopeSlices == nil {
				b.recordProgramHealth(name, sec, "not_loaded", "scoped-mode hook; tracepoint unavailable: "+err.Error())
				continue
			}
		case sec == "kprobe/security_unix_stream_connect", sec == "kprobe/security_unix_may_send":
			// Scoped-mode reports of a workload process connecting to a bound
			// unix socket (XH_EV_UNIX_CONNECT). In host mode the program would
			// emit nothing, so it is not attached at all (no per-send kprobe
			// cost on every datagram of the host). In SCOPED mode a failure
			// falls through to the skipped-program path (coverage incomplete).
			if b.cfg.ScopeSlices == nil {
				b.recordProgramHealth(name, sec, "not_loaded", "scoped-mode hook; not attached in host mode")
				continue
			}
			lnk, err = link.Kprobe(strings.TrimPrefix(sec, "kprobe/"), prog, nil)
		case sec == "kprobe/cgroup_post_fork":
			// Scoped-mode reports of a workload process moving a task to
			// another cgroup (by writing cgroup.procs, or by starting a child
			// there with CLONE_INTO_CGROUP). They emit nothing in host mode,
			// so there a kernel without the symbol loses no coverage and the
			// program is recorded as not loaded. In SCOPED mode a failure
			// falls through to the normal path below: it is counted as a
			// skipped program, which marks the sensor's coverage incomplete
			// (and every shadow-gate window with it). Scope is fixed at
			// start, so it cannot be switched on later behind this check.
			lnk, err = link.Kprobe(strings.TrimPrefix(sec, "kprobe/"), prog, nil)
			if err != nil && b.cfg.ScopeSlices == nil {
				b.recordProgramHealth(name, sec, "not_loaded", "scoped-mode hook; kernel symbol unavailable: "+err.Error())
				continue
			}
		case isEnforcementOnlySection(sec):
			// The XDP drop program ships in the same object but is an
			// enforcement hook the loader deliberately never attaches; it is not
			// observation coverage, so it must not count as a skipped program
			// (that made every host look partially covered, and the 7-day shadow
			// gate treats any skipped program as an incomplete window).
			b.recordProgramHealth(name, sec, "not_loaded", "enforcement-only program, not part of observation coverage")
			continue
		default:
			b.status.SkippedPrograms++
			b.recordProgramHealth(name, sec, "skipped", "hook section is not supported by the loader")
			continue
		}
		if err != nil {
			skipped, state, reason, broken := classifyAttachFailure(sec, err, b.cfg.DNSCapture, ipv6Present())
			if skipped {
				b.status.SkippedPrograms++
			}
			if broken {
				b.dnsAttrBroken.Store(true)
			}
			secStates[sec] = state
			b.recordProgramHealth(name, sec, state, reason)
			if state == stateNAIPv6 {
				continue
			}
			// Per-kernel symbols can be absent (e.g.,
			// security_kernel_module_from_file was renamed).
			// Skip the program and keep going — the rest of the
			// agent should not die over one missing kprobe.
			if isFCSection(sec) {
				b.fc.setHook(sec, "skipped: "+err.Error())
			}
			fmt.Fprintf(os.Stderr, "ebpf: skip %s (%s): %v\n", name, sec, err)
			continue
		}
		if lnk != nil {
			b.links = append(b.links, lnk)
			b.status.AttachedPrograms++
			secStates[sec] = "attached"
			b.recordProgramHealth(name, sec, "attached", "")
			if isFCSection(sec) {
				b.fc.setHook(sec, "attached")
			}
		}
	}
	b.attachCgroupMoveHooks(moveHooks)
	if b.cfg.DNSCapture {
		if bad := dnsPairMismatches(secStates); len(bad) > 0 {
			b.dnsAttrBroken.Store(true)
			for _, m := range bad {
				b.status.SkippedPrograms++
				b.status.Reason = appendHealthReason(b.status.Reason, "dns capture: "+m)
				fmt.Fprintf(os.Stderr, "ebpf: dns capture: %s\n", m)
			}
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
	// P2b-G: arm the written-inode tracker (config + class directories) before
	// the reader starts; its refresh loop stops with the sensor.
	b.armFileChain(ctx, coll)
	b.healthy.Store(true)
	b.lanes = newLanes(b.out, 0)
	if b.cfg.ScopeSlices != nil {
		// Scoped collection: back-pressure, never drop (see lanes.block).
		b.lanes.block, b.lanes.stop = true, ctx.Done()
	}
	b.floodMu.Lock()
	b.flood = newFloodTracker(b.floodWindow(), b.floodThreshold(), b.floodCooldown())
	b.floodMu.Unlock()
	b.kernLow.Store(0)
	b.kernHigh.Store(0)
	b.readers.Add(1)
	go func() { defer b.readers.Done(); b.lanes.run(ctx) }()
	if m := coll.Maps["xh_reserve_stats"]; m != nil {
		b.readers.Add(1)
		go b.floodMonitor(ctx, m)
	}
	b.readers.Add(1)
	go b.readLoop(ctx, reader)
	if b.cfg.ScopeSlices != nil {
		b.readers.Add(1)
		go b.scopeRefreshLoop(ctx)
	}
	if b.unixIDs != nil {
		if deferUnix {
			b.unixIDs.onArm = b.attachDeferredUnix
		}
		b.readers.Add(1)
		go b.unixRefreshLoop(ctx, b.unixIDs)
	}
	return nil
}

// deferredProg is a loaded program whose attach waits for the first listener.
type deferredProg struct {
	name, sec string
	prog      *ebpf.Program
}

func isUnixSection(sec string) bool {
	return sec == "kprobe/unix_stream_recvmsg" || sec == "kretprobe/unix_stream_recvmsg" || sec == "kprobe/unix_stream_sendmsg"
}

func linkUnix(sec string, prog *ebpf.Program) (link.Link, error) {
	switch sec {
	case "kprobe/unix_stream_recvmsg":
		return link.Kprobe("unix_stream_recvmsg", prog, nil)
	case "kretprobe/unix_stream_recvmsg":
		return link.Kretprobe("unix_stream_recvmsg", prog, recvRetprobeOpts)
	case "kprobe/unix_stream_sendmsg":
		return link.Kprobe("unix_stream_sendmsg", prog, nil)
	}
	return nil, fmt.Errorf("not a unix section: %s", sec)
}

// attachDeferredUnix attaches the unix probes the first time a FastCGI unix
// listener resolves. All or nothing is not required: the programs that attached
// are recorded as attached and kept, the rest stay deferred and are retried on
// the next refresh (an error is returned until every one is attached).
func (b *linuxBackend) attachDeferredUnix() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var remaining []deferredProg
	var first error
	for _, d := range b.deferredUnix {
		lnk, err := linkUnix(d.sec, d.prog)
		if err != nil {
			b.recordProgramHealth(d.name, d.sec, "skipped", "lazy attach failed: "+err.Error())
			remaining = append(remaining, d)
			if first == nil {
				first = err
			}
			continue
		}
		b.links = append(b.links, lnk)
		b.status.AttachedPrograms++
		b.recordProgramHealth(d.name, d.sec, "attached", "attached lazily on the first FastCGI unix listener")
	}
	b.deferredUnix = remaining
	if first == nil {
		b.unixProbes = "lazy_attached"
	}
	return first
}

// bpfUnixKey mirrors struct xh_unix_key in all.bpf.c.
type bpfUnixKey struct {
	Ino uint64
	Dev uint32
	_   uint32
}

// bpfUnixIDMap adapts the xh_fcgi_unix_ids / xh_fcgi_unix_enabled BPF maps to
// unixIDMap.
type bpfUnixIDMap struct{ m, enabled *ebpf.Map }

func (u bpfUnixIDMap) Put(id UnixID) error {
	return u.m.Update(bpfUnixKey{Ino: id.Ino, Dev: id.Dev}, uint8(1), ebpf.UpdateAny)
}
func (u bpfUnixIDMap) Delete(id UnixID) error {
	return u.m.Delete(bpfUnixKey{Ino: id.Ino, Dev: id.Dev})
}
func (u bpfUnixIDMap) SetEnabled(on bool) error {
	if u.enabled == nil {
		return errors.New("object has no xh_fcgi_unix_enabled map")
	}
	v := uint32(0)
	if on {
		v = 1
	}
	return u.enabled.Update(uint32(0), v, ebpf.UpdateAny)
}

// unixRefreshLoop re-resolves the FastCGI unix listener paths on a bounded
// timer (a php-fpm restart creates a new socket file with a new inode).
func (b *linuxBackend) unixRefreshLoop(ctx context.Context, set *UnixIDSet) {
	defer b.readers.Done()
	d := b.cfg.FCGIUnixRefresh
	if d <= 0 {
		d = 10 * time.Second
	}
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			set.Refresh()
		case <-set.Kick():
			// A worker master was exec'd: its socket appears shortly after, so a
			// short bounded burst (not one refresh) catches it.
			for _, wait := range []time.Duration{0, 250 * time.Millisecond, time.Second, 3 * time.Second} {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				set.Refresh()
			}
		}
	}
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
		rk, _ := rawKind(rec.RawSample)
		slot := kindSlot(rk)
		b.kinds.recv[slot].Add(1)
		low := isLowPriorityRecord(rec.RawSample)
		if low && !b.lanes.lowAdmissible() {
			// Shed before decoding: the consumer is already behind and this is
			// a bulk kind; HIGH events keep their reserved headroom.
			b.lanes.dropLow.Add(1)
			b.kinds.shed[slot].Add(1)
			continue
		}
		ev, err := Decode(rec.RawSample)
		if err != nil {
			b.dropDecode.Add(1)
			continue
		}
		if b.unixIDs != nil && ev.Tags["kind"] == "proc_spawn" && quickWorkerHint(ev.Image) {
			b.unixIDs.NoteExec(ev.Image) // a FastCGI worker master started: refresh the allow set now
		}
		if ev.KernelIdentity != nil {
			ev.KernelIdentity.BootID = b.bootID
			ev.KernelIdentity.Observed = b.bootID != ""
			if ev.KernelIdentity.PIDNamespaceID != 0 {
				b.lineageABI.Store(true)
			}
		}
		b.last.Store(time.Now().UnixNano())
		if low {
			if b.lanes.offerLow(ev) {
				b.kinds.shed[slot].Add(1)
			}
		} else if b.lanes.offerHigh(ev) {
			b.kinds.dropped[slot].Add(1)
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
		b.recordProgramHealth("up_ssl_read_entry", "uprobe/SSL_read", "skipped", "object lacks the SSL_read entry/return program pair")
		b.recordProgramHealth("up_ssl_read_ret", "uretprobe/SSL_read", "skipped", "object lacks the SSL_read entry/return program pair")
		b.recordCoverageGap(2, "TLS plaintext uprobe coverage unavailable: object lacks the SSL_read entry/return program pair")
		return
	}
	targets := libssldiscover.Discover(nil)
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "ebpf: no libssl-class library found; SSL_read uprobe disabled")
		b.recordCoverageGap(2, "TLS plaintext uprobe coverage unavailable: no supported libssl library found")
		b.recordProgramHealth("up_ssl_read_entry", "uprobe/SSL_read", "skipped", "no supported libssl library found")
		b.recordProgramHealth("up_ssl_read_ret", "uretprobe/SSL_read", "skipped", "no supported libssl library found")
		return
	}
	attachedPairs := 0
	entryAttached, returnAttached := false, false
	var failureReason string
	for _, tgt := range targets {
		exe, err := link.OpenExecutable(tgt.LibPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ebpf: open %s: %v\n", tgt.LibPath, err)
			b.recordCoverageGap(2, "TLS plaintext uprobe coverage incomplete: a discovered library could not be opened")
			failureReason = "a discovered libssl library could not be opened"
			continue
		}
		// Entry uprobe — captures buf+num at call time.
		l1, err := exe.Uprobe(tgt.Symbol, entry, &link.UprobeOptions{Address: tgt.Offset})
		if err != nil {
			fmt.Fprintf(os.Stderr, "ebpf: uprobe %s @ %s: %v\n", tgt.Symbol, tgt.LibPath, err)
			b.recordCoverageGap(2, "TLS plaintext uprobe coverage incomplete: SSL_read entry or return probe could not be attached")
			failureReason = "SSL_read entry probe could not be attached"
			continue
		}
		b.links = append(b.links, l1)
		b.status.AttachedPrograms++
		entryAttached = true
		// Return uprobe — reads bytes back when SSL_read returns.
		l2, err := exe.Uretprobe(tgt.Symbol, ret, &link.UprobeOptions{Address: tgt.Offset})
		if err != nil {
			fmt.Fprintf(os.Stderr, "ebpf: uretprobe %s @ %s: %v\n", tgt.Symbol, tgt.LibPath, err)
			b.recordCoverageGap(1, "TLS plaintext uprobe coverage incomplete: SSL_read return probe could not be attached")
			failureReason = "SSL_read return probe could not be attached"
			continue
		}
		b.links = append(b.links, l2)
		b.status.AttachedPrograms++
		returnAttached = true
		attachedPairs++
		fmt.Fprintf(os.Stderr, "ebpf: attached %s @ %s +0x%x (%s)\n",
			tgt.Symbol, tgt.LibPath, tgt.Offset, tgt.Family)
	}
	if entryAttached {
		b.recordProgramHealth("up_ssl_read_entry", "uprobe/SSL_read", "attached", "")
	} else {
		b.recordProgramHealth("up_ssl_read_entry", "uprobe/SSL_read", "skipped", failureReason)
	}
	if returnAttached {
		b.recordProgramHealth("up_ssl_read_ret", "uretprobe/SSL_read", "attached", "")
	} else {
		b.recordProgramHealth("up_ssl_read_ret", "uretprobe/SSL_read", "skipped", failureReason)
	}
	if attachedPairs == 0 && len(targets) > 0 {
		b.recordCoverageGap(0, "TLS plaintext uprobe coverage unavailable: no discovered library had a complete SSL_read probe pair")
	}
}

// recvRetprobeOpts raises the kretprobe instance pool for the recv returns
// (default maxactive is small): a missed return loses a DNS answer and
// leaves a stale xh_dns_recv_ctx entry (the BPF side drops + counts it). It is
// also used for the inet_csk_accept and the tcp/udp/udpv6 sendmsg returns: a
// missed accept return loses the flow's connect/accept origin (the flow later
// turns up as unknown), a missed send return loses sent-byte accounting.
// The count of missed instances (kprobe nmissed) is NOT surfaced: it is not
// readable through the cilium/ebpf perf-event kprobe attach without a
// privileged tracefs / bpf_link_info path (see the P2b-B review report).
var recvRetprobeOpts = &link.KprobeOptions{RetprobeMaxActive: 4096}

const stateNAIPv6 = "n/a_no_ipv6"

// ipv6Present reports whether the host has IPv6 at all.
func ipv6Present() bool {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		return false
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
		return false
	}
	return true
}

// dnsCaptureSections are the hooks whose loss breaks PID-attributed DNS
// capture; the udpv6 ones are optional when the host has no IPv6.
var dnsCaptureSections = map[string]bool{
	"kprobe/tcp_sendmsg": true, "kprobe/udp_sendmsg": true, "kprobe/udpv6_sendmsg": true,
	"kprobe/tcp_recvmsg": true, "kretprobe/tcp_recvmsg": true,
	"kprobe/udp_recvmsg": true, "kretprobe/udp_recvmsg": true,
	"kprobe/udpv6_recvmsg": true, "kretprobe/udpv6_recvmsg": true,
}

var dnsOptionalIPv6Sections = map[string]bool{
	"kprobe/udpv6_sendmsg": true, "kprobe/udpv6_recvmsg": true, "kretprobe/udpv6_recvmsg": true,
	"kretprobe/udpv6_sendmsg": true, "kprobe/udpv6_destroy_sock": true,
}

// dnsProbePairs are kprobe/kretprobe sections that must attach together.
var dnsProbePairs = [][2]string{
	{"kprobe/tcp_recvmsg", "kretprobe/tcp_recvmsg"},
	{"kprobe/udp_recvmsg", "kretprobe/udp_recvmsg"},
	{"kprobe/udpv6_recvmsg", "kretprobe/udpv6_recvmsg"},
}

func symbolAbsent(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "not found") || strings.Contains(m, "no such file")
}

// classifyAttachFailure decides how a failed attach is reported. An absent
// udpv6 symbol on a host without IPv6 is "n/a_no_ipv6" (not a skip, no
// degradation). Any other failure is a skip; for a DNS-capture hook it also
// marks DNS attribution broken (it can no longer be trusted).
func classifyAttachFailure(sec string, err error, dnsCapture, ipv6 bool) (skipped bool, state, reason string, dnsBroken bool) {
	if dnsOptionalIPv6Sections[sec] && symbolAbsent(err) && !ipv6 {
		return false, stateNAIPv6, "IPv6 is not present on this host; optional hook not needed", false
	}
	return true, "skipped", err.Error(), dnsCapture && dnsCaptureSections[sec]
}

// dnsPairMismatches reports kprobe/kretprobe pairs where exactly one side
// attached (the n/a state counts as not attached).
func dnsPairMismatches(states map[string]string) []string {
	var out []string
	for _, p := range dnsProbePairs {
		a, b := states[p[0]] == "attached", states[p[1]] == "attached"
		if a != b {
			out = append(out, fmt.Sprintf("%s attached=%v but %s attached=%v: attribution unreliable", p[0], a, p[1], b))
		}
	}
	return out
}

// readFCGIHealth reads the kernel FastCGI framing counters. nil when the
// object has no such map. Caller holds b.mu.
func (b *linuxBackend) readFCGIHealth() *sensors.FCGIHealth {
	if b.coll == nil {
		return nil
	}
	m := b.coll.Maps["xh_fcgi_stats"]
	if m == nil {
		return nil
	}
	read := func(i uint32) uint64 {
		var v []uint64
		if err := m.Lookup(i, &v); err != nil {
			return 0
		}
		return sumPerCPU(v)
	}
	h := &sensors.FCGIHealth{
		Ports:             append([]uint16(nil), b.fcgiPorts...),
		ContentSkip:       read(0),
		BeginLookalike:    read(1),
		Desync:            read(2),
		DesyncSkip:        read(3),
		BeginRefused:      read(4),
		EndRefused:        read(5),
		ParamsTrunc:       read(6),
		FrameAdmit:        read(7),
		UnixServerRecv:    read(8),
		UnixClientCapture: read(9),
		UnixClientRefused: read(10),
	}
	if b.unixIDs != nil {
		h.UnixPaths, h.UnixMapErrors, h.UnixRefreshes = b.unixIDs.Status()
		h.UnixRefreshTriggers, h.UnixRefreshTriggersSuppressed = b.unixIDs.Triggers()
		h.UnixProbes = b.unixProbes
	}
	return h
}
