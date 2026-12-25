// Package ebpf is xhelix's kernel-eBPF sensor plane.
//
// The package compiles on every platform; eBPF programs are loaded
// and attached only on Linux. Non-Linux builds use a stub backend
// that emits no events, so cross-builds (e.g., for developer Macs)
// stay clean.
package ebpf

import (
	"context"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// EventKind mirrors the kernel-side enum.
//
// Low 31-bit kind values and the legacy header prefix remain stable.
// Bit 31 explicitly marks the v2 generation header; unmarked objects retain
// their original payload offsets. New event types add new low-bit values.
type EventKind uint32

// These constants MUST match enum xh_event_kind in
// sensors/ebpf/progs/all.bpf.c. Drift between the two ends
// silently corrupts event decoding — the verifier won't catch it.
const (
	KindProcSpawn   EventKind = 1
	KindProcExit    EventKind = 2
	KindProcCred    EventKind = 3
	KindFileOpen    EventKind = 4
	KindNetConnect  EventKind = 5
	KindNetBind     EventKind = 6
	KindModLoad     EventKind = 7
	KindBPFSyscall  EventKind = 8
	KindPtrace      EventKind = 9
	KindMount       EventKind = 10
	KindMprotectRWX EventKind = 11
	// reserved for future expansion (must stay aligned with C)
	KindCanaryFail   EventKind = 12
	KindInodePerm    EventKind = 13
	KindSetxattr     EventKind = 14
	KindNetICMP      EventKind = 15
	KindNetRawSock   EventKind = 16
	KindCapSet       EventKind = 17
	KindPivotRoot    EventKind = 18
	KindUnshare      EventKind = 19
	KindSSLRead      EventKind = 20
	KindNetBytes     EventKind = 22
	KindProcScrape   EventKind = 23
	KindDBQuery      EventKind = 24
	KindFCGIRequest  EventKind = 25
	KindNetClose     EventKind = 26
	KindNetUDPClose  EventKind = 27
	KindNetAccept    EventKind = 28
	KindProcFork     EventKind = 29
	KindDNSQuery     EventKind = 30
	KindDNSAnswer    EventKind = 31
	KindFCGICtl      EventKind = 32
	KindFCGIUnix     EventKind = 33
	KindFileWrite    EventKind = 34
	KindFileTaintHit EventKind = 35
	// KindCgroupMove: a process of a registered workload moved a task to
	// another cgroup (scoped mode only).
	KindCgroupMove EventKind = 36
	// KindUnixConnect: a process of a registered workload connected (or sent) to
	// a bound unix socket (scoped mode only).
	KindUnixConnect EventKind = 37
)

// String returns a stable, lowercase token for the kind.
func (k EventKind) String() string {
	switch k {
	case KindProcSpawn:
		return "proc_spawn"
	case KindProcExit:
		return "proc_exit"
	case KindProcCred:
		return "proc_cred"
	case KindFileOpen:
		return "file_open"
	case KindNetConnect:
		return "net_connect"
	case KindNetBind:
		return "net_bind"
	case KindModLoad:
		return "mod_load"
	case KindBPFSyscall:
		return "bpf_syscall"
	case KindPtrace:
		return "ptrace"
	case KindMount:
		return "mount"
	case KindMprotectRWX:
		return "mprotect_rwx"
	case KindCanaryFail:
		return "canary_fail"
	case KindInodePerm:
		return "inode_perm"
	case KindSetxattr:
		return "setxattr"
	case KindNetICMP:
		return "net_icmp"
	case KindNetRawSock:
		return "net_raw_sock"
	case KindCapSet:
		return "cap_set"
	case KindCgroupMove:
		return "cgroup_move"
	case KindUnixConnect:
		return "unix_connect"
	case KindPivotRoot:
		return "pivot_root"
	case KindUnshare:
		return "unshare"
	case KindSSLRead:
		return "ssl_read"
	case KindNetBytes:
		return "net_bytes"
	case KindProcScrape:
		return "proc_scrape"
	case KindDBQuery:
		return "db_query"
	case KindFCGIRequest:
		return "fcgi_request"
	case KindNetClose:
		return "net_close"
	case KindNetUDPClose:
		return "net_udp_close"
	case KindNetAccept:
		return "net_accept"
	case KindProcFork:
		return "proc_fork"
	case KindDNSQuery:
		return "dns_query"
	case KindDNSAnswer:
		return "dns_answer"
	case KindFCGICtl:
		return "fcgi_ctl"
	case KindFCGIUnix:
		return "fcgi_unix"
	case KindFileWrite:
		return "file_write"
	case KindFileTaintHit:
		return "file_taint_hit"
	}
	return "unknown"
}

// Backend is the platform-specific implementation surface.
//
// On Linux it loads, attaches, and reads eBPF programs. On other
// OSes it is a no-op stub. Decoded events are pushed onto out.
type Backend interface {
	Start(ctx context.Context, out chan<- model.Event) error
	Stop(ctx context.Context) error
	Healthy() bool
	Drops() uint64
	DropRingbuf() uint64
	DropConsumerFull() uint64
	DropDecode() uint64
}

// Config carries operator-tunable knobs.
type Config struct {
	// ObjectPath overrides discovery. An explicit path never falls back.
	ObjectPath    string
	RingbufSizeMB uint
	// ScopeSlices, when non-nil, switches the sensor to scoped collection:
	// the kernel emits events ONLY for processes inside one of the returned
	// cage-slice cgroup directories (absolute cgroup-v2 paths, each at depth
	// 2 below the cgroup root: <root>/xhelix.slice/xhelix-<name>.slice).
	// It is called at start and every ScopeRefresh (default 2s). A registered
	// slice that is created (or recreated) later is put in scope by the kernel
	// AT CREATION (cgroup_mkdir hook, matched by name), so a process started in
	// it at once is seen; the refresh keeps the name table and the accounting
	// in step and picks up registry changes within one interval, and is the
	// only mechanism if that hook cannot attach (reported as a skipped
	// program). nil = host-wide collection.
	// With scoping on and no slice present, nothing is collected.
	ScopeSlices  func() []string
	ScopeRefresh time.Duration
	// NoCgroupMoveKprobe makes the cgroup-move kprobe unavailable, so the
	// loader takes its tracepoint fallback. For proving that fallback only.
	NoCgroupMoveKprobe bool
	// FloodWindow/FloodThreshold/FloodCooldown tune the flood-shed alarm:
	// raise it when >= FloodThreshold LOW-priority events were shed within
	// FloodWindow, at most once per FloodCooldown. Zero = 5s / 1000 / 30s.
	FloodWindow    time.Duration
	FloodThreshold uint64
	FloodCooldown  time.Duration
	WatchPaths     []string
	BadIPs         []string
	SelfPID        uint32
	// DeepCapture turns on the EO.5c gated payload peek (QUIC long-header
	// on udp/443) by setting the xh_deepcapture map after load. Default
	// false → the in-kernel peek is a no-op.
	DeepCapture bool
	// DNSCapture enables the Phase L2.5 PID-attributed DNS query/answer
	// capture (XH_EV_DNS_QUERY/ANSWER) by setting xh_dnscap_cfg_map after
	// load. False leaves the in-kernel capture a no-op.
	DNSCapture bool
	// DNSRatePerCPU caps DNS capture events per second per CPU in the
	// kernel (0 = the object's default, 2048). Suppressed captures are
	// counted in Health.DropDNSRateLimited.
	DNSRatePerCPU uint32
	// FCGIPorts is the FastCGI server port set the kernel capture is armed for
	// (written to xh_fcgi_ports at load; the pipeline uses the same set). Empty
	// selects the default 9000-9003 (config.FCGIPorts normalises upstream).
	FCGIPorts []uint16
	// FCGIUnixPaths are the FastCGI AF_UNIX listener paths (globs allowed,
	// resolved in userspace to listener socket-file inodes and pushed to
	// xh_fcgi_unix_ids; refreshed every FCGIUnixRefresh). Empty = no unix
	// capture armed.
	FCGIUnixPaths []string
	// FCGIUnixRefresh is the glob re-resolution period (0 = 10s).
	FCGIUnixRefresh time.Duration
	// FCGIWorkerExes are canonical exe path globs (filepath.Match on the whole
	// path) of FastCGI worker masters (php-fpm...). The exec of one triggers an
	// immediate, rate-limited allow-set refresh besides the timer. Empty = none.
	FCGIWorkerExes []string
	// ForkRatePerCPU overrides the kernel fork-event guard (events per
	// second per CPU). 0 keeps the object's production default (4096); it
	// exists so tests can lower it and observe the guard trip.
	ForkRatePerCPU uint32
	// FileChain arms the P2b-G written-inode tracker (download -> write -> exec).
	FileChain FileChainConfig
}

// FileChainConfig configures the kernel file-chain tracker.
type FileChainConfig struct {
	// Enabled arms the in-kernel tracker (xh_fc_cfg). false leaves every
	// file-chain program a one-array-lookup no-op.
	Enabled bool
	// MaxAge is the in-kernel entry TTL (0 = 24h).
	MaxAge time.Duration
	// ClassDirs are directory glob patterns (resolved to directory inodes in
	// userspace, at most 16 patterns / 1024 directories) whose subtrees are the
	// droppable locations. A file with an exec bit is tracked in any location.
	ClassDirs []string
	// Refresh is the glob re-resolution period (0 = 30s).
	Refresh time.Duration
	// ReaderExeGlobs are the canonical interpreter/copier image globs; their
	// inodes are armed in xh_fc_reader_exes and a plain READ hit is emitted only
	// for those readers (exec/mmap-exec hits always are). Empty = no prefilter.
	ReaderExeGlobs []string
}
