// Package sensors defines the contract every observation source
// must satisfy, plus the Phase-0 reference heartbeat sensor.
//
// Phase-1+ sensors (eBPF, FIM, decoys, NetIDS, identity, memory) all
// implement Sensor and emit normalised model.Event values.
package sensors

import (
	"context"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Sensor is the interface every observation source implements.
//
// Start must be idempotent and return promptly; long-running work
// goes in a goroutine that exits when ctx is cancelled. Stop must
// also be idempotent and complete within a few seconds.
type Sensor interface {
	Name() string
	Start(ctx context.Context, out chan<- model.Event) error
	Stop(ctx context.Context) error
	Health() Health
}

// Health describes a sensor's current operational state.
// ScopeWorkload is one workload's kernel-side event accounting.
type ScopeWorkload struct {
	Slice   string // cage-slice cgroup directory
	Emitted uint64 // events written to the ring for this workload
	Lost    uint64 // events of this workload the kernel could not write
	// LostBytes: flow bytes (net_bytes deltas) the kernel could not report at
	// the end of a flow. Their events are also counted in Lost.
	LostBytes uint64
	// FlowFallback: byte reports that bypassed the in-kernel flow aggregation
	// because the flow table was full or this workload held its share of it.
	// Each is a per-call event, bounded by the workload's ring fairness budget.
	FlowFallback uint64
}

type Health struct {
	Healthy   bool
	Reason    string
	DropCount uint64
	LastEvent time.Time

	// Scoped collection (eBPF sensor). ScopeMode is "host" (everything) or
	// "workloads" (only processes in a registered cage slice). ScopeSlices is
	// the number of slices currently in scope; ScopedOut counts events of
	// out-of-scope processes that the kernel did not emit (filtering, never
	// loss); ScopeInScope counts in-scope reserve attempts.
	ScopeMode    string
	ScopeSlices  int
	ScopedOut    uint64
	ScopeInScope uint64
	// ScopeWorkloads is the exact per-workload event accounting in scoped
	// mode, cumulative since the sensor started. In that mode the consumer
	// applies back-pressure and never drops, so Lost is the workload's total
	// event loss and Emitted is what the daemon must have received.
	ScopeWorkloads []ScopeWorkload

	// Telemetry attachment details. Empty for sensors without kernel programs.
	ObjectPath       string
	AttachedPrograms int
	SkippedPrograms  int
	EventsReceived   uint64
	KernelAttempts   uint64
	DropKernel       uint64
	KernelLossKnown  bool
	// ProcessAncestryAvailable is true only when the kernel event ABI
	// provides enough authenticated generation data to verify parent edges.
	// False means callers must treat process-tree ancestry as incomplete.
	ProcessAncestryAvailable bool
	ProcessAncestryReason    string
	// DropForkRateLimited counts fork events the kernel-side per-CPU fork
	// guard suppressed (fork-only processes missing from the process tree).
	DropForkRateLimited uint64
	// DropDNSRateLimited / DropDNSAdmission count Phase L2.5 DNS captures
	// the kernel suppressed (per-CPU DNS rate guard) or could not track
	// (socket/context map admission). They are NOT part of DropCount (they
	// lose DNS attribution, not behaviour events): consumers clear the
	// dns_attribution bit on any increase.
	DropDNSRateLimited uint64
	DropDNSAdmission   uint64
	// FCGI is the kernel FastCGI framing/port state (P2b-E): ports the capture
	// is armed for and the per-reason framing counters. nil when the object
	// has no FastCGI capture.
	FCGI *FCGIHealth
	// FileChain is the kernel written-inode map state and counters (P2b-G).
	// nil when the object has no file-chain programs.
	FileChain *FileChainHealth
	// DNSCapture is true when the DNS capture was enabled in the kernel.
	DNSCapture bool
	// DNSAttrBroken is true when a DNS-capture hook failed to attach for a
	// reason other than "IPv6 absent" (or a kprobe attached without its
	// kretprobe / the reverse): DNS attribution cannot be trusted and
	// consumers treat it as degraded.
	DNSAttrBroken bool

	// Drop breakdown by cause (eBPF sensor; other sensors leave these 0).
	// DropCount remains the combined total for backward compatibility.
	DropRingbuf      uint64
	DropConsumerFull uint64
	DropDecode       uint64
	// Per-priority loss (eBPF sensor). LOW = bulk kinds shed first (file
	// write/taint-hit, fork, net bytes, SSL read, net close); HIGH = everything
	// else (exec, connect, accept, module/ptrace/bpf/mount, DNS, ...). The
	// aggregate counters above include all four. DropKernelLow also counts LOW
	// events shed at kernel admission (ring more than half full).
	DropKernelLow    uint64
	DropKernelHigh   uint64
	DropConsumerLow  uint64
	DropConsumerHigh uint64
	// HighPriorityDropsTotal is the evasion signal: every HIGH event lost in
	// the kernel ring or in the consumer lane. Zero means no flood-then-exec
	// loss was observed; it is not a proof of completeness.
	HighPriorityDropsTotal uint64
	// Flood is the bounded flood-shed alarm state (nil when not tracked).
	Flood *FloodHealth
	// SpawnArgv* count proc_spawn records by where their argv came from: the
	// kernel capture at exec time, the /proc fallback (only works while the
	// process is alive), or nowhere (the process exited first and the object
	// has no kernel capture / the kernel read failed).
	SpawnArgvKernel      uint64
	SpawnArgvProc        uint64
	SpawnArgvUnavailable uint64
	Programs             []ProgramHealth
	// Kinds is the per-record-kind ring-buffer accounting at the Go reader:
	// how many records of each kind arrived and how many were shed or dropped
	// by the consumer lanes. It answers "which kind is flooding" without
	// guessing. Only kinds seen at least once are listed.
	Kinds []KindCount
}

// KindCount is one record kind's reader-side accounting (cumulative).
type KindCount struct {
	Kind     string `json:"kind"`
	Received uint64 `json:"received"`
	Shed     uint64 `json:"shed"`    // LOW records shed before/at the consumer channel
	Dropped  uint64 `json:"dropped"` // HIGH records lost (lane exhausted)
}

// FloodAlarm describes one flood-shed alarm: how many LOW-priority events were
// shed within the window, split by where.
type FloodAlarm struct {
	At              time.Time `json:"at"`
	WindowSeconds   float64   `json:"window_seconds"`
	ShedLow         uint64    `json:"shed_low"`
	ShedKernelLow   uint64    `json:"shed_kernel_low"`
	ShedConsumerLow uint64    `json:"shed_consumer_low"`
	HighDropsTotal  uint64    `json:"high_priority_drops_total"`
}

// FloodHealth is the alarm counter plus the most recent alarm. Alarms are
// rate-limited (one per cooldown); Suppressed counts those withheld.
type FloodHealth struct {
	Alarms        uint64     `json:"alarms"`
	Suppressed    uint64     `json:"suppressed"`
	WindowSeconds float64    `json:"window_seconds"`
	Threshold     uint64     `json:"threshold"`
	Last          FloodAlarm `json:"last"`
}

// ProgramHealth reports the current state of one kernel hook or probe.
// State is one of loaded, attached, or skipped; Reason is populated when
// the requested hook could not be attached or was deliberately unavailable.
type ProgramHealth struct {
	Name   string `json:"name"`
	Hook   string `json:"hook"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// FCGIHealth reports the kernel FastCGI capture: the armed port set and the
// framing counters (refusals are counted, never guessed).
type FCGIHealth struct {
	Ports []uint16 `json:"ports"`
	// ContentSkip: recvs consumed as record content/padding and never parsed as
	// headers. BeginLookalike: ...of which began like a BEGIN_REQUEST header (a
	// forged or coincidental header inside a request body). Desync: framing lost
	// (nothing parsed until END/close/new socket). EndRefused: a send tail that
	// looked like END_REQUEST but was not at a response record boundary.
	ContentSkip    uint64 `json:"content_skip"`
	BeginLookalike uint64 `json:"begin_lookalike_skipped"`
	Desync         uint64 `json:"desync"`
	DesyncSkip     uint64 `json:"desync_skipped_recvs"`
	BeginRefused   uint64 `json:"begin_refused"`
	EndRefused     uint64 `json:"end_refused"`
	ParamsTrunc    uint64 `json:"params_truncated"`
	FrameAdmit     uint64 `json:"frame_admit_failed"`

	// P2b-F AF_UNIX capture. UnixPaths is the per-path arming state of the last
	// refresh (Armed = the listener inode is in the kernel allow set);
	// UnixServerRecv counts recvs on a worker socket whose listener is armed,
	// UnixClientCaptures client BEGIN+PARAMS heads captured, and
	// UnixClientRefused gated client writes that did not frame as BEGIN+PARAMS.
	UnixPaths         []FCGIUnixPath `json:"unix_paths,omitempty"`
	UnixMapErrors     uint64         `json:"unix_map_errors"`
	UnixRefreshes     uint64         `json:"unix_refreshes"`
	UnixServerRecv    uint64         `json:"unix_server_recvs"`
	UnixClientCapture uint64         `json:"unix_client_captures"`
	UnixClientRefused uint64         `json:"unix_client_refused"`
	// UnixProbes reports how the unix_stream_{recv,send}msg probes are attached:
	// "eager" (a listener was resolved at start), "lazy_pending" (not attached
	// yet: no listener resolved, so dbus/systemd/docker.sock traffic runs NO
	// xhelix program), "lazy_attached" (attached on the first resolved listener
	// and kept), or "unavailable".
	UnixProbes string `json:"unix_probes"`
	// UnixRefreshTriggers counts allow-set refreshes triggered by the exec of a
	// configured FastCGI worker exe (besides the timer); suppressed ones were
	// rate-limited.
	UnixRefreshTriggers           uint64 `json:"unix_refresh_triggers"`
	UnixRefreshTriggersSuppressed uint64 `json:"unix_refresh_triggers_suppressed"`
}

// FCGIUnixPath is one resolved FastCGI unix listener.
type FCGIUnixPath struct {
	Pattern string `json:"pattern"`
	Path    string `json:"path,omitempty"`
	Ino     uint64 `json:"ino,omitempty"`
	Dev     uint32 `json:"dev,omitempty"`
	Armed   bool   `json:"armed"`
}

// FileChainHealth reports the P2b-G kernel written-inode tracker: whether it
// is armed, the droppable-class directory set, and the in-kernel counters.
// Every counter is cumulative since load; none ever carries a path.
type FileChainHealth struct {
	// Armed: the config map says enabled AND the open hook attached (never
	// merely "the config map was written").
	Armed bool `json:"armed"`
	// Degraded: armed or not, at least one of the three fentry hooks is not
	// attached; DegradedReason names each missing hook and the blind spot it
	// leaves (chmod-only, mmap-exec, or everything).
	Degraded       bool   `json:"degraded"`
	DegradedReason string `json:"degraded_reason,omitempty"`
	// Hooks maps each hook to its attach state (attached/skipped + reason).
	Hooks map[string]string `json:"hooks"`
	// MaxAgeSeconds is the in-kernel entry TTL.
	MaxAgeSeconds uint64 `json:"max_age_seconds"`
	// Classes lists the class directory patterns by class index; ClassDirs is
	// how many directory inodes are armed in the kernel set.
	Classes   []FileChainClass `json:"classes"`
	ClassDirs int              `json:"class_dirs_armed"`
	// MapEntries counts the live xh_written_inodes entries (cap MapCapacity).
	MapEntries  int `json:"map_entries"`
	MapCapacity int `json:"map_capacity"`
	// ProtectedEntries counts the live xh_fc_protected entries (exec-bit /
	// chmod+x files; never LRU-evicted, bounded, TTL-cleaned).
	ProtectedEntries  int `json:"protected_entries"`
	ProtectedCapacity int `json:"protected_capacity"`
	// PlainEvictionsEstimate: plain-LRU keys inserted minus promoted minus live
	// = removed by the kernel LRU (an estimate; the kernel does not count them).
	PlainEvictionsEstimate uint64 `json:"plain_lru_evictions_estimate"`
	// ReaderFilter: read hits are emitted only for readers whose exe inode is in
	// xh_fc_reader_exes (ReaderExeInodes of them); MountClassDirs: mount roots
	// armed under class directories.
	ReaderFilter    bool `json:"reader_prefilter"`
	ReaderExeInodes int  `json:"reader_exe_inodes"`
	MountClassDirs  int  `json:"mount_class_dirs_armed"`
	// InsertsTotal minus MapEntries is an ESTIMATE of LRU evictions
	// (+ age-expired entries that were replaced).
	Counters map[string]uint64 `json:"counters"`
	// ClassWrites[i] counts entry inserts/changes whose class index is i;
	// index 255 (exec-bit/chmod outside any class) is reported as "other".
	ClassWrites []uint64 `json:"class_writes"`
	ClassOther  uint64   `json:"class_writes_other"`
	Refreshes   uint64   `json:"class_refreshes"`
	MapErrors   uint64   `json:"class_map_errors"`
}

// FileChainClass is one configured droppable-location pattern.
type FileChainClass struct {
	Index   int      `json:"index"`
	Pattern string   `json:"pattern"`
	Dirs    []string `json:"dirs,omitempty"`
}
