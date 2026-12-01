package baseline

import (
	"regexp"
	"strings"
	"time"

	"github.com/xhelix/xhelix/pkg/systemdroot"
)

// Phase L1 ("the brain"): per-(systemd unit, executable SHA-256) learning.
//
// Unit identity is derived ONLY from data the daemon reads from the kernel:
// the cgroup path of the acting PID (/proc/<pid>/cgroup, classified by
// pkg/cgroupclass in the pipeline) and the verified executable digest bound
// to the process generation at exec (pkg/pipeline enrichExecutableIdentity),
// or inherited across a kernel-observed fork. comm, argv, env and event tags
// never select the profile.
//
// This is deliberately a LOWER-ASSURANCE identity than signed workload intent:
// root in the host (or a process allowed to write cgroup.procs) can move a
// process into another unit's cgroup, and nothing here attests the binary's
// provenance beyond its digest. AuthenticatedSubject() stays false for unit
// subjects so the signed-intent scorer/review/seal path is not weakened.
const (
	UnitIdentitySource = "systemd_unit"
	UnitFidelity       = "process_observed"
	UnitConfidence     = "kernel_cgroup"
	// UnitAssuranceLabel is shown wherever unit profiles are rendered.
	UnitAssuranceLabel = "lower-assurance: kernel cgroup->systemd unit + verified exe sha256; no signed workload intent"
)

// Unit-learning skip reasons. Counted in Stats().UnitSkipped.
const (
	UnitSkipNoPID          = "no_pid"
	UnitSkipNoCgroup       = "cgroup_unavailable"
	UnitSkipUserSession    = "user_session"
	UnitSkipContainer      = "container"
	UnitSkipKernel         = "kernel_or_exited"
	UnitSkipNotSystemSlice = "not_system_slice"
	UnitSkipNotService     = "not_service_unit"
	UnitSkipSelf           = "xhelix_self"
	UnitSkipInvalidUnit    = "invalid_unit_name"
	UnitSkipNoDigest       = "exe_digest_unavailable"
	UnitSkipIgnored        = "ignored_binary"
	UnitSkipDisabled       = "unit_learning_disabled"
	// UnitSkipCageRootUnregistered: the process runs under the workload-cage
	// root (/xhelix.slice) in a slice no registered workload owns. It is not
	// learned under any other identity.
	UnitSkipCageRootUnregistered = "cage_root_unregistered"
	maxUnitNameBytes             = 256
	unitShaSourceExec            = "exec_bound"
	unitShaSourceForkInherit     = "fork_inherited"
	// UnitShaSourceProcBootstrap: digest of a process already running when
	// the daemon started, hashed through /proc/<pid>/exe and bound only
	// after its start time and cgroup matched the kernel event identity.
	UnitShaSourceProcBootstrap = "proc_bootstrap"
)

// UnitObservation is the pipeline's trusted, typed context for one event. It
// is passed as an argument (never read from Event.Tags) so sensor-supplied
// fields cannot select a unit or a flow direction.
type UnitObservation struct {
	// Kernel cgroup classification of the acting PID (pkg/cgroupclass).
	CGroupClass string // "system", "user", "container", "kernel", "unknown"
	Unit        string // classifier display unit; NOT used for identity
	CGroupPath  string

	// ExeSHA256 is the verified digest of the acting process generation.
	// Empty means unknown; the event is then skipped (never path-keyed).
	ExeSHA256 string
	// ShaSource is "exec_bound", "fork_inherited" or "proc_bootstrap".
	ShaSource string
	ExePath   string

	// RiskExclusion is the pipeline's risk verdict (BRP hard-deny, verify
	// suspicious, egress deny, IOC, DB volume anomaly ...). Attribution-only
	// exclusions are intentionally NOT included: unit learning has its own,
	// separately gated, lower-assurance identity.
	RiskExclusion string

	// Exec context (proc_spawn only).
	ParentSHA256 string
	ParentComm   string

	// File context (ebpf.file only). AssetClass from pkg/assetclass.
	AssetClass string
	// SecretClass from pkg/secrettaint.ClassifyEvent ("" when not a secret touch).
	SecretClass string

	// Flow context from pkg/connstate for ebpf.net records.
	FlowKnown   bool
	FlowInbound bool
	DNSName     string
	SNI         string

	// Phase L3: detector verdicts for THIS event (typed, from the
	// pipeline's own detector calls, never from tags) and the set of
	// detectors that were active (so "off" is distinguishable from
	// "saw nothing"). See unit_signals.go.
	Signals       UnitSignal
	SignalSources UnitSignal
}

// Workload-cage identity (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md, piece
// 2). A process whose kernel cgroup path lies in a REGISTERED workload's cage
// slice is learned under "workload:<name>" instead of a systemd unit name:
// instance units are not collapsed to their template there, and any unit or
// scope type below the slice counts (the cage covers the whole slice).
//
// A workload key can never equal a unit key: unit keys end in ".service" and
// a workload name cannot contain '.'.
const (
	WorkloadKeyPrefix = "workload:"
	// cageRootPrefix mirrors pkg/cageworkload.RootSlicePath + "/".
	cageRootPrefix = "/xhelix.slice/"
)

var workloadKeyPattern = regexp.MustCompile(`^workload:[a-z0-9][a-z0-9_]{0,47}$`)

// WorkloadResolver maps a kernel cgroup path to the name of the registered
// workload whose cage slice contains it (pkg/cageworkload.Registry). It must
// decide from the path alone.
type WorkloadResolver func(cgroupPath string) (name string, ok bool)

// InCageRoot reports whether a kernel cgroup path lies under the workload-cage
// root. Identity there is decided by the path alone, so consumers that
// pre-filter on the classifier's class must let these paths through.
func InCageRoot(cgroupPath string) bool { return strings.HasPrefix(cgroupPath, cageRootPrefix) }

// WorkloadKey is the learning key of a registered workload.
func WorkloadKey(name string) string { return WorkloadKeyPrefix + name }

// IsWorkloadKey reports whether s is a well-formed workload learning key.
func IsWorkloadKey(s string) bool { return workloadKeyPattern.MatchString(s) }

// UnitFromCgroupWith is UnitFromCgroup with workload-cage resolution first.
// The path decides, whatever the classifier's class: a registered workload's
// slice yields its workload key; any other cgroup under the cage root is
// skipped (never learned as a unit); everything else follows UnitFromCgroup.
func UnitFromCgroupWith(resolve WorkloadResolver, class, path string) (string, string) {
	if InCageRoot(path) {
		if resolve != nil {
			if name, ok := resolve(path); ok && IsWorkloadKey(WorkloadKey(name)) {
				return WorkloadKey(name), ""
			}
		}
		return "", UnitSkipCageRootUnregistered
	}
	return UnitFromCgroup(class, path)
}

// UnitFromCgroup maps a kernel cgroup classification to a learnable systemd
// service unit. The unit is parsed HERE from the kernel cgroup path (never
// taken from the classifier's display unit, which picks the LAST *.service
// segment): the path must be /system.slice/, then zero or more *.slice
// segments, then the unit — the first non-.slice segment — which must be a
// *.service. Deeper segments (a service's own sub-cgroups, e.g. a container
// runtime's delegated children) are ignored, so
// /system.slice/docker.service/nginx.service is docker.service.
//
// Instance units are collapsed to their template (getty@tty1.service ->
// getty@.service): instances share one binary + behaviour contract, and
// per-instance profiles would let instance names (often ids, ttys, users)
// grow profile cardinality without bound.
//
// Session scopes, user.slice, containers, init.scope and transient run-r*
// units are skipped with an explicit reason.
func UnitFromCgroup(class, path string) (string, string) {
	switch class {
	case "system":
	case "user":
		return "", UnitSkipUserSession
	case "container":
		return "", UnitSkipContainer
	case "kernel":
		return "", UnitSkipKernel
	default:
		return "", UnitSkipNoCgroup
	}
	const prefix = "/system.slice/"
	if !strings.HasPrefix(path, prefix) {
		return "", UnitSkipNotSystemSlice
	}
	unit := ""
	for _, seg := range strings.Split(path[len(prefix):], "/") {
		if seg == "" {
			return "", UnitSkipInvalidUnit
		}
		if strings.HasSuffix(seg, ".slice") {
			continue
		}
		unit = seg
		break
	}
	if unit == "" || !systemdroot.IsServiceUnit(unit) {
		return "", UnitSkipNotService
	}
	if len(unit) > maxUnitNameBytes || strings.ContainsAny(unit, "\x00\r\n\t /") || !cleanKey(unit) {
		return "", UnitSkipInvalidUnit
	}
	unit = UnitTemplate(unit)
	if unit == "xhelix.service" {
		return "", UnitSkipSelf
	}
	return unit, ""
}

// UnitTemplate collapses a systemd instance unit (name@instance.service) to
// its template (name@.service). Other names are returned unchanged.
func UnitTemplate(unit string) string {
	at := strings.IndexByte(unit, '@')
	if at < 0 || !strings.HasSuffix(unit, ".service") || at+1 >= len(unit)-len(".service") {
		return unit
	}
	return unit[:at+1] + ".service"
}

// UnitSubject is the profile identity of one (unit, executable digest).
func UnitSubject(unit, sha string) *Subject {
	return &Subject{Application: unit, Version: sha, IdentitySource: UnitIdentitySource, Fidelity: UnitFidelity, AttributionConfidence: UnitConfidence}
}

// IsUnitSubject reports whether a window belongs to unit learning.
func IsUnitSubject(s *Subject) bool {
	return s != nil && s.IdentitySource == UnitIdentitySource && !s.AuthenticatedIntent && s.Application != "" && s.Version != ""
}

// UnitProfileKey returns the canonical profile ID for (unit, sha).
func UnitProfileKey(unit, sha string) string {
	return ProfileKey(&Window{Binary: unit, Subject: UnitSubject(unit, sha)})
}

func hourEnd(h time.Time) time.Time { return h.Add(time.Hour) }
