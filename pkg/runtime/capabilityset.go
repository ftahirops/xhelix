// Package runtime exposes a CapabilitySet — xhelix's runtime
// inventory of "what can this binary actually do on this host right
// now?" The planner consults it before emitting an ActionPlan so the
// plan only contains actions that will actually execute. Missing
// capabilities convert to explicit CapabilityWarnings — never silent
// degradation.
//
// See REFACTOR_ROADMAP.md §2.2 for the type contract and §6 rule #3
// (no silent degradation) for the design motivation.
package runtime

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/decision"
)

// CapabilitySet is the runtime inventory. Zero value is "nothing
// works" — callers must Discover() before reading.
type CapabilitySet struct {
	mu sync.RWMutex

	// Discovery metadata
	DiscoveredAt time.Time `json:"discovered_at"`
	Kernel       string    `json:"kernel,omitempty"`
	GOOS         string    `json:"goos"`

	// Kernel features — gates the most powerful actions.
	EBPFLoaded     bool `json:"ebpf_loaded"`      // ebpf-progs.o loaded successfully
	BPFLSM         bool `json:"bpf_lsm"`          // kernel cmdline has lsm=...,bpf
	HasNFTables    bool `json:"has_nftables"`     // nft executable is present; does not imply permission to change rules
	HasNetAdmin    bool `json:"has_net_admin"`    // effective CAP_NET_ADMIN in the current process
	HasCgroupV2    bool `json:"has_cgroup_v2"`    // /sys/fs/cgroup is cgroup2
	HasUserNS      bool `json:"has_user_ns"`      // unprivileged user namespaces enabled
	BPFSendSignal  bool `json:"bpf_send_signal"`  // kernel ≥ 5.3 bpf_send_signal helper
	BPFOverrideRet bool `json:"bpf_override_ret"` // BPF_FUNC_override_return available

	// xhelix subsystems — gates application-layer actions.
	NetbanReady          bool `json:"netban_ready"`
	CgroupIsolationReady bool `json:"cgroup_isolation_ready"`
	QuarantineReady      bool `json:"quarantine_ready"`
	RemediateReady       bool `json:"remediate_ready"`
	SnapshotReady        bool `json:"snapshot_ready"`
	MemscanReady         bool `json:"memscan_ready"`
	TarpitReady          bool `json:"tarpit_ready"`

	// Operator infrastructure
	BastionCount  int  `json:"bastion_count"`   // healthy bastion IPs reachable
	OffHostMirror bool `json:"off_host_mirror"` // evidence chain replicated off-host
	WebAuthnReady bool `json:"webauthn_ready"`

	// Configaudit — knobs that were Witnessed (i.e. wired to code).
	// Per REFACTOR_ROADMAP.md §6 rule #6: this contract is preserved
	// across the refactor. Empty means "audit not run yet".
	WitnessedKnobs map[string]bool `json:"witnessed_knobs,omitempty"`

	// Free-form notes from the discovery probes; populated by Discover().
	Notes []string `json:"notes,omitempty"`

	// Dimensions records the actual assurance available for each protected
	// behavior dimension. An absent row means unknown. Readiness booleans above
	// are implementation probes; they must not be mistaken for proof that a
	// workload can be attributed or an effect independently verified.
	Dimensions map[Dimension]DimensionCapability `json:"dimensions,omitempty"`
}

// Dimension names the resource or operation surface whose behavior xhelix
// assesses. The closed vocabulary prevents capability reports from silently
// inventing dimensions with different semantics.
type Dimension string

const (
	DimensionExecution Dimension = "execution"
	DimensionNetwork   Dimension = "network"
	DimensionFiles     Dimension = "files"
	DimensionDatabase  Dimension = "database"
	DimensionSecrets   Dimension = "secrets"
	DimensionIdentity  Dimension = "identity"
)

// Assurance is deliberately tri-state. Unknown is not unavailable, and
// partial support never becomes a positive enforcement claim.
type Assurance string

const (
	AssuranceUnknown     Assurance = "unknown"
	AssuranceUnavailable Assurance = "unavailable"
	AssurancePartial     Assurance = "partial"
	AssuranceAvailable   Assurance = "available"
)

// DimensionCapability describes five separate claims for one behavior
// dimension. Evidence IDs point to the subsystem's evidence/audit records;
// this type does not manufacture evidence merely because a caller marks a
// capability available.
type DimensionCapability struct {
	Observable              CapabilityClaim `json:"observable"`
	Attributable            CapabilityClaim `json:"attributable"`
	Detectable              CapabilityClaim `json:"detectable"`
	DeniableBeforeEffect    CapabilityClaim `json:"deniable_before_effect"`
	EffectIndependentlySeen CapabilityClaim `json:"effect_independently_verified"`
	Source                  string          `json:"source,omitempty"`
	Blockers                []string        `json:"blockers,omitempty"`
	UpdatedAt               time.Time       `json:"updated_at,omitempty"`
}

// CapabilityClaim attaches evidence to one assurance axis so evidence for
// observation cannot accidentally support unrelated attribution or denial.
type CapabilityClaim struct {
	State       Assurance `json:"state"`
	EvidenceIDs []string  `json:"evidence_ids,omitempty"`
	Reason      string    `json:"reason,omitempty"`
}

var dimensions = map[Dimension]struct{}{
	DimensionExecution: {}, DimensionNetwork: {}, DimensionFiles: {},
	DimensionDatabase: {}, DimensionSecrets: {}, DimensionIdentity: {},
}

// SetDimensionCapability records a source-backed capability assessment. A
// positive state requires a source and at least one evidence reference; this
// enforces traceability but does not attest that the referenced record is
// truthful or sufficient. That remains a subsystem/assurance obligation.
func (c *CapabilitySet) SetDimensionCapability(d Dimension, v DimensionCapability) error {
	if c == nil {
		return errors.New("runtime: nil capability set")
	}
	if _, ok := dimensions[d]; !ok {
		return fmt.Errorf("runtime: unsupported capability dimension %q", d)
	}
	claims := []CapabilityClaim{v.Observable, v.Attributable, v.Detectable, v.DeniableBeforeEffect, v.EffectIndependentlySeen}
	for _, claim := range claims {
		state := claim.State
		if state != AssuranceUnknown && state != AssuranceUnavailable && state != AssurancePartial && state != AssuranceAvailable {
			return fmt.Errorf("runtime: invalid assurance state %q", state)
		}
		if state != AssuranceUnknown && strings.TrimSpace(v.Source) == "" {
			return errors.New("runtime: assessed capability requires a source")
		}
		if (state == AssuranceAvailable || state == AssurancePartial) && len(claim.EvidenceIDs) == 0 {
			return errors.New("runtime: available/partial capability requires claim-specific evidence IDs")
		}
		if len(claim.EvidenceIDs) > 64 || len(claim.Reason) > 512 || strings.ContainsAny(claim.Reason, "\x00\r\n") {
			return errors.New("runtime: capability evidence limit exceeded")
		}
		for _, id := range claim.EvidenceIDs {
			if strings.TrimSpace(id) == "" || len(id) > 256 || strings.ContainsAny(id, "\x00\r\n") {
				return errors.New("runtime: invalid capability evidence ID")
			}
		}
	}
	if len(v.Blockers) > 64 {
		return errors.New("runtime: capability blocker limit exceeded")
	}
	for _, b := range v.Blockers {
		if strings.TrimSpace(b) == "" || len(b) > 512 || strings.ContainsAny(b, "\x00\r\n") {
			return errors.New("runtime: invalid capability blocker")
		}
	}
	v.Source = strings.TrimSpace(v.Source)
	for i := range claims {
		claims[i].EvidenceIDs = append([]string(nil), claims[i].EvidenceIDs...)
	}
	v.Observable, v.Attributable, v.Detectable = claims[0], claims[1], claims[2]
	v.DeniableBeforeEffect, v.EffectIndependentlySeen = claims[3], claims[4]
	v.Blockers = append([]string(nil), v.Blockers...)
	v.UpdatedAt = time.Now().UTC()
	c.set(func() {
		if c.Dimensions == nil {
			c.Dimensions = make(map[Dimension]DimensionCapability)
		}
		c.Dimensions[d] = v
	})
	return nil
}

// New returns an empty CapabilitySet. Caller must Discover() before
// using it for planning decisions.
func New() *CapabilitySet {
	return &CapabilitySet{
		GOOS:           runtime.GOOS,
		WitnessedKnobs: map[string]bool{},
	}
}

// Discover probes the host for capabilities. Safe to call
// concurrently with reads (uses mu). Probes are deliberately cheap
// and side-effect-free — they read /proc, stat() binaries, and check
// existing subsystem state. Anything that requires actually running a
// command (e.g. nft list ruleset) is not done here.
func (c *CapabilitySet) Discover() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.DiscoveredAt = time.Now().UTC()
	c.Notes = c.Notes[:0]

	if runtime.GOOS != "linux" {
		c.Notes = append(c.Notes, "non-linux: all linux-specific capabilities false")
		return
	}

	c.Kernel = readKernelVersion()

	// Kernel features. Each probe is best-effort.
	c.HasCgroupV2 = isCgroupV2()
	c.HasNFTables = binaryExists("/usr/sbin/nft") || binaryExists("/sbin/nft")
	c.HasNetAdmin = hasEffectiveCapability(12) // CAP_NET_ADMIN
	c.HasUserNS = readBoolSysctl("/proc/sys/kernel/unprivileged_userns_clone", true)
	c.BPFLSM = kernelHasBPFLSM()

	// Helper availability gated by kernel version. bpf_send_signal
	// landed in 5.3; bpf_override_return is build-time CONFIG.
	if kernelAtLeast(c.Kernel, 5, 3) {
		c.BPFSendSignal = true
	}
	// bpf_stats_enabled is unrelated to BPF_FUNC_override_return. Keep this
	// capability false until a verifier-load probe can establish the helper.
	c.BPFOverrideRet = false
	c.Notes = append(c.Notes, "BPF override-return helper is not verifier-probed; reported unavailable")

	// Subsystem readiness — set by the daemon at start via Mark*.
	// Discover() doesn't flip these; they default false and become
	// true when each subsystem's constructor succeeds.
}

// Mark{Name} setters — called by the daemon as each subsystem
// initializes successfully. Keeps the discovery code simple (it
// can't know whether netban's bootstrap really worked) while still
// keeping CapabilitySet authoritative.

func (c *CapabilitySet) MarkEBPFLoaded()           { c.set(func() { c.EBPFLoaded = true }) }
func (c *CapabilitySet) MarkNetbanReady()          { c.set(func() { c.NetbanReady = true }) }
func (c *CapabilitySet) MarkCgroupIsolationReady() { c.set(func() { c.CgroupIsolationReady = true }) }
func (c *CapabilitySet) MarkQuarantineReady()      { c.set(func() { c.QuarantineReady = true }) }
func (c *CapabilitySet) MarkRemediateReady()       { c.set(func() { c.RemediateReady = true }) }
func (c *CapabilitySet) MarkSnapshotReady()        { c.set(func() { c.SnapshotReady = true }) }
func (c *CapabilitySet) MarkMemscanReady()         { c.set(func() { c.MemscanReady = true }) }
func (c *CapabilitySet) MarkTarpitReady()          { c.set(func() { c.TarpitReady = true }) }
func (c *CapabilitySet) MarkWebAuthnReady()        { c.set(func() { c.WebAuthnReady = true }) }
func (c *CapabilitySet) MarkOffHostMirror()        { c.set(func() { c.OffHostMirror = true }) }
func (c *CapabilitySet) SetBastionCount(n int) {
	c.set(func() { c.BastionCount = n })
}
func (c *CapabilitySet) RecordWitness(key string) {
	c.set(func() {
		if c.WitnessedKnobs == nil {
			c.WitnessedKnobs = map[string]bool{}
		}
		c.WitnessedKnobs[key] = true
	})
}

func (c *CapabilitySet) set(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

// CanExecute returns the list of warnings for actions in the plan
// whose required capability is missing. An empty slice means the
// plan can execute end-to-end with the current capability set.
//
// The planner uses this BEFORE emitting a plan: warnings either
// downgrade the plan or attach as ActionPlan.CapabilityWarnings so
// the executor doesn't silently skip.
func (c *CapabilitySet) CanExecute(p *decision.ActionPlan) []string {
	if p == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	var warnings []string

	require := func(have bool, action, missing string) {
		if !have {
			warnings = append(warnings, fmt.Sprintf("%s requires %s", action, missing))
		}
	}

	if p.Snapshot {
		require(c.SnapshotReady, "snapshot", "pkg/snapshot ready")
	}
	if p.Memscan {
		require(c.MemscanReady, "memscan", "pkg/memscan ready")
	}
	if p.SuspendProcess {
		// SIGSTOP is just a syscall; only "ready" means the dispatcher
		// has a process-resolver registered.
		require(c.QuarantineReady, "suspend_process", "pkg/quarantine ready")
	}
	if p.IsolateCgroup {
		require(c.CgroupIsolationReady, "isolate_cgroup", "verified workload-scoped isolation backend")
		require(c.HasCgroupV2, "isolate_cgroup", "cgroup v2")
		require(c.HasNFTables, "isolate_cgroup", "nftables binary")
		require(c.HasNetAdmin, "isolate_cgroup", "effective CAP_NET_ADMIN")
		require(c.QuarantineReady, "isolate_cgroup", "pkg/quarantine ready")
	}
	if p.BanRemoteIP {
		require(c.NetbanReady, "ban_remote_ip", "pkg/netban ready")
		require(c.HasNFTables, "ban_remote_ip", "nftables binary")
		require(c.HasNetAdmin, "ban_remote_ip", "effective CAP_NET_ADMIN")
	}
	if p.Tarpit {
		require(c.TarpitReady, "tarpit", "pkg/tarpit ready")
		require(c.HasNFTables, "tarpit", "nftables binary")
		require(c.HasNetAdmin, "tarpit", "effective CAP_NET_ADMIN")
	}
	if p.IsolateHost {
		// Host isolation is the most dangerous action — needs ALL of
		// the operator infrastructure.
		require(c.BastionCount >= 2, "isolate_host", "BastionCount>=2")
		require(c.OffHostMirror, "isolate_host", "off-host evidence mirror")
		require(c.NetbanReady, "isolate_host", "pkg/netban ready")
		require(c.HasNetAdmin, "isolate_host", "effective CAP_NET_ADMIN")
	}
	if p.RemediateFile {
		require(c.RemediateReady, "remediate_file", "pkg/remediate ready")
	}
	if p.RequireStepUp {
		require(c.WebAuthnReady, "require_step_up", "WebAuthn endpoint live")
	}

	return warnings
}

// AnnotatePlan attaches the missing-capability warnings to the plan
// instead of returning them. Per REFACTOR_ROADMAP.md §6 rule #3 —
// warnings must travel with the plan so the executor can surface
// them to operators.
func (c *CapabilitySet) AnnotatePlan(p *decision.ActionPlan) {
	for _, w := range c.CanExecute(p) {
		p.CapabilityWarnings = append(p.CapabilityWarnings, w)
	}
}

// ErrMissingCapability is returned when the planner refuses to emit
// a plan because critical capabilities are missing.
var ErrMissingCapability = errors.New("decision: required capability missing")

// SnapshotData is the lock-free view of a CapabilitySet — safe to
// JSON-marshal and pass across goroutines.
type SnapshotData struct {
	CgroupIsolationReady bool                              `json:"cgroup_isolation_ready"`
	DiscoveredAt         time.Time                         `json:"discovered_at"`
	Kernel               string                            `json:"kernel,omitempty"`
	GOOS                 string                            `json:"goos"`
	EBPFLoaded           bool                              `json:"ebpf_loaded"`
	BPFLSM               bool                              `json:"bpf_lsm"`
	HasNFTables          bool                              `json:"has_nftables"`
	HasNetAdmin          bool                              `json:"has_net_admin"`
	HasCgroupV2          bool                              `json:"has_cgroup_v2"`
	HasUserNS            bool                              `json:"has_user_ns"`
	BPFSendSignal        bool                              `json:"bpf_send_signal"`
	BPFOverrideRet       bool                              `json:"bpf_override_ret"`
	NetbanReady          bool                              `json:"netban_ready"`
	QuarantineReady      bool                              `json:"quarantine_ready"`
	RemediateReady       bool                              `json:"remediate_ready"`
	SnapshotReady        bool                              `json:"snapshot_ready"`
	MemscanReady         bool                              `json:"memscan_ready"`
	TarpitReady          bool                              `json:"tarpit_ready"`
	BastionCount         int                               `json:"bastion_count"`
	OffHostMirror        bool                              `json:"off_host_mirror"`
	WebAuthnReady        bool                              `json:"webauthn_ready"`
	WitnessedKnobs       map[string]bool                   `json:"witnessed_knobs,omitempty"`
	Notes                []string                          `json:"notes,omitempty"`
	Dimensions           map[Dimension]DimensionCapability `json:"dimensions,omitempty"`
}

// Snapshot returns a lock-free copy safe to JSON-marshal.
func (c *CapabilitySet) Snapshot() SnapshotData {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := SnapshotData{
		CgroupIsolationReady: c.CgroupIsolationReady,
		DiscoveredAt:         c.DiscoveredAt, Kernel: c.Kernel, GOOS: c.GOOS,
		EBPFLoaded: c.EBPFLoaded, BPFLSM: c.BPFLSM,
		HasNFTables: c.HasNFTables, HasNetAdmin: c.HasNetAdmin, HasCgroupV2: c.HasCgroupV2,
		HasUserNS: c.HasUserNS, BPFSendSignal: c.BPFSendSignal,
		BPFOverrideRet:  c.BPFOverrideRet,
		NetbanReady:     c.NetbanReady,
		QuarantineReady: c.QuarantineReady,
		RemediateReady:  c.RemediateReady,
		SnapshotReady:   c.SnapshotReady,
		MemscanReady:    c.MemscanReady,
		TarpitReady:     c.TarpitReady,
		BastionCount:    c.BastionCount,
		OffHostMirror:   c.OffHostMirror,
		WebAuthnReady:   c.WebAuthnReady,
	}
	if c.WitnessedKnobs != nil {
		out.WitnessedKnobs = make(map[string]bool, len(c.WitnessedKnobs))
		for k, v := range c.WitnessedKnobs {
			out.WitnessedKnobs[k] = v
		}
	}
	if c.Notes != nil {
		out.Notes = append([]string(nil), c.Notes...)
	}
	if c.Dimensions != nil {
		out.Dimensions = make(map[Dimension]DimensionCapability, len(c.Dimensions))
		for d, v := range c.Dimensions {
			v.Observable.EvidenceIDs = append([]string(nil), v.Observable.EvidenceIDs...)
			v.Attributable.EvidenceIDs = append([]string(nil), v.Attributable.EvidenceIDs...)
			v.Detectable.EvidenceIDs = append([]string(nil), v.Detectable.EvidenceIDs...)
			v.DeniableBeforeEffect.EvidenceIDs = append([]string(nil), v.DeniableBeforeEffect.EvidenceIDs...)
			v.EffectIndependentlySeen.EvidenceIDs = append([]string(nil), v.EffectIndependentlySeen.EvidenceIDs...)
			v.Blockers = append([]string(nil), v.Blockers...)
			out.Dimensions[d] = v
		}
	}
	return out
}

// --- probes ---

func binaryExists(p string) bool {
	st, err := os.Stat(p)
	if err != nil {
		return false
	}
	return st.Mode()&0111 != 0
}

func isCgroupV2() bool {
	// /sys/fs/cgroup/cgroup.controllers only exists on v2 hosts.
	_, err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	return err == nil
}

func readBoolSysctl(path string, def bool) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	s := strings.TrimSpace(string(b))
	return s != "" && s != "0"
}

// hasEffectiveCapability reports whether the current process has a Linux
// capability in CapEff. Presence of an executable or kernel feature alone
// does not establish that this process can apply the corresponding policy.
func hasEffectiveCapability(capability uint) bool {
	if capability >= 64 {
		return false
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key != "CapEff" {
			continue
		}
		mask, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
		return err == nil && mask&(uint64(1)<<capability) != 0
	}
	return false
}

func kernelHasBPFLSM() bool {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	return strings.Contains(string(b), "bpf")
}

func readKernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// kernelAtLeast parses major.minor from a uname-style release string
// and reports whether it's >= the requested version.
func kernelAtLeast(release string, wantMajor, wantMinor int) bool {
	if release == "" {
		return false
	}
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, minor := atoi(parts[0]), atoi(parts[1])
	if major > wantMajor {
		return true
	}
	if major < wantMajor {
		return false
	}
	return minor >= wantMinor
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}
