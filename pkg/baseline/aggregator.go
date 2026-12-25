// Package baseline aggregates events into per-binary, per-hour
// feature vectors. The result is the "ledger of normal" we score
// future events against — and the data we'd ship to a fleet hub for
// cross-host learning.
//
// Phase 1 scope: feature extraction + persistence only. No scoring,
// no upload, no ML. Once we have a week of data on real hosts we'll
// know whether the chosen features are predictive enough to invest
// in the rest of the stack.
//
// Why per-binary: the unit of behavioural normality is the binary,
// not the host. nginx behaves like nginx whether it runs on web-01
// or web-99. A per-host baseline mixes nginx, sshd, cron, etc. into
// noise; a per-binary baseline is much sharper.
//
// Why hourly: long enough to smooth out per-event noise, short enough
// that rare events still appear in some window. Day-of-week patterns
// emerge naturally over 7 days of hourly windows.
//
// What we project from each event:
//
//	syscalls      counts of (sensor or syscall name)         — what it does
//	children      set+counts of child comm names              — what it spawns
//	endpoints     set+counts of (CIDR/16, port) tuples       — what it talks to
//	file_writes   set+counts of write target paths           — what it touches
//	uid_dist      counts of UIDs the binary ran as           — who runs it
//
// We deliberately keep cardinality bounded: top-N truncation per
// window before persistence so a runaway binary can't blow up storage.
package baseline

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

// Endpoint is the (CIDR/16, port) tuple — coarser than per-IP so we
// pick up "talking to AWS us-east" rather than "talking to specifically
// these 50 IPs". /16 + port survives load-balancer churn.
type Endpoint struct {
	CIDR16 string `json:"cidr16"` // "203.0.113.0/16"
	Port   uint16 `json:"port"`
}

// Window is one (binary, hour) feature record.
type Window struct {
	RelatedSHAs      map[string]uint64         `json:"related_shas,omitempty"` // contributing child executable hashes, not parent identity
	LearningEvidence *LearningEvidenceCoverage `json:"learning_evidence,omitempty"`
	// RuntimeCoverage is required for learning adapter-reported observations.
	// Pending state remains serialized when flushed; later end reports cannot
	// retroactively turn an already-emitted observation into clean evidence.
	DatabaseUsage           map[string]*DatabaseUsage `json:"database_usage,omitempty"`
	RuntimeCoverage         *RuntimeCoverage          `json:"runtime_coverage,omitempty"`
	runtimeID               uint64
	LearningExcluded        bool   `json:"learning_excluded,omitempty"`
	LearningExclusionReason string `json:"learning_exclusion_reason,omitempty"`
	Incomplete              bool   `json:"incomplete,omitempty"`
	DroppedKeys             uint64 `json:"dropped_keys,omitempty"`
	reservedBytes           uint64

	Peers          map[string]uint64 `json:"peers"` // exact local peers; endpoints remains fleet cohorts
	Subject        *Subject          `json:"subject,omitempty"`
	Binary         string            `json:"binary"`
	Hour           time.Time         `json:"hour"`                      // truncated to hour
	Events         uint64            `json:"events"`                    // total events in window
	Syscalls       map[string]uint64 `json:"syscalls"`                  // sensor/syscall → count
	Children       map[string]uint64 `json:"children"`                  // child comm → count
	Endpoints      map[string]uint64 `json:"endpoints"`                 // "cidr:port" → count
	FileWrites     map[string]uint64 `json:"file_writes"`               // path → count
	UIDs           map[uint32]uint64 `json:"uids"`                      // uid → count
	Severities     map[string]uint64 `json:"severities"`                // sensor severity tally
	SensitivePaths map[string]uint64 `json:"sensitive_paths,omitempty"` // "/etc/shadow" etc → count
	BinarySHAs     map[string]uint64 `json:"binary_shas,omitempty"`     // exe_sha256 → count
	ListenPorts    map[string]uint64 `json:"listen_ports,omitempty"`    // "tcp:443" → count

	// Phase L1 unit-learning detail. Populated only by an aggregator with
	// Config.UnitLearning; all fields are additive and omitempty so windows
	// written before L1 still decode unchanged. Hour-of-day activity is the
	// window's Hour itself (one window per profile-hour).
	NetOut                map[string]*NetOutStat `json:"net_out,omitempty"`         // "ip|port"
	NetIn                 map[string]*NetInStat  `json:"net_in,omitempty"`          // "proto:port|class|bucket"
	Execs                 map[string]*ExecStat   `json:"execs,omitempty"`           // "sha|path"
	FileAccess            map[string]uint64      `json:"file_access,omitempty"`     // "read:config" → opens
	SensitiveFiles        map[string]*FileStat   `json:"sensitive_files,omitempty"` // exact path (sensitive classes only)
	SecretAccess          map[string]uint64      `json:"secret_access,omitempty"`   // "secret_file|/etc/shadow" → count
	DBOps                 map[string]uint64      `json:"db_ops,omitempty"`          // "mysql|SELECT|wp_posts" → count
	ExePaths              map[string]uint64      `json:"exe_paths,omitempty"`       // kernel exec path(s) of the digest
	ShaSources            map[string]uint64      `json:"sha_sources,omitempty"`     // exec_bound / fork_inherited
	UnattributedFlowBytes uint64                 `json:"unattributed_flow_bytes,omitempty"`
	// DeniedNotLearned counts attempts at destinations ("ip|port", "bind|port")
	// the workload cage only ever denied: they were removed from the learned
	// features at flush (unit_deny.go) and are kept here only as a count.
	DeniedNotLearned      map[string]uint64      `json:"denied_not_learned,omitempty"`
	DroppedFeatures       map[string]uint64      `json:"dropped_features,omitempty"`
	IncompleteReasons     []string               `json:"incomplete_reasons,omitempty"`
	Validity              *WindowValidity        `json:"validity,omitempty"`
	// Phase L3: detector sources active for every event of this window
	// (pkg/tier flag names + "flags_v1"). Absent on pre-L3 windows, whose
	// per-item flags are therefore "signal unavailable".
	SignalSources []string `json:"signal_sources,omitempty"`
	signalMask    UnitSignal
	signalMaskSet bool
}

// sensitivePathPrefixes lists path prefixes whose writes/opens we
// surface to fleet rollups. The list errs toward small + obvious;
// expand only when a real detection benefits from it.
var sensitivePathPrefixes = []string{
	"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/sudoers.d/",
	"/etc/ssh/sshd_config", "/etc/pam.d/",
	"/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/", "/etc/cron.monthly/",
	"/etc/systemd/system/",
	"/root/.ssh/", "/root/.bash_history",
	"/home/", // narrow this when authorized_keys / .ssh appears in path
	"/var/spool/cron/",
	"/etc/init.d/", "/etc/rc.local",
	"/boot/grub/",
}

// Aggregator keeps the in-memory window state.
//
// State model:
//
//	tracks[(binary, hour)] = *Window
//
// Caller drives time progress via Observe(now=event.Timestamp). When
// an event arrives whose hour is older than (newest_hour - keepHours),
// older windows are flushed. Flushing also happens when a window's
// cardinality exceeds caps.
type Aggregator struct {
	runtime          map[string]*runtimeExecution
	runtimeNextID    uint64
	runtimeDropped   uint64
	runtimeCompleted uint64
	cfg              Config
	mu               sync.Mutex
	tracks           map[key]*Window
	// flushQ holds windows ready for persistence; FlushReady() drains.
	flushQ                 []*Window
	memoryBytes            uint64
	droppedEvents          uint64
	droppedFeatures        uint64
	droppedByProfile       map[string]uint64 // lost features by profile (bounded, see noteFeatureDrop)
	sourceLearningExcluded uint64
	attributionExcluded    uint64
	observedEvents         uint64
	observedFeatures       uint64

	// Unit-learning state (Config.UnitLearning only).
	unitSkipped    map[string]uint64
	unitObserved   uint64
	lossLast       *LossSample
	lossBoundary   map[int64]*LossSample
	lossDegraded   []lossDegraded
	lossOutOfOrder uint64
	unitNoDigest   map[string]uint64 // per-unit events skipped for lack of a verified digest
	unitAttrLoss   uint64            // attribution state the pipeline had to evict

	unitTaint           map[unitHourKey]string // per-(unit,hour) unlearnable unit events
	unitUnattributed    uint64                 // UnattributedLossCounter
	unitCgroups         map[uint64]string      // kernel cgroup id -> unit (from verified observations)
	unitFlushed         map[key]struct{}       // flushed (profile, hour) keys
	unitFlushCutoff     int64                  // windows with hour < cutoff have left memory
	unitProfileOverflow map[string]uint64
	unitWindowDrops     uint64
	unitLateWindows     uint64
	unitGate            unitGateCache
}

type key struct {
	binary string
	hour   int64 // unix seconds, truncated
}

// Config tunes feature extraction.
type Config struct {
	RequireAuthenticatedAttribution bool
	RequiredEvidencePolicy          string
	Evidence                        func(model.Event) (LearningEvidence, error)
	LearningGate                    func(model.Event) error
	MaxWindows                      int   // active plus queued windows; default 4096
	MaxBytes                        int64 // admission accounting budget; default 64 MiB

	// KeepHours is how many hours of windows we hold in memory before
	// flushing the tail. 2 = current + previous hour. Default 2.
	KeepHours int
	// MaxKeysPerWindow caps every map field at top-N to bound memory
	// per (binary, hour). Truncation happens lazily on flush. Default 64.
	MaxKeysPerWindow int
	// IgnoreBinaries skips events from these comms entirely. Useful
	// to drop the daemon's own activity from baselines. Default empty.
	IgnoreBinaries map[string]bool

	// UnitLearning switches this aggregator to Phase L1 per-(systemd unit,
	// exe sha256) learning, fed only through ObserveUnit. It is a separate,
	// explicitly gated, lower-assurance admission: it does not require
	// signed workload intent and never produces AuthenticatedSubject
	// profiles. Defaults when set: MaxKeysPerWindow 256.
	UnitLearning bool
	// WorkloadResolver, when set, lets ObserveUnit file a process running in
	// a registered workload's cage slice under its workload key
	// (UnitFromCgroupWith). Nil: unit identity only.
	WorkloadResolver WorkloadResolver
	// DenyJudge, when set and returning non-nil, lets a flushed workload
	// window drop destinations the cage only denied (unit_deny.go). It is a
	// func so the daemon can bind it after the aggregator exists.
	DenyJudge func() DenyJudge
	// SubjectGate is consulted per unit event (e.g. persistent learning
	// incidents scoped to the unit). A non-nil error excludes the window.
	// Results are cached per (subject, UTC second).
	SubjectGate func(*Subject, time.Time) error
	// SubjectRangeGate is consulted when a unit window is finalized, over
	// the window's whole hour, so events observed before an incident opened
	// (later in the same hour) are not counted as clean evidence. It is
	// called with the aggregator lock held (lock order: aggregator ->
	// gate); it must not call back into the aggregator.
	SubjectRangeGate func(subject *Subject, from, to time.Time) error
}

// NewAggregator returns an aggregator with sane defaults.
//
// Note: this package also exposes New() which returns a LOLBin
// tracker. The LOLBin tracker is a separate, narrower baseline
// (parent→child invocations) that long predates this aggregator;
// they coexist in the same package because both are "baselines of
// normal" — the aggregator is the general feature-vector record,
// the LOLBin tracker is a specific behavioural rule on top.
func NewAggregator(cfg Config) *Aggregator {
	if cfg.UnitLearning && cfg.MaxKeysPerWindow <= 0 {
		cfg.MaxKeysPerWindow = unitDefaultMaxKeys
	}
	if cfg.KeepHours <= 0 {
		cfg.KeepHours = 2
	}
	if cfg.MaxKeysPerWindow <= 0 {
		cfg.MaxKeysPerWindow = 64
	}
	if cfg.MaxWindows <= 0 {
		cfg.MaxWindows = 4096
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 20
	}
	if cfg.MaxKeysPerWindow > 4096 {
		cfg.MaxKeysPerWindow = 4096
	}
	if cfg.IgnoreBinaries == nil {
		cfg.IgnoreBinaries = map[string]bool{}
	}
	return &Aggregator{
		cfg:     cfg,
		tracks:  map[key]*Window{},
		runtime: map[string]*runtimeExecution{},
	}
}

// Observe folds an event into the running windows.
//
// The "binary" identity is event.Image when present, else event.Comm.
// Events with neither are skipped — they can't be associated with a
// behavioural baseline.
func (a *Aggregator) Observe(e model.Event) {
	a.observe(e, nil)
}

// ObserveWithAdmission consumes the pipeline's final admission result. The
// result is an argument rather than Event metadata so sensor supplied fields
// cannot self-authorize baseline learning. Aggregator policy and authenticated
// attribution gates still apply independently.
func (a *Aggregator) ObserveWithAdmission(e model.Event, admission LearningAdmission) {
	a.observe(e, &admission)
}

func (a *Aggregator) observe(e model.Event, admission *LearningAdmission) {
	if a.cfg.UnitLearning {
		// Unit aggregators accept only ObserveUnit's typed context.
		return
	}
	binary := e.Image
	if binary == "" {
		binary = e.Comm
	}
	if binary == "" {
		// Fall back to sensor name. Many sensors (fim, posture, heartbeat,
		// netids) carry their detail in Tags rather than .Comm/.Image —
		// using the sensor as the identity gives us per-sensor aggregates
		// (file_writes per fim, query rates per netids, etc.) which are
		// still useful baseline data. When sensors are upgraded to attribute
		// writer/source pid+exe, those fields will start populating
		// naturally and we'll get per-actual-binary aggregates.
		binary = e.Sensor
	}
	if binary == "" {
		return
	}
	if a.cfg.IgnoreBinaries[binary] || a.cfg.IgnoreBinaries[e.Comm] || a.cfg.IgnoreBinaries[e.Sensor] {
		a.mu.Lock()
		a.abortRuntimeEvent(e)
		a.mu.Unlock()
		return
	}

	subject := SubjectFromEvent(e)
	hour := e.Time.Truncate(time.Hour)

	evidence, evidenceErr := a.eventEvidence(e)
	a.mu.Lock()
	defer a.mu.Unlock()

	a.observedEvents++
	w := a.getWindow(binary, subject, hour)
	if w == nil {
		a.abortRuntimeEvent(e)
		return
	}

	a.recordEvidence(w, e, evidence, evidenceErr)
	if assessment := model.AssessAttribution(e); a.cfg.RequireAuthenticatedAttribution && !assessment.Learnable {
		w.LearningExcluded = true
		if assessment.ScopeComplete {
			if a.sourceLearningExcluded < ^uint64(0) {
				a.sourceLearningExcluded++
			}
		} else if a.attributionExcluded < ^uint64(0) {
			a.attributionExcluded++
		}
	}
	if admission != nil && !admission.Allowed {
		w.LearningExcluded = true
		reason := admissionReason(admission.Reason)
		if reason == "" {
			reason = "baseline admission denied"
		}
		if w.LearningExclusionReason == "" {
			w.LearningExclusionReason = reason
		}
	}
	if reason := admissionReason(e.Tags["learning_exclusion"]); reason != "" {
		w.LearningExcluded = true
		if w.LearningExclusionReason == "" {
			w.LearningExclusionReason = reason
		}
	}
	if err := a.LearningAllowed(e); err != nil {
		w.LearningExcluded = true
		if w.LearningExclusionReason == "" {
			w.LearningExclusionReason = admissionReason(err.Error())
		}
	}
	if e.Execution != nil && e.Execution.Authenticated {
		a.observeRuntime(w, e)
	}
	w.Events++
	a.observeDatabaseUsage(w, e)
	if e.Sensor != "" {
		a.increment(w, w.Syscalls, e.Sensor)
	}
	if _, key, ok := model.RuntimeFeature(e); ok {
		a.increment(w, w.Syscalls, key)
	}
	if e.UID != 0 || hasUIDTag(e) {
		a.incrementUID(w, e.UID)
	}

	// Severities is a coarse stress signal: even before we fire alerts,
	// a binary suddenly producing more high-severity events than usual
	// is a feature.
	a.increment(w, w.Severities, e.Severity.String())

	// Children: when an exec event names a parent, attribute the child
	// comm to the parent's window.
	if parent := tagOr(e, "parent_comm", "ppid_comm"); parent != "" && e.Comm != "" && e.Comm != parent && (subject == nil || e.Tags["parent_app_id"] == subject.Application) {
		// This event represents `parent → e.Comm`. Attribute to parent's window.
		parentSubject := subject
		if a.cfg.RequireAuthenticatedAttribution {
			parentSubject = nil
		}
		pw := a.getWindow(parent, parentSubject, hour)
		if pw != nil {
			if a.cfg.RequireAuthenticatedAttribution {
				pw.LearningExcluded = true
			}
			a.recordEvidence(pw, e, evidence, evidenceErr)
			pw.LearningExcluded = pw.LearningExcluded || w.LearningExcluded
			a.increment(pw, pw.Children, e.Comm)
			if sha := e.Tags["exe_sha256"]; sha != "" {
				if pw.RelatedSHAs == nil {
					pw.RelatedSHAs = map[string]uint64{}
				}
				a.increment(pw, pw.RelatedSHAs, sha)
			}
		} else {
			w.Incomplete = true
		}
	}

	// Network endpoint: any tag with dst_ip + dst_port. Built via the
	// exported EndpointKey so the agent's verdict-router lookup key and
	// the uploaded key can never drift.
	if ek := EndpointKey(e.Tags["dst_ip"], e.Tags["dst_port"]); ek != "" {
		a.increment(w, w.Endpoints, ek)
	}

	if peer := PeerKey(e); peer != "" {
		a.increment(w, w.Peers, peer)
	}

	// File writes: any FIM event with path.
	if (strings.HasPrefix(e.Sensor, "fim") || e.Tags["op"] == "write" ||
		e.Tags["event_type"] == "fim_write") && e.Tags["path"] != "" {
		a.increment(w, w.FileWrites, e.Tags["path"])
	}

	// Sensitive-path touches: file_write or open of high-value system
	// paths. Same path field as FileWrites, but we keep this map
	// separate so the rollup carries a curated short list rather than
	// a noisy long-tail FileWrites map.
	if p := e.Tags["path"]; p != "" {
		for _, pref := range sensitivePathPrefixes {
			if strings.HasPrefix(p, pref) {
				// For /home/* only count if it contains .ssh or authorized_keys
				if pref == "/home/" && !strings.Contains(p, "/.ssh/") && !strings.Contains(p, "authorized_keys") {
					continue
				}
				a.increment(w, w.SensitivePaths, p)
				break
			}
		}
	}

	// Binary SHA: capture on spawn. The aggregator doesn't filter on
	// sensor kind — any event carrying exe_sha256 contributes.
	if sha := e.Tags["exe_sha256"]; sha != "" {
		a.increment(w, w.BinarySHAs, sha)
	}

	// Listen ports: capture on net_bind. proto defaults to tcp.
	if e.Tags["kind"] == "net_bind" {
		proto := "tcp"
		if p := e.Tags["protocol"]; p != "" {
			proto = p
		}
		if port := e.Tags["dst_port"]; port != "" {
			a.increment(w, w.ListenPorts, proto+":"+port)
		}
	}

	// Mark older windows for flushing.
	a.maybeFlushOldUnlocked(hour)
}

// FlushReady atomically returns every window queued for persistence
// and resets the queue. Caller writes them to durable storage.
//
// Also drains in-memory windows older than KeepHours+now relative to
// the latest observed event — even if we never get a "newer" event,
// stale windows shouldn't sit forever.
func (a *Aggregator) FlushReady(now time.Time) []*Window {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireRuntime(now)
	a.maybeFlushOldUnlocked(now)
	out := a.flushQ
	a.flushQ = nil
	for _, w := range out {
		a.pruneDenied(w)
		w.truncateTopN(a.cfg.MaxKeysPerWindow)
		if a.cfg.UnitLearning {
			a.finalizeUnitValidity(w, false)
		}
		a.release(w)
	}
	return out
}

// FlushAll drains every in-memory window. Call at shutdown.
func (a *Aggregator) FlushAll() []*Window {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.flushQ
	a.flushQ = nil
	for _, w := range a.tracks {
		w.truncateTopN(a.cfg.MaxKeysPerWindow)
		out = append(out, w)
	}
	for _, w := range out { // queued windows too: they were not pruned yet
		a.pruneDenied(w)
	}
	if a.cfg.UnitLearning {
		now := time.Now().UTC()
		for _, w := range out {
			a.finalizeUnitValidity(w, hourEnd(w.Hour).After(now))
			a.noteUnitFlushedLocked(w)
		}
	}
	for id, st := range a.runtime {
		a.rejectRuntime(st)
		a.releaseRuntime(id, st)
		a.runtimeDropped++
	}
	a.tracks = map[key]*Window{}
	for _, w := range out {
		a.release(w)
	}
	return out
}

// Stats reports current aggregator state for the dashboard.
type Stats struct {
	SourceLearningExcluded uint64
	AttributionExcluded    uint64
	RuntimeActive          int
	RuntimeDropped         uint64
	RuntimeCompleted       uint64
	MemoryBytes            uint64
	ObservedEvents         uint64
	ObservedFeatures       uint64
	DroppedEvents          uint64
	DroppedFeatures        uint64
	// DroppedByProfile attributes DroppedFeatures to the profile (binary)
	// that lost them, so a flooder's own loss is distinguishable from loss
	// of a benign neighbour.
	DroppedByProfile map[string]uint64 `json:",omitempty"`

	OpenWindows int
	QueuedFlush int
	Binaries    int

	// Unit learning (zero unless Config.UnitLearning).
	UnitLearning   bool              `json:",omitempty"`
	UnitObserved   uint64            `json:",omitempty"`
	UnitSkipped    map[string]uint64 `json:",omitempty"`
	LossSamples    bool              `json:",omitempty"`
	LossSampleAt   time.Time         `json:",omitempty"`
	LossOutOfOrder uint64            `json:",omitempty"`
	// UnitNoDigest counts, per service unit, events that resolved to the unit
	// but had no verified executable digest (process started before the
	// daemon, digest/bind failure, evicted fork image). They are NOT learned.
	UnitNoDigest        map[string]uint64 `json:",omitempty"`
	UnitAttributionLoss uint64            `json:",omitempty"`
	// UnitUnattributed: unit events whose unit could not be determined
	// (loss counter for every unit). UnitTaintedHours: (unit, hour) pairs
	// currently tainted by unlearnable events. UnitProfileOverflow: events
	// dropped by the per-unit profile cap. UnitWindowDrops: events dropped
	// at window capacity (per-unit taint). UnitLateWindows: windows re-opened
	// after their (profile, hour) was flushed (always incomplete).
	UnitUnattributed    uint64            `json:",omitempty"`
	UnitTaintedHours    int               `json:",omitempty"`
	UnitProfileOverflow map[string]uint64 `json:",omitempty"`
	UnitWindowDrops     uint64            `json:",omitempty"`
	UnitLateWindows     uint64            `json:",omitempty"`
}

func (a *Aggregator) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	bins := map[string]struct{}{}
	for k := range a.tracks {
		bins[k.binary] = struct{}{}
	}
	st := Stats{
		SourceLearningExcluded: a.sourceLearningExcluded, AttributionExcluded: a.attributionExcluded, RuntimeActive: len(a.runtime), RuntimeDropped: a.runtimeDropped, RuntimeCompleted: a.runtimeCompleted, MemoryBytes: a.memoryBytes, ObservedEvents: a.observedEvents, ObservedFeatures: a.observedFeatures, DroppedEvents: a.droppedEvents, DroppedFeatures: a.droppedFeatures,
		OpenWindows: len(a.tracks),
		QueuedFlush: len(a.flushQ),
		Binaries:    len(bins),
	}
	if len(a.droppedByProfile) > 0 {
		st.DroppedByProfile = make(map[string]uint64, len(a.droppedByProfile))
		for k, v := range a.droppedByProfile {
			st.DroppedByProfile[k] = v
		}
	}
	a.unitStatsLocked(&st)
	return st
}

// maybeFlushOldUnlocked moves windows older than KeepHours into the
// flush queue. Caller must hold a.mu.
func (a *Aggregator) maybeFlushOldUnlocked(now time.Time) {
	cutoff := now.Add(-time.Duration(a.cfg.KeepHours) * time.Hour).Unix()
	if a.cfg.UnitLearning {
		// Windows of hours before the cutoff are flushed now; taints for
		// them can no longer reach a window (see taintUnitLocked).
		if cutoff > a.unitFlushCutoff {
			a.unitFlushCutoff = cutoff
		}
	}
	for k, w := range a.tracks {
		if k.hour < cutoff {
			a.flushQ = append(a.flushQ, w)
			delete(a.tracks, k)
			if a.cfg.UnitLearning {
				a.noteUnitFlushedLocked(w)
			}
		}
	}
}

func newWindow(binary string, hour time.Time) *Window {
	return &Window{
		Peers:          map[string]uint64{},
		Binary:         binary,
		Hour:           hour.UTC(),
		Syscalls:       map[string]uint64{},
		Children:       map[string]uint64{},
		Endpoints:      map[string]uint64{},
		FileWrites:     map[string]uint64{},
		UIDs:           map[uint32]uint64{},
		Severities:     map[string]uint64{},
		SensitivePaths: map[string]uint64{},
		BinarySHAs:     map[string]uint64{},
		ListenPorts:    map[string]uint64{},
	}
}

// truncateTopN keeps only the top-N highest-count keys per map. We
// run this on flush rather than on insert so cardinality scaling
// is bounded by N events of work per flush, not per insert.
func (w *Window) truncateTopN(n int) {
	for _, values := range []map[string]uint64{w.Syscalls, w.Children, w.Endpoints, w.Peers, w.FileWrites, w.SensitivePaths, w.BinarySHAs, w.RelatedSHAs, w.ListenPorts} {
		if len(values) > n {
			w.Incomplete = true
			w.DroppedKeys += uint64(len(values) - n)
		}
	}
	w.Syscalls = topNStr(w.Syscalls, n)
	w.Children = topNStr(w.Children, n)
	w.Endpoints = topNStr(w.Endpoints, n)
	w.Peers = topNStr(w.Peers, n)
	w.FileWrites = topNStr(w.FileWrites, n)
	w.SensitivePaths = topNStr(w.SensitivePaths, n)
	w.BinarySHAs = topNStr(w.BinarySHAs, n)
	w.RelatedSHAs = topNStr(w.RelatedSHAs, n)
	w.ListenPorts = topNStr(w.ListenPorts, n)
	// UIDs and Severities are naturally low-cardinality; leave intact.
}

func topNStr(m map[string]uint64, n int) map[string]uint64 {
	if len(m) <= n {
		return m
	}
	type kv struct {
		k string
		v uint64
	}
	tmp := make([]kv, 0, len(m))
	for k, v := range m {
		tmp = append(tmp, kv{k, v})
	}
	sort.Slice(tmp, func(i, j int) bool { return tmp[i].v > tmp[j].v })
	out := make(map[string]uint64, n)
	for _, p := range tmp[:n] {
		out[p.k] = p.v
	}
	return out
}

// CIDR16 reduces an IPv4 address to its /16 prefix string. IPv6 maps
// to a /48. Returns "" on parse failure or for loopback/link-local
// (which aren't useful in fleet baselines).
func CIDR16(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		mask := net.CIDRMask(16, 32)
		return (&net.IPNet{IP: v4.Mask(mask), Mask: mask}).String()
	}
	mask := net.CIDRMask(48, 128)
	return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String()
}

// EndpointKey builds the cohort endpoint key the aggregator uploads and
// the hub stores in RareEndpoint.Endpoint: "<cidr16>:<port>". Returns ""
// when the IP is not a routable unicast address (loopback/link-local/
// unspecified) — callers skip fleet lookups for those. Single source of
// truth shared with the verdict router so lookup keys always match.
func EndpointKey(dstIP, dstPort string) string {
	cidr := CIDR16(dstIP)
	if cidr == "" {
		return ""
	}
	port := 0
	if dstPort != "" {
		if n, err := strconv.Atoi(dstPort); err == nil && n > 0 && n < 65536 {
			port = n
		}
	}
	return cidr + ":" + strconv.Itoa(port)
}

func tagOr(e model.Event, keys ...string) string {
	for _, k := range keys {
		if v := e.Tags[k]; v != "" {
			return v
		}
	}
	return ""
}

func hasUIDTag(e model.Event) bool {
	_, ok := e.Tags["uid"]
	return ok
}

// LearningAllowed reports an independent incident admission decision. Observation
// continues even when learning is excluded.
func (a *Aggregator) LearningAllowed(e model.Event) error {
	if a.cfg.RequireAuthenticatedAttribution {
		if err := model.AssessAttribution(e).CheckLearning(); err != nil {
			return err
		}
	}
	if a.cfg.LearningGate != nil {
		return a.cfg.LearningGate(e)
	}
	return nil
}
