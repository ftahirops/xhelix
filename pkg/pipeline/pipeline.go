// Package pipeline owns the per-event handling logic. One Handle()
// call per incoming model.Event runs every enrichment, persistence,
// rule-engine evaluation, and inline-detector emission xhelix
// performs. The dispatch goroutine in cmd/xhelix retains the
// for-select event-loop and just calls Handle().
//
// Extracted from cmd/xhelix/run.go's dispatch() function in
// P-RF.7b. NO behavior changes — same code, same call order, just
// across a package boundary so:
//   - Pipeline can be constructed with mock dependencies in tests
//   - dispatch() in cmd/xhelix is now ~30 lines (channel plumbing)
//   - Future refactors (P-RF.8/9) can break Handle apart into
//     smaller methods without touching the daemon entrypoint
//
// See REFACTOR_ROADMAP.md §2 for the design intent.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/appident"
	"github.com/xhelix/xhelix/pkg/assetclass"
	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/beacon"
	"github.com/xhelix/xhelix/pkg/brandcheck"
	"github.com/xhelix/xhelix/pkg/brp"
	brpphase "github.com/xhelix/xhelix/pkg/brp/phase"
	"github.com/xhelix/xhelix/pkg/brp/writerattr"
	"github.com/xhelix/xhelix/pkg/burstdet"
	"github.com/xhelix/xhelix/pkg/canonical"
	"github.com/xhelix/xhelix/pkg/capwatch"
	"github.com/xhelix/xhelix/pkg/catalog"
	"github.com/xhelix/xhelix/pkg/cdndetect"
	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/cloudmeta"
	"github.com/xhelix/xhelix/pkg/coldstore"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/containerroot"
	"github.com/xhelix/xhelix/pkg/contescape"
	"github.com/xhelix/xhelix/pkg/correlator"
	"github.com/xhelix/xhelix/pkg/cronclassify"
	"github.com/xhelix/xhelix/pkg/destclass"
	"github.com/xhelix/xhelix/pkg/dnscapture"
	"github.com/xhelix/xhelix/pkg/dnsexfil"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/edgeobserve"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/egressledger"
	"github.com/xhelix/xhelix/pkg/egressmon"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/flowstats"
	"github.com/xhelix/xhelix/pkg/hopjoin"
	"github.com/xhelix/xhelix/pkg/hotgraph"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/incidentgraph"
	"github.com/xhelix/xhelix/pkg/integrity"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/l7proto"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/lolbin"
	"github.com/xhelix/xhelix/pkg/longwindow"
	"github.com/xhelix/xhelix/pkg/ml"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/pkglifecycle"
	"github.com/xhelix/xhelix/pkg/pkgmgr"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/ptraceguard"
	"github.com/xhelix/xhelix/pkg/recorder"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/requestscope"
	"github.com/xhelix/xhelix/pkg/revshell"
	"github.com/xhelix/xhelix/pkg/rules"
	"github.com/xhelix/xhelix/pkg/runtimeallow"
	"github.com/xhelix/xhelix/pkg/secrettaint"
	"github.com/xhelix/xhelix/pkg/servicerole"
	"github.com/xhelix/xhelix/pkg/session"
	"github.com/xhelix/xhelix/pkg/sessionchain"
	"github.com/xhelix/xhelix/pkg/shmguard"
	"github.com/xhelix/xhelix/pkg/snicheck"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/pkg/sshbrute"
	"github.com/xhelix/xhelix/pkg/store"
	"github.com/xhelix/xhelix/pkg/systemdroot"
	"github.com/xhelix/xhelix/pkg/tlsledger"
	"github.com/xhelix/xhelix/pkg/trustzone"
	"github.com/xhelix/xhelix/pkg/verify"
	"github.com/xhelix/xhelix/pkg/vhostcorr"
	"github.com/xhelix/xhelix/pkg/webdrop"
	"github.com/xhelix/xhelix/pkg/webroot"
	"github.com/xhelix/xhelix/pkg/webshellguard"
	"github.com/xhelix/xhelix/pkg/workflowchain"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"github.com/xhelix/xhelix/pkg/yara"
	"github.com/xhelix/xhelix/sensors"
	"github.com/xhelix/xhelix/sensors/dnsresolver"
	"github.com/xhelix/xhelix/sensors/netids"
	"github.com/xhelix/xhelix/sensors/procscrape"
)

// Pipeline holds every per-event dependency in one place. nil
// fields are tolerated — each branch in Handle() checks before use.
// The daemon constructs a single Pipeline and passes it to the
// dispatch goroutine.
type Pipeline struct {
	RequireAuthenticatedAttribution bool
	Workloads                       *workloadidentity.Registry
	Log                             *slog.Logger
	HotStore                        *store.HotStore
	// StoreFilter (optional) lets the hot/cold stores skip an event that is an
	// exact instance of an armed workload's allowed policy entry. Persistence
	// only: everything else in Handle runs for every event. nil = store all.
	StoreFilter StoreFilter
	Rules                           *rules.Engine
	Correlator                      *correlator.Engine
	YaraScanner                     *yara.Scanner
	IntelMgr                        *intel.Manager
	DomainRep                       *domainrep.Service
	MLDetector                      *ml.AnomalyDetector
	ProcTree                        *proctree.Graph
	// HotGraph is the PID-reuse-safe causal process DAG (P6). Populated
	// here on proc spawn/exit so its Ancestors/Descendants/ByLineage/
	// ByOriginIP/ByCgroup queries (already exposed via LocalAPI) return
	// live data. ProcKeys resolves a PID to its canonical (PID,StartTicks)
	// key. Both nil-safe — population is skipped when unset.
	HotGraph       *hotgraph.Graph
	ProcKeys       *canonical.ProcKeyCache
	ForensicsChain *chain.Chain
	ImageCache     *imagecache.Cache
	SessionTracker *session.Tracker
	BeaconDet      *beacon.Detector
	// WorkloadKey names the registered workload an event belongs to ("" =
	// none). Used for fair per-workload admission into bounded detectors
	// (beacon tracks); optional.
	WorkloadKey func(model.Event) string
	DNSExfilDet *dnsexfil.Detector
	FreezeLearning func(model.Event) (string, error)
	LearningGate   func(model.Event) error
	// DatabaseVolumeOperation scores authenticated terminal adapter reports
	// against warmed hourly expectations and durably delivers any verdict.
	// It must not learn from or mutate the hourly expectation model.
	DatabaseVolumeOperation func(context.Context, model.Event) (bool, error)
	BaselineAgg             *baseline.Aggregator
	UnitBaselineAgg         *baseline.Aggregator // Phase L1 per-(systemd unit, exe sha256) learning; nil disables
	// AttributionBlind is set when the kernel sensor is scoped to registered
	// workloads (sensors.ebpf.scope: workloads). Host-wide events then carry no
	// actor by construction, so "unattributed" is not evidence: see
	// attribution_blind.go. Default false (host-wide collection).
	AttributionBlind bool
	blindLimit       blindLimiter
	// UnitShadow receives every attributed unit event for the Phase P5
	// userspace shadow evaluation (observation only; nil disables).
	UnitShadow UnitShadowSink
	// UnitEventTime, when set, maps an event timestamp before unit learning
	// and the shadow gate see it. nil (every release build) keeps the
	// event's own time; only the xhelix_vm test build sets it.
	UnitEventTime func(time.Time) time.Time
	// CageWorkloads resolves cage slices to registered workloads for the
	// cgroup-move report (cgroup_move.go). nil leaves those events untagged.
	CageWorkloads    *CageWorkloadResolver
	// CagePivot: detectors for what a cage does not cover (loopback relay, DNS
	// tunnel; cage_pivot.go). nil disables them.
	CagePivot        *CagePivot
	unitForks        unitForkImages
	procBootstrap    procBootstrapState // digest bootstrap for pre-existing processes
	CGroupClassifier *cgroupclass.Classifier
	ConnTable        *connstate.Table
	DNSCollector     *dnsresolver.Collector
	ShmDet           *shmguard.Detector
	BrandDet         *brandcheck.Detector
	Catalog          *catalog.Catalog
	ColdStore        *coldstore.Store

	// RuntimeAllow recognises well-known userland runtimes that
	// exercise primitives xhelix flags as suspicious. When the
	// allowlist matches, Handle() sets event.tags["jit_allowlisted"]
	// to "true" so downstream rules can branch. Nil = empty
	// allowlist (no events tagged).
	RuntimeAllow *runtimeallow.Set

	// AutoBaseline drives the day-0 silent observation + day-1+
	// IsKnown query. When in ModeObserve, Handle() records
	// (image, behavior) and tags the event `baseline_observing=true`
	// so rules can suppress destructive actions. When in ModeDetect,
	// Handle() queries IsKnown and tags `baseline_known=true` on
	// matches so rules can branch. Nil is safe (no-op).
	AutoBaseline *autobaseline.Manager

	// FileReadBurst / SpawnBurst (P-AB.13) — per-PID sliding-window
	// counters that fire when a single PID opens or spawns at a
	// rate higher than a healthy workload would. Catches the
	// credential-scan stage of Megalodon and TeamTNT-class
	// malware where one process reads hundreds of files (grep for
	// AWS keys) or spawns dozens of children (find / grep loop).
	// Nil-safe.
	FileReadBurst *burstdet.Counter
	SpawnBurst    *burstdet.Counter

	// IPTimeSeries persists per-IP bytes-in/out time-buckets for
	// the graph view. Nil-safe — operator may run egress observer
	// without timeseries persistence to save disk.
	IPTimeSeries *egressmon.IPTimeSeries

	// EgressObserver (P-EGRESS.M1) classifies outbound connects and
	// records per-lineage destination counters. Nil-safe; when the
	// `egress.observe` config flag is false the daemon doesn't
	// construct one. When non-nil, Handle() calls Observe on every
	// outbound connect event and stamps the resulting class onto
	// event.Tags["dest_class"] so sinks + rules can see it.
	EgressObserver *egressmon.Observer

	// EgressLedger (P-EGRESS Option A — Week 1) is the 3-tier
	// portmaster-style telemetry store. Nil-safe; when nil, no
	// ledger Observe is called. When non-nil, Handle() records
	// every net_connect / net_bytes event into it for live
	// dashboards and timeline queries.
	EgressLedger *egressledger.Ledger

	// DestClassifier (Week 6 — smart CIDR bucketing) classifies the
	// destination at the WRITE site for the EgressLedger so that
	// per-class bucket policy (exact IP for raw/unknown/threat; /16
	// for cdn/cloud/private) takes effect. Nil-safe; when nil the
	// ledger falls back to /16 for every destination.
	DestClassifier *destclass.Classifier

	// EgressPolicy (Week 3): per-binary outbound network policy.
	// Nil-safe. When non-nil, Handle() evaluates every net_connect
	// against it and stamps event.Tags["egress_policy_action"] +
	// ["egress_policy_mode"] + ["egress_policy_id"] +
	// ["egress_policy_matched_by"] for downstream rules/sinks to see.
	// The policy is informational here — egressguard (Week 4) reads
	// the same tags to decide whether to push a deny.
	EgressPolicy *egresspolicy.Engine

	// AppIdent identifies app names from event signals (cgroup, exe,
	// argv). Nil-safe; identification is skipped when nil. Stamps
	// event.Tags["app_id"] for downstream analytics + grouping.
	AppIdent *appident.Identifier

	// AppLookup resolves a PID to its declared app name from the app
	// registry (P-UI P3). Called at the egress write site to stamp
	// FlowMetrics.App for per-app egress attribution. Nil-safe.
	AppLookup func(pid uint32) string

	// VhostCorr correlates inbound HTTP requests with subsequent
	// outbound connects so analytics can attribute outbound bytes
	// to the originating virtual host. Nil-safe.
	VhostCorr *vhostcorr.Correlator

	// Emit is the alert-bus sink. Required if any rule, detector,
	// or threat-intel branch can fire. Pipeline never holds an
	// alert bus directly — the daemon wires its own bus into a
	// closure and passes it as Emit.
	Emit func(model.Alert)

	// ProcScrape applies the procfs-read allowlist to events
	// produced by sensors/ebpf's XH_EV_PROC_SCRAPE program. When
	// non-nil, Handle() invokes Enrich() on every proc_scrape
	// event so rules can branch on cred_proc_scrape.
	ProcScrape *procscrape.Sensor

	// SNICheck flags outbound TLS connections that lack an SNI
	// extension. Pipeline calls Note() on every outbound connect
	// to a TLS port; the detector evaluates ~800ms later by
	// inspecting connstate for an attached SNI.
	SNICheck *snicheck.Detector
	// UnitSNICapture reports that the dpi ClientHello sniffer is running,
	// so an empty connstate SNI on a closed TLS flow means "no SNI sent"
	// (Phase L3 unit-learning flag). False: the no-SNI flag is unavailable.
	UnitSNICapture bool
	// UnitSNICaptureSince is when the dpi sniffer started. A no-SNI verdict
	// is only observed for flows whose connect row was created at or after
	// it (zero: no flow counts as tracked).
	UnitSNICaptureSince time.Time
	// UnitDNSAttribution reports that this event's process generation had
	// its DNS resolution OBSERVED via the PID-attributed capture path
	// (Phase L2.5; wired to dnscapture.Tracker.Observed). It is consulted
	// only for outbound events to public, non-DNS destinations; other
	// events do not narrow the window's source bit. nil means bare-IP /
	// direct-to-IP is never established.
	UnitDNSAttribution func(ev model.Event) bool
	// DNSCapture consumes ebpf.dns captures (query/response matching) and
	// feeds accepted answers to ConnTable as per-generation name hints.
	// ebpf.dns events are consumed here and never stored. Nil: dropped.
	DNSCapture *dnscapture.Tracker

	// SourceMinter mints v2 SourceAnchors from identity events
	// (sshd accept, PAM session open, sudo / su, cron fire, systemd
	// unit start). Non-mintable events are no-ops. Nil-safe.
	//
	// Anchors persist to SQLite at /var/lib/xhelix/source.db and
	// populate the in-memory lineage.Store in lockstep so the hot
	// rule-engine path sees them immediately. T01 / Phase A1.
	SourceMinter *source.Minter

	// SessionBinder binds kernel audit login sessions (loginuid, sessionid) to
	// the ssh anchor of the sshd login that created them, so an interactive
	// session's processes carry the ssh root across the PAM/logind cgroup
	// move. Nil disables session chains. P2b-D.
	SessionBinder *sessionchain.Binder

	// SystemdRoots mints + caches one RootSystemd lineage anchor per service
	// unit and attributes it to processes spawning into that unit, so service
	// workflows get a non-admin causal root (→ learnable). Root Emitters "B".
	// Nil-safe. SP-RootEmitters.
	SystemdRoots *systemdroot.Tracker

	// WebRoots mints + caches one RootWeb lineage anchor per vhost and
	// attributes it to processes serving an inbound HTTP request (from the
	// ssl_read http_host signal), so request workflows get a non-admin causal
	// root (→ learnable). Root Emitters "C". Nil-safe. SP-RootEmitters.
	WebRoots *webroot.Tracker

	// Requests tracks per-worker FastCGI request state for per-request chains
	// (P2b-E): each request on a serial pool worker mints a root that REPLACES
	// the worker's previous one, children keep the root current at their spawn,
	// and overlap/lost-marker cases attribute nothing. Needs WebRoots +
	// SourceMinter. Nil falls back to the legacy accumulating app-tier root.
	Requests *requestscope.Tracker

	// Hops joins a unix-socket FastCGI request to the nginx-accepted client
	// connection that caused it (kernel facts on both ends) and the DB hop
	// (P2b-F). Needs Requests. Nil disables it.
	Hops *hopjoin.Tracker

	// FCGIPorts is the FastCGI server port set (sensors.fcgi.ports), the SAME
	// set the kernel capture is armed with; nil selects 9000-9003. The pipeline
	// matches net_close on it so the kernel gate and the close handling cannot
	// drift. Unix-socket FastCGI is not covered (P2b-F).
	FCGIPorts []uint16
	// RequestKernel, when set, reports the kernel FastCGI framing counters and
	// the armed port set (from the eBPF sensor health) beside request.stats.
	RequestKernel func() *sensors.FCGIHealth

	// FileChain is the P2b-G file-chain engine (download -> write -> exec):
	// writer snapshots from kernel file_write events, per-generation taints from
	// file_taint_hit events, dropped_* context. Nil disables the userspace half.
	FileChain *filechain.Engine
	// FileChainKernel reports the kernel written-map health and the loss
	// counters shown beside filechain.stats. Nil = no kernel view.
	FileChainKernel func() (*sensors.FileChainHealth, FileChainLoss)
	// LearnRequestChains (workflow_chain.learn_request_chains, default false)
	// lets per-request chains become learnable. UNSAFE until the owner-review
	// phase: an attacker's own request effects could poison the recorder.
	LearnRequestChains bool

	// ContainerRoots mints + caches one RootContainer lineage anchor per
	// container id and attributes it to processes running inside that container
	// payload cgroup, so containerised app workflows (e.g. Dockerised WordPress
	// php-fpm) get a non-admin causal root (→ learnable/lockable). The host-
	// process root emitters (systemd/web) miss these because container
	// processes are not host units. Nil-safe. Root Emitters "D" (container).
	ContainerRoots *containerroot.Tracker

	// Origins resolves a lineage id to its root Origin (root type, user,
	// source). Used by the workflow-chain stamp to label every event's
	// causal root. Nil-safe: when absent the stamp falls back to root type
	// unknown. SP-2.
	Origins *lineage.Store

	// RecordWindow is the operator-asserted clean-window switch. The
	// workflow-chain stamp only marks events learnable while it is open
	// (scope-lock §11: clean windows are operator-asserted, not
	// self-certified). Nil or closed → nothing is learnable. It is
	// runtime-toggleable (file-backed) so an operator can open/close learning
	// on a live daemon without a restart.
	RecordWindow *recordwindow.Flag

	// Recorder persists learnable workflow chains for SP-4 synthesis.
	// Nil-safe; nil disables recording. Records AFTER the workflow-chain
	// stamp so events carry chain_id/learnable. SP-4.
	Recorder *recorder.Recorder

	// FileTaint tracks per-path writer provenance for file-mediated
	// causality. FIM write events record (path → writer's CausalSet);
	// file-read events look up the writer and merge its set into the
	// reader's CausalSet via ProcTree.MergeCausalSet. Nil-safe.
	// T02 / Phase A2 commit 3.
	FileTaint *source.FileTaint

	// SourceStore is the persistent SQLite-backed source-graph store.
	// When set, Pipeline.Handle auto-records GraphEvents for any
	// event carrying a non-zero source_anchor_id tag, populating the
	// source_events table that the correlation-graph UI queries.
	// Nil-safe. T04 / Phase B1 commit 4.
	SourceStore *source.Store

	// BRPMatcher resolves an event's binary to a signed Behavioral
	// Reference Profile. Nil-safe — when absent, every event resolves
	// as Unprofiled (which the runtime treats as log-only). T05/T06.
	BRPMatcher *brp.Matcher
	// BRPRuntime evaluates EventFacts against a resolved profile.
	// Required if BRPMatcher is set; ignored otherwise.
	BRPRuntime *brp.Runtime
	// BRPPhases tracks per-PID lifecycle phase for envelope decisions.
	// Nil-safe — when absent, phase is reported as "unknown".
	BRPPhases *brpphase.Tracker

	// BRPWriterCache caches recent (path → writer) attributions from
	// eBPF file_write events so FIM events arriving moments later can
	// recover the writer identity that inotify doesn't carry. Nil-safe.
	BRPWriterCache *writerattr.Cache

	// IntegrityTester runs pkg/integrity's T1-T5 authentic-upgrade
	// policy on (writerPID, path, sha). Used by the BRP runtime as
	// the IntegrityAuthentic trust signal. Nil-safe.
	IntegrityTester *integrity.Tester

	// VerifyEngine is the Tier-2 verifier (T07). When set, BRP Verify
	// decisions involving protected paths are routed through it and the
	// final outcome (benign / suspicious / promote) is stamped on the
	// event. Nil-safe — when absent, the existing brp.verify_protected_path
	// interim alert path still emits.
	VerifyEngine *verify.Engine

	// BRPEdges holds operator-signed inter-app interaction edges. When
	// set, the verifier's CrossApp domain reads from this for stronger
	// cross-app trust evidence. Nil-safe.
	BRPEdges *brp.EdgeSet

	// EdgeObserver accumulates the observed inter-app topology (from_app →
	// to_app network edges) so operators can review the learned graph and
	// promote it to signed BRP edges. Nil-safe; observe-only. Pillar 2.
	EdgeObserver *edgeobserve.Observer

	// AssetResolver classifies paths, sockets, and hosts into stable
	// asset classes (pkg/assetclass). When set, every event with a
	// path/dst_socket/dst_ip gets an `asset_class` tag, which the
	// verifier's asset-context domain reads. Nil-safe.
	AssetResolver assetclass.Resolver

	// SecretTaint tracks per-lineage secret-touch state. When set, the
	// pipeline observes secret-source events into the store, propagates
	// taint parent→child via ProcTree.OnSpawn, and stamps `secret_class`
	// + `secret_taint` tags on events from tainted lineages.
	// Nil-safe. Phase B.2.
	SecretTaint secrettaint.Store

	// SSHBrute counts SSH auth failures per source IP and fires the
	// `ssh_bruteforce` alert when N failures from one IP land within
	// window M (Phase J.1). Reads identity.sshd events tagged
	// outcome=failure. Nil-safe.
	SSHBrute *sshbrute.Detector

	// PkgMgr tracks active package-manager transactions (apt / dpkg /
	// dnf / snap). When IsActive(ev.Time) is true, the pipeline stamps
	// `pkg_install_window=true` on the event so correlator chain rules
	// (e.g. dropped_binary_lifecycle) can suppress on legitimate
	// package installs. Phase K.2. Nil-safe.
	PkgMgr *pkgmgr.Store

	// PkgLifecycle detects npm/yarn/pnpm lifecycle script execution by
	// reading /proc/<pid>/environ on spawn. Stamps install_script=true
	// (plus npm_package_name, npm_lifecycle_event) on every event from
	// a process inside a postinstall/preinstall lineage. This is the
	// foundational context tag that npm supply-chain rules gate on.
	// Nil-safe.
	PkgLifecycle *pkglifecycle.Tagger

	// IncidentGraph assembles correlated incidents from per-event and
	// per-alert streams (Phase D.1). Pipeline calls Observe(event) at
	// the tail of Handle; the daemon wraps Emit to call ObserveAlert.
	// Nil-safe — when absent, no incident assembly happens.
	IncidentGraph incidentgraph.Engine

	// EgressGuard is the per-event egress decision surface (Phase C).
	// For every net_connect event the pipeline calls Decide, stamps the
	// `egress_decision` tag, and if mode==Enforce and decision==Deny
	// calls ApplyDeny to push the deny to the kernel backend.
	// Nil-safe — when absent, no egress enforcement happens.
	EgressGuard egressguard.Guard

	// LongWindow is the Phase H.2 long-horizon event journal. When
	// non-nil, the pipeline records (image, "egress_ip", dst_ip) on
	// every net_connect event so a separate poller can fire
	// threshold rules over hour/day windows (slow C2, distinct-IP
	// fan-out, periodic egress). Nil-safe.
	LongWindow *longwindow.Store

	// CDNDNS is the Phase H.4 per-process recent-DNS cache feeding
	// the CDN cloaking classifier. Pipeline notes every DNS qname
	// here and consults it on net_connect to flag bare-IP TLS or
	// SNI/DNS mismatch against known CDN ranges.
	CDNDNS *cdndetect.DNSCache

	// FlowStats is the Phase H.1 per-image rolling byte counter.
	// Pipeline updates it on every net_bytes event and stamps
	// `flow_out_bytes_window` / `flow_in_bytes_window` on every
	// net_connect so CEL rules can fire on volume thresholds.
	FlowStats *flowstats.Counters

	// TLSPlaintext (Phase TLS-L2, opt-in): captures decoded TLS
	// plaintext from ebpf.ssl events for operator-authorized
	// binaries. Nil-safe and dormant unless the binary is in the
	// ledger's allow list. Every operator view is audited.
	TLSPlaintext *tlsledger.Ledger

	// TrustZone (Week 5): operator-assigned per-subject zone labels.
	// Nil-safe. When non-nil and no per-binary EgressPolicy stamped an
	// egress_policy_id tag, Handle() consults TrustZone for a fallback
	// decision and stamps trustzone_action / trustzone_label /
	// trustzone_reason on the event. Enforcement (deny push / verify
	// routing / Tor redirect) is Week 6 — for now the tags are
	// observation-only so operators can audit before turning the dial.
	TrustZone *trustzone.Manager

	// DedupeConnectOff is the kill switch of the connect dedupe (config
	// pipeline.dedupe_connect=false): both raw records of one connect() are then
	// evaluated, as before. The zero value keeps the dedupe ON.
	DedupeConnectOff bool
	dedupeOnce       sync.Once
	dedupe           *connectDedupe
	dedupeCap        int // test override of the state size cap (0 = default)
}

// Handle processes one event end-to-end. The full per-event chain:
//
//	1a. Image-hash enrichment on spawn events (exe_sha256 tag).
//	1. Durable persistence (cold store) — non-blocking, drops on
//	   overflow.
//	2. Session tracker ingest — identity events open/close sessions.
//	3. Per-binary baseline counter increment.
//	4. LOTL scoring on exec events (P-B.7).
//	5. Proc-tree update (spawn/exit/touch).
//	6. cgroup classification + event tagging.
//	7. Conn-state updates on net events.
//	8. Hot-store insert.
//	9. Evidence chain.Add (signed batch).
//
// 11. Rule engine evaluation.
// 12. Correlator ingest.
// 13. YARA scan on exec.
// 14. Argv-shape detectors (LOLBin, revshell, shm exec, webshell).
// 15. Capability-escalation classifier (capwatch).
// 16. Container-escape classifier (contescape).
// 17. ptrace classifier (ptraceguard).
// 18. Cloud-metadata abuse on outbound connect.
// 19. Brand-lookalike on DNS.
// 20. Threat-intel IP match on net events.
// 21. Beacon detector on outbound connect.
// 22. DNS observation collector (links qname → pid).
// 23. DNS exfiltration / tunneling detector.
// 24. NetIDS DGA scoring on DNS queries.
// 25. ML anomaly detector.
// 26. Ungated critical-severity alert.
//
// Same order as before P-RF.7b. Any reordering changes behavior
// and must be diff-tested against the golden corpus.
// observeTLSPlaintext is the TLS-L2 phase of Handle(): opt-in plaintext
// capture into the TLS ledger. Nil-safe — a no-op when the ledger is nil
// or the event isn't an ebpf.ssl payload. The ledger itself drops events
// whose binary isn't on the operator allow-list. Extracted from Handle()
// in P-RF.8 (incremental dispatch decomposition); behaviour-preserving,
// covered by pipeline_phases_test.go.
func (p *Pipeline) observeTLSPlaintext(ev model.Event) {
	if p.TLSPlaintext == nil || ev.Sensor != "ebpf.ssl" {
		return
	}
	var payload []byte
	if b64 := ev.Tags["payload_b64"]; b64 != "" {
		if decoded, err := base64.StdEncoding.DecodeString(b64); err == nil {
			payload = decoded
		}
	}
	if len(payload) == 0 {
		payload = []byte(ev.Tags["payload"])
	}
	if len(payload) == 0 {
		return
	}
	port := parseUint16(ev.Tags["dst_port"])
	p.TLSPlaintext.Observe(tlsledger.Event{
		Time:      ev.Time,
		Binary:    firstNonEmpty(ev.Image, ev.Comm),
		PID:       ev.PID,
		Direction: ev.Tags["direction"],
		PeerSNI:   ev.Tags["sni"],
		PeerIP:    ev.Tags["dst_ip"],
		PeerPort:  port,
		Payload:   payload,
	})
}

func (p *Pipeline) Handle(ctx context.Context, ev model.Event) {
	var storeMark uint64
	if p.StoreFilter != nil {
		storeMark = p.StoreFilter.Mark() // alerts raised after this point veto skipping this event's storage
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	scrubDroppedTags(ev.Tags) // dropped_* is stamped from engine state only (P2b-G)
	// session campaign facts are stamped from the root's Origin + the kernel
	// audit session only (stampWorkflowChain); a sensor cannot forge them.
	delete(ev.Tags, "session_origin_ip")
	delete(ev.Tags, "session_audit_id")
	if ev.Sensor == "ebpf.dns" {
		p.observeCageDNS(ev) // per-workload DNS-tunnel heuristic (cage_pivot.go)
		p.handleDNSCapture(ev)
		return
	}
	// One connect() = two raw net_connect records (tracepoint + kprobe): the
	// second is withheld from everything below (connect_dedupe.go).
	if !p.DedupeConnectOff {
		d := p.connectDedupe()
		if dup, kprobe, ok := d.observe(ev, time.Now()); ok && dup {
			p.handleConnectDuplicate(d, ev, kprobe)
			return
		}
	}
	// Phase L3: typed detector verdicts for this event, recorded per item
	// by unit learning (never carried in tags, so a sensor cannot forge or
	// erase them).
	var unitSig baseline.UnitSignal
	delete(ev.Tags, "baseline_known")
	delete(ev.Tags, "baseline_observing")
	delete(ev.Tags, "request_context_verified") // raw tags cannot authenticate runtime requests
	p.markPersistentFileTaintLoss(&ev)

	if ev.Execution != nil && ev.Execution.Authenticated && p.Workloads != nil {
		if err := p.Workloads.RevalidateReportedEvent(&ev); err != nil {
			delete(ev.Tags, "runtime_contract_violation")
			ev.Tags["learning_exclusion"] = err.Error()
		}
	} else {
		ev.Execution = nil
		delete(ev.Tags, "runtime_contract_violation")
		if p.Workloads != nil {
			p.Workloads.ObserveAndEnrichBehavior(ctx, &ev)
		} else {
			ev.Workload = nil
			delete(ev.Tags, "workload_identity_verified")
		}
	}
	p.bindEventWorkload(ev)

	// P2b-B: resolve the flow's origin/direction (connstate) before any
	// consumer sees it; dst_* survives only on outbound flows (netflow.go).
	p.observeNetFlow(&ev)

	// Phase TLS-L2: opt-in plaintext capture. Extracted to a named,
	// unit-tested method as the first step of the P-RF.8 incremental
	// Handle() decomposition (see docs/PIPELINE_HANDLE_DECOMPOSITION.md).
	p.observeTLSPlaintext(ev)

	if p.EgressLedger != nil && ev.Sensor == "ebpf.net" {
		kind := ev.Tags["kind"]
		if kind == "net_connect" || (kind == "net_bytes" && p.flowOutbound(ev)) {
			p.guardConsumer(ev, connstate.ConsumerLedger)
			le := egressledger.Event{
				Time:     ev.Time,
				Binary:   firstNonEmpty(ev.Image, ev.Comm),
				ExeSHA:   ev.Tags["exe_sha256"],
				UID:      ev.UID,
				PID:      ev.PID,
				PPID:     ev.ParentPID,
				Comm:     ev.Comm,
				Protocol: ev.Tags["protocol"],
				SNI:      ev.Tags["sni"],
				DNSName:  ev.Tags["dns_name"],
				Connect:  kind == "net_connect",
				DestIP:   parseIPOrNil(ev.Tags["dst_ip"]),
			}
			// tcp_connect kprobe fires only on the initiator → role=client.
			// net_bytes fires from tcp_sendmsg/recvmsg for BOTH client
			// and server sides; src_port is the authoritative tiebreaker.
			if kind == "net_connect" {
				le.Role = "client"
			}
			if pp := ev.Tags["dst_port"]; pp != "" {
				var n int
				_, _ = fmt.Sscanf(pp, "%d", &n)
				le.DestPort = uint16(n)
			}
			if sp := ev.Tags["src_port"]; sp != "" {
				var n int
				_, _ = fmt.Sscanf(sp, "%d", &n)
				le.SrcPort = uint16(n)
			}
			if cg := ev.Tags["cgroup_id"]; cg != "" {
				var n uint64
				_, _ = fmt.Sscanf(cg, "%d", &n)
				le.CGroupID = n
			}
			if b := parseUint(ev.Tags["bytes"]); b > 0 {
				if ev.Tags["direction"] == "in" || ev.Tags["dir"] == "in" {
					le.BytesIn = b
				} else {
					le.BytesOut = b
				}
			}
			// Classify the destination at the write site so the
			// ledger's smart per-class CIDR bucketing kicks in (exact
			// IP for raw/unknown/threat; /16 for cdn/cloud).
			if p.DestClassifier != nil && le.DestIP != nil {
				decision := p.DestClassifier.Classify(le.DestIP, le.SNI, le.DestPort)
				le.DestClass = string(decision.Class)
			}
			// Stamp the originating pid's cgroup origin (container id /
			// class / systemd unit) so per-container egress is
			// attributable. Optional; nil classifier leaves fields empty.
			if p.CGroupClassifier != nil && ev.PID != 0 {
				ci := p.CGroupClassifier.Classify(ev.PID)
				le.ContainerID = ci.ContainerID
				le.ContainerClass = ci.Class.String()
				le.Unit = ci.Unit
			}
			// service-role + parent-comm enrichment (descriptive; not in FlowKey).
			// parent_comm derivation mirrors the LOTL block: prefer the tag,
			// else resolve via proctree. app_kind isn't stamped yet at this
			// site (AppIdent runs later), so pass "" — the binary table is
			// the primary signal for Classify.
			parentComm := ev.Tags["parent_comm"]
			if parentComm == "" && p.ProcTree != nil && ev.ParentPID != 0 {
				if anc := p.ProcTree.Ancestors(ev.ParentPID, 1); len(anc) > 0 {
					parentComm = anc[0].Comm
				}
			}
			le.ParentComm = parentComm
			le.ServiceRole = string(servicerole.Classify(le.Binary, le.Comm, "", 0))
			// L7 protocol classification from already-captured signals.
			var payloadPrefix []byte
			if pb := ev.Tags["payload_b64"]; pb != "" {
				if dec, err := base64.StdEncoding.DecodeString(pb); err == nil {
					if len(dec) > 32 {
						dec = dec[:32]
					}
					payloadPrefix = dec
				}
			}
			// ALPN hint (EO.5b): the dpi sniffer records the client-
			// offered ALPN onto the Conn row from the TLS ClientHello.
			// Prefer the tag if present, else consult connstate.
			alpn := ev.Tags["alpn"]
			if alpn == "" && p.ConnTable != nil && ev.PID != 0 {
				alpn = lookupALPNFromConnstate(p.ConnTable, ev.PID, ev.Tags["dst_ip"], le.DestPort)
			}
			le.L7Protocol = string(l7proto.Classify(l7proto.Signals{
				L4:              le.Protocol,
				DstPort:         le.DestPort,
				SNI:             le.SNI,
				ALPN:            alpn,
				HTTPRequestLine: ev.Tags["http_request_line"],
				PayloadPrefix:   payloadPrefix,
				QUICConfirmed:   ev.Tags["quic_confirmed"] == "1",
			}))
			// App registry attribution (P3). Resolve the originating PID
			// to a declared app name so the egress dashboard can group
			// flows per app. Cheap: pure in-memory cgroup→app index.
			if p.AppLookup != nil && ev.PID != 0 {
				le.App = p.AppLookup(ev.PID)
			}
			p.EgressLedger.Observe(le)
		}
	}
	// Egress policy consultation (Week 3). Decides per-binary whether
	// this connect is ALLOW / OBSERVE / VERIFY / DENY. Stamps tags
	// only — egressguard (Week 4) will read them to install actual
	// denies. Default mode is observe for any binary without a signed
	// policy, so this is behavior-neutral until operators sign
	// stricter policies. Kept outside the EgressLedger-nil gate so
	// the policy engine still runs even when the ledger is disabled.
	if p.EgressPolicy != nil && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
		req := egresspolicy.Request{
			Binary:           firstNonEmpty(ev.Image, ev.Comm),
			UID:              ev.UID,
			Cgroup:           ev.Tags["cgroup_class"],
			DestIP:           parseIPOrNil(ev.Tags["dst_ip"]),
			DestPort:         parseUint16(ev.Tags["dst_port"]),
			Protocol:         ev.Tags["protocol"],
			SNI:              ev.Tags["sni"],
			DNSName:          ev.Tags["dns_name"],
			DestClass:        ev.Tags["dest_class"],
			Country:          ev.Tags["dst_country"],
			ASN:              ev.Tags["dst_asn"],
			Workload:         ev.Workload,
			PID:              ev.PID,
			CGroupID:         ev.CGroupID,
			Container:        ev.Container,
			ExecutableSHA256: ev.Tags["exe_sha256"],
		}
		if ev.KernelIdentity != nil && ev.KernelIdentity.Observed {
			req.PIDNamespaceID = ev.KernelIdentity.PIDNamespaceID
			req.PIDNamespaceObserved = true
		}
		decision := p.EgressPolicy.Decide(req)
		if ev.Tags == nil {
			ev.Tags = map[string]string{}
		}
		ev.Tags["egress_policy_action"] = decision.Action.String()
		ev.Tags["egress_policy_mode"] = string(decision.Mode)
		if decision.PolicyID != "" {
			ev.Tags["egress_policy_id"] = decision.PolicyID
		}
		if decision.MatchedBy != "" {
			ev.Tags["egress_policy_matched_by"] = decision.MatchedBy
		}
	}
	// Package-manager install-window tag (Phase K.2). Must stamp
	// BEFORE rules + correlator so chain rules can suppress on
	// legitimate apt/dpkg/dnf/snap transactions. Always stamp the
	// key (true or false) — CEL errors on missing-key access, so
	// correlator chains using `event.tags["pkg_install_window"]`
	// depend on the key always being present. Nil-safe (no stamp
	// when PkgMgr is unset, but downstream rules that reference the
	// tag won't fire in that configuration).
	if p.PkgMgr != nil {
		if ev.Tags == nil {
			ev.Tags = map[string]string{}
		}
		if p.PkgMgr.IsActive(ev.Time) {
			ev.Tags["pkg_install_window"] = "true"
		} else {
			ev.Tags["pkg_install_window"] = "false"
		}
	}

	// npm lifecycle context — stamps install_script=true on every event
	// from a process inside an npm/yarn/pnpm postinstall lineage.
	// CEL rules gate on event.tags["install_script"] == "true" to
	// distinguish supply-chain malware from legitimate tool invocations.
	if p.PkgLifecycle != nil && ev.PID != 0 {
		if ctx := p.PkgLifecycle.Tag(ev.PID); ctx != nil {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["install_script"] = "true"
			if ctx.PackageName != "" {
				ev.Tags["npm_package_name"] = ctx.PackageName
			}
			if ctx.LifecycleEvent != "" {
				ev.Tags["npm_lifecycle_event"] = ctx.LifecycleEvent
			}
		}
	}

	// Runtime-allowlist tag enrichment (P-PS.25). Set
	// event.tags["jit_allowlisted"] = "true" when the event's image
	// OR parent_image matches a known userland runtime. Rules in
	// pkg/response/policy.go and rule yamls already consult this
	// tag — setting it here is the systematic FP-reduction lever.
	if p.RuntimeAllow != nil {
		parentImage := ev.Tags["parent_image"]
		parentComm := ev.Tags["parent_comm"]
		if p.RuntimeAllow.MatchAny(ev.Image, ev.Comm) ||
			p.RuntimeAllow.MatchAny(parentImage, parentComm) {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["jit_allowlisted"] = "true"
		}
	}

	// 1a. Image-hash enrichment — runs BEFORE autobaseline so the
	// SHA-anchored ImageKey (exe_sha256 tag) is set when Observe/
	// IsKnown are called. A binary swap at the same path is
	// invisible without this ordering.
	p.enrichExecutableIdentity(ctx, &ev)
	p.enrichCgroupMove(&ev)
	p.enrichCageWorkload(&ev) // cage_workload / unix_risk tags (pkg/pipeline/cage_workload_tags.go)
	p.enrichCagePivot(&ev)    // loopback-relay listener tags + watch (pkg/pipeline/cage_pivot.go)

	// Resolve declared application identity before legacy baseline admission.
	p.identifyApplication(&ev)
	p.stampAttribution(&ev)
	if err := p.learningAllowed(ev); err != nil {
		ev.Tags["learnable"] = "false"
		ev.Tags["learning_exclusion"] = err.Error()
		delete(ev.Tags, "baseline_known")
	}

	// Autobaseline (P-AB.1): self-configuring per-host suppression.
	// In ModeObserve we record (image, behavior) silently and tag
	// the event so destructive rules know they're in the learning
	// window. In ModeDetect we tag matches against the sealed
	// profile so rules can branch on baseline_known.
	if p.AutoBaseline == nil && p.knownMaliciousIndicator(ev) && p.Emit != nil {
		p.Emit(model.Alert{Event: ev, RuleID: "baseline.poison_attempt", Reason: "Known malicious indicator excluded from baseline learning", Mode: model.ModeDetect, Action: "log", Class: 1})
	}
	if p.AutoBaseline != nil {
		// Even events without a legacy behavior projection must not train a
		// known-malicious executable into hourly expectations.
		b, _ := autobaseline.EventToBehavior(ev)
		if p.AutoBaseline.RejectIOC(autobaseline.ImageKey(ev), b) {
			ev.Tags["learnable"] = "false"
			ev.Tags["learning_exclusion"] = "known malicious indicator"
			delete(ev.Tags, "baseline_known")
		}
		switch p.AutoBaseline.Mode() {
		case autobaseline.ModeObserve:
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["baseline_observing"] = "true"
		case autobaseline.ModeDetect:
			if b, ok := autobaseline.EventToBehavior(ev); ok && p.baselineFamiliarityAllowed(ev) {
				if p.AutoBaseline.IsKnown(autobaseline.ImageKey(ev), b) {
					if ev.Tags == nil {
						ev.Tags = map[string]string{}
					}
					ev.Tags["baseline_known"] = "true"
				}
			}
		}
	}

	// Burst detectors (P-AB.13). Per-PID sliding-window counters
	// that emit a synthetic alert when a single PID's
	// file-open-rate or spawn-rate crosses a threshold (the
	// steady-state shape of credential-scan / workspace-recon
	// malware). JIT runtimes are exempt via jit_allowlisted set
	// earlier in this function.
	//
	// We don't gate on baseline_observing here — burst bursts are
	// loud-by-construction and a Megalodon-shaped attack on day 0
	// should still produce a visible signal even while the
	// autobaseline learns. The response engine's gate still
	// strips destructive actions during observe.
	if ev.PID != 0 && ev.Tags["jit_allowlisted"] != "true" {
		now := time.Now().UTC()
		// Process-spawn burst: count ebpf.proc/spawn events
		// keyed by PARENT pid (the spawner is what we want to
		// flag, not each child).
		if p.SpawnBurst != nil && ev.Sensor == "ebpf.proc" &&
			ev.Tags["kind"] == "proc_spawn" && ev.ParentPID != 0 &&
			!burstAllowlistedChild(ev.Comm) {
			if cross, count := p.SpawnBurst.Observe(ev.ParentPID, now); cross {
				// Warn, not High: a standalone spawn burst has a high
				// benign base rate on multi-service / control-panel hosts
				// (package managers, plesk maintenance, shell scripts
				// spawning coreutils — see prod FP analysis 2026-06-05).
				// It stays a full input to correlation chains, which
				// elevate genuinely malicious bursts to a High
				// verdict.incident; only the raw rule is de-escalated.
				p.emitBurst(ev, "process_spawn_burst", ev.ParentPID, count,
					"PID spawned >threshold children in window", model.SeverityWarn)
			}
		}
		// File-read burst: any ebpf event whose kind is file_open
		// or whose tag indicates a path read. xhelix's eBPF
		// emits kind=file_open on openat for tracked watch paths;
		// we count on that.
		if p.FileReadBurst != nil && ev.Sensor == "ebpf" &&
			ev.Tags["kind"] == "file_open" {
			if cross, count := p.FileReadBurst.Observe(ev.PID, now); cross {
				// High: mass file-read bursts are ransomware/staging-shaped
				// and far higher-signal than spawn bursts.
				p.emitBurst(ev, "file_read_burst", ev.PID, count,
					"PID opened >threshold files in window", model.SeverityHigh)
			}
		}
		// File-mediated taint inheritance (T02 commit 3): on file_open
		// events for tracked paths, fetch the writer's provenance from
		// FileTaint and merge it into the reader's CausalSet. The
		// reader's PrimarySource is unchanged unless the reader has no
		// prior source — in which case we attribute the writer's
		// primary as the reader's PrimarySource via AttributeSource.
		// Nil-safe.
		if p.FileTaint != nil && p.ProcTree != nil &&
			isEBPFFileOpen(ev) && ev.PID != 0 {
			if path := ev.Tags["path"]; path != "" {
				if prov, ok := p.FileTaint.Lookup(path); ok {
					p.mergeProcessEvent(ev, prov.Set)
					if prov.LastWriterPrimary != 0 {
						p.attributeProcessEvent(ev, prov.LastWriterPrimary)
					}
					// Stamp the writer hint on the event so downstream
					// rules + sinks can correlate without a second
					// lookup.
					ev.Tags["file_writer_primary"] = fmt.Sprintf("%d", uint64(prov.LastWriterPrimary))
					ev.Tags["file_writer_set_hash"] = fmt.Sprintf("%016x", prov.SetHash)
				}
			}
		}
		// Clean up PID counters on proc_exit so PID reuse doesn't
		// carry false history.
		if ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_exit" {
			if p.SpawnBurst != nil {
				p.SpawnBurst.Forget(ev.PID)
			}
			if p.FileReadBurst != nil {
				p.FileReadBurst.Forget(ev.PID)
			}
		}
	}

	// Cron classifier (P-AB.8). When a FIM event touches a cron
	// path, read the file and stamp content/owner tags so the
	// rule engine can fire on the malware shapes (curl|bash,
	// /tmp scripts, web-user-added entries) without needing a
	// sandbox.
	if (ev.Sensor == "fim" || ev.Sensor == "fim.drift") && ev.Tags != nil {
		if path := ev.Tags["path"]; isCronPath(path) {
			tags := cronclassify.Classify(path)
			for k, v := range tags {
				ev.Tags[k] = v
			}
			if score := cronclassify.Suspicion(tags); score > 0 {
				ev.Tags["cron_suspicion"] = fmt.Sprintf("%d", score)
			}
		}
	}

	// WebDrop: web-server worker writing PHP into a docroot.
	// Catches the in-process dropper pattern (file_put_contents from php-fpm)
	// that webshellguard (argv-based) misses. inotify doesn't carry the writer
	// pid/comm, so we recover it from BRPWriterCache when available.
	if (ev.Sensor == "fim" || ev.Sensor == "fim.drift") && ev.Tags != nil &&
		(ev.Tags["create"] == "true" || ev.Tags["write"] == "true") {
		filePath := ev.Tags["path"]
		spec := webdrop.Spec{Path: filePath}
		if p.BRPWriterCache != nil && filePath != "" {
			if w, ok := p.BRPWriterCache.Lookup(filePath, ev.Time); ok {
				spec.ActorComm = w.Comm
				spec.ActorExe = w.ExePath
			}
		}
		if v := webdrop.Scan(spec); v.Hit {
			wdEv := model.NewEvent("webdrop", webdropModelSeverity(v.Severity))
			wdEv.Host = ev.Host
			wdEv.Time = ev.Time
			wdEv.Comm = spec.ActorComm
			wdEv.Image = spec.ActorExe
			wdEv.Tags = map[string]string{
				"path":    filePath,
				"signals": strings.Join(v.Signals, "; "),
			}
			p.Emit(model.Alert{
				Event:  wdEv,
				RuleID: "webdrop.php_drop",
				Reason: v.Reason + ": " + strings.Join(v.Signals, "; "),
				Mode:   model.ModeDetect,
			})
		}
	}

	// File-mediated taint provenance recording (T02 commit 3): on FIM
	// write events for tracked paths, record (path → writer's
	// CausalSet). Later file_open events on the same path will look
	// this up and inherit the writer's set into the reader's
	// CausalSet. Nil-safe.
	if p.FileTaint != nil && p.ProcTree != nil &&
		(ev.Sensor == "fim" || ev.Sensor == "fim.drift") &&
		ev.PID != 0 && ev.Tags != nil &&
		(ev.Tags["write"] == "true" || ev.Tags["create"] == "true") {
		if path := ev.Tags["path"]; path != "" {
			primary, cs := p.sourceOfProcessEvent(ev)
			if primary != 0 || !cs.IsEmpty() {
				if err := p.FileTaint.RecordWriteChecked(path, primary, cs, ev.Time); err != nil {
					p.markFileTaintLoss(&ev, err.Error())
				} else if p.FileTaint.HasLoss() {
					p.markPersistentFileTaintLoss(&ev)
				}
			}
		}
	}

	// Feed session tracker first — it consumes identity
	// events to open/close sessions and tags subsequent
	// process spawns with the active session.
	if p.SessionTracker != nil {
		p.SessionTracker.Ingest(ev)
	}
	// Mint v2 SourceAnchors from identity events. The minter
	// inspects ev.Tags and is a no-op for non-mintable events,
	// so we can call it on every event cheaply. Errors are
	// logged not propagated — anchor persistence failure must
	// not stop the rule engine. T01.
	if p.SourceMinter != nil && (!isSSHAccepted(ev) || p.admitSSHLogin(&ev)) {
		if id, err := p.SourceMinter.MintFromEventWithParent(ctx, ev, p.sudoParentHint(ctx, ev)); err != nil && p.Log != nil {
			p.Log.Warn("source anchor mint failed", "err", err)
		} else if id != 0 {
			// Stamp the new anchor id on the originating event so the
			// rule engine and downstream sinks can correlate.
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["source_anchor_id"] = fmt.Sprintf("%d", uint64(id))
			// If the identity event carries a known PID (e.g. PAM
			// session_open carries the session leader's pid), attach
			// the new anchor to the live process so subsequent events
			// inherit via proctree. T02 — propagation.
			if ev.PID != 0 && p.ProcTree != nil {
				p.attributeProcessEvent(ev, lineage.LineageID(id))
			}
			p.onSSHLogin(ev, lineage.LineageID(id))
		}
	}
	// LOTL scoring (P-B.7): on exec events, look up the
	// (binary, parent_comm) risk score from the catalog
	// and stamp it on the event. CEL rules then fire on
	// thresholds. Skips entirely if the binary isn't a
	// tracked LOTL binary — fast path for the 95% case.
	if p.Catalog != nil &&
		(ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc") &&
		p.Catalog.LOTLBinary(ev.Comm) {
		parentComm := ev.Tags["parent_comm"]
		// No sensor stamps parent_comm today — derive it from
		// procTree if available.
		if parentComm == "" && p.ProcTree != nil && ev.ParentPID != 0 {
			if anc := p.ProcTree.Ancestors(ev.ParentPID, 1); len(anc) > 0 {
				parentComm = anc[0].Comm
			}
		}
		if score, ok := p.Catalog.LOTLScore(ev.Comm, parentComm); ok {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["lotl_score"] = fmt.Sprintf("%d", score)
			if parentComm != "" {
				ev.Tags["parent_comm"] = parentComm
			}
		}
	}

	// Feed proc tree
	if p.ProcTree != nil {
		switch ev.Sensor {
		case "ebpf.spawn", "ebpf.proc", "ebpf.fork":
			if ev.Sensor == "ebpf.fork" && ev.Tags["kind"] != "proc_fork" {
				break
			}
			if ev.Sensor == "ebpf.proc" && ev.Tags["kind"] != "" && ev.Tags["kind"] != "proc_spawn" {
				if processID, ok := processIdentity(ev); ok && ev.CGroupID != 0 {
					p.ProcTree.TouchProcess(processID, ev.CGroupID)
				} else {
					p.ProcTree.Touch(ev.PID)
				}
				break
			}
			// If the spawn event carries an explicit source_anchor_id
			// (sensor pre-attribution, rare), honour it. Otherwise
			// proctree.OnSpawn inherits PrimarySource + CausalSet from
			// the parent PID automatically. T02.
			var explicitSource lineage.LineageID
			if sa := ev.Tags["source_anchor_id"]; sa != "" {
				if n, err := strconv.ParseUint(sa, 10, 64); err == nil {
					explicitSource = lineage.LineageID(n)
				}
			}
			processID, identityKnown := processIdentity(ev)
			node := proctree.Node{
				PID:           ev.PID,
				PPID:          ev.ParentPID,
				Identity:      processID,
				Comm:          ev.Comm,
				Image:         ev.Tags["image"],
				ExecImage:     ev.Image, // exec records only; empty for fork records
				UID:           ev.UID,
				CGroupID:      ev.CGroupID,
				Container:     ev.Container,
				PrimarySource: explicitSource,
			}
			if l, sid, ok := ev.KernelIdentity.AuditSession(); ok && identityKnown {
				node.AuditLoginUID, node.AuditSessionID, node.AuditKnown = l, sid, true
			}
			if !identityKnown {
				node.Identity.PID = ev.PID
			} else {
				node.ClaimedParent, node.ClaimedParentCGroupID = claimedParentFromEvent(ev, processID)
				if ev.Sensor == "ebpf.fork" && ev.Tags["fork_clone_parent"] != "true" {
					// A fork record's header comm is the forking parent's
					// (not for clone(CLONE_PARENT), whose parent is another task).
					node.ClaimedParentComm = ev.Comm
				}
				if ev.Tags["fork_clone_parent"] == "true" {
					node.ForkerIdentity = forkerIdentityFromEvent(ev, processID)
				}
			}
			if ev.Workload != nil && ev.Workload.Authenticated {
				node.Workload = ev.Workload
			}
			if !p.ProcTree.OnSpawn(node) {
				if ev.Tags == nil {
					ev.Tags = map[string]string{}
				}
				ev.Tags["process_tree_admission"] = "rejected"
			}
			// P2b-E: a child of a pool worker keeps the request that was current
			// when IT was created, not the one current when we process it.
			p.requestSpawnFixup(ev)
			if ev.Sensor == "ebpf.fork" {
				// Fork-only child: graph it (inheriting the parent's source
				// under the same scope rules) and give it the same unit /
				// container root an exec would. The hot graph, package
				// lifecycle and image paths stay exec-driven: a fork has no
				// new image and its exec (if any) re-enters above.
				p.attributeSystemdRoot(ctx, ev)
				p.attributeContainerRoot(ctx, ev)
				p.observeAuditSession(&ev)
				p.fileChainOnProc(&ev)
				break
			}
			p.populateHotGraph(ev, explicitSource)
			p.PkgLifecycle.TagSpawn(ev.PID, ev.ParentPID)
			// Root Emitters "B": give processes under a systemd service unit a
			// non-admin RootSystemd lineage root. Runs HERE — after OnSpawn has
			// graphed ev.PID — so AttributeSource lands on a graphed node (the
			// general MintFromEvent at the top of Handle runs before OnSpawn,
			// too early to attribute a spawn's own PID). Mint one anchor per
			// unit (cached), reuse it for every later spawn in the same unit so
			// the whole unit subtree inherits the root via proctree.
			p.attributeSystemdRoot(ctx, ev)
			// Container slice: a process inside a container payload cgroup gets
			// a RootContainer anchor keyed by container id. Runs after systemd
			// attribution because a real *.service always wins; only genuinely
			// containerised processes (no host service unit) fall through to
			// here. This is what makes Dockerised WordPress learnable/lockable.
			p.attributeContainerRoot(ctx, ev)
			// P2b-D: bind the process to its ssh login session by kernel audit
			// identity (loginuid, sessionid). Runs last so a bound session root
			// supersedes only an inherited sshd-service launcher root.
			p.observeAuditSession(&ev)
			// P2b-G: after every root emitter, so the dropped writer's causal set
			// is merged on top of (never instead of) the executor's own root.
			p.fileChainOnProc(&ev)
		case "ebpf.exit":
			if ev.TID != 0 && ev.TID != ev.PID {
				break
			} // a worker-thread exit does not retire its TGID
			if processID, ok := processIdentity(ev); ok && ev.CGroupID != 0 {
				p.ProcTree.OnExitProcess(processID, ev.CGroupID)
			} else {
				p.ProcTree.OnExit(ev.PID)
			}
			if p.HotGraph != nil && p.ProcKeys != nil && ev.PID != 0 {
				// Cache-only lookup — the process is gone, so don't read
				// /proc. It was cached at spawn; a miss just means we never
				// graphed it (very short-lived), which is fine.
				if pk, ok := p.ProcKeys.Get(ev.PID); ok {
					p.HotGraph.MarkExit(pk, ev.Time)
				}
			}
			p.PkgLifecycle.OnExit(ev.PID)
			if p.Requests != nil {
				if processID, ok := processIdentity(ev); ok {
					p.Requests.OnExit(processID)
				}
			}
			if p.CGroupClassifier != nil {
				p.CGroupClassifier.Forget(ev.PID)
			}
		default:
			if processID, ok := processIdentity(ev); ok && ev.CGroupID != 0 {
				p.ProcTree.TouchProcess(processID, ev.CGroupID)
			} else {
				p.ProcTree.Touch(ev.PID)
			}
		}
	}

	// Classify pid into cgroup class and stamp the event so
	// downstream rules + UI can filter user/system/container.
	// Cached per pid and validated against the event's kernel cgroup id.
	// Process-exit records are NOT classified: the pid was just Forgotten
	// above, and re-reading /proc for an exited (possibly already reused)
	// pid would cache a stale or wrong entry.
	if p.CGroupClassifier != nil && ev.PID != 0 && !isProcessExitEvent(ev) {
		if info := p.CGroupClassifier.ClassifyCgroup(ev.PID, ev.CGroupID); info.Class != cgroupclass.ClassUnknown {
			ev.Tags["cgroup_class"] = info.Class.String()
			if info.Unit != "" {
				ev.Tags["cgroup_unit"] = info.Unit
			}
			if info.UserID != "" {
				ev.Tags["cgroup_user_id"] = info.UserID
			}
			if info.ContainerID != "" && ev.Tags["container_id"] == "" {
				ev.Tags["container_id"] = info.ContainerID
			}
		}
	}

	if p.ConnTable != nil && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
		feedConnstate(p.ConnTable, p.CGroupClassifier, ev)
		// Resolve the connection's destination to a target SERVICE NAME so the
		// CrossApp verifier domain can score the (actor_app → target) network
		// edge — the topology the audit found the scorer was blind to
		// (dst_app was a dead read). Coarse by design: a service name inferred
		// from the destination port / unix socket / SNI, matching the scorer's
		// vocabulary (mysql/redis/postgres/php-fpm/...). Empty when unknown.
		if _, set := ev.Tags["dst_app"]; !set {
			if svc := destServiceName(ev.Tags["dst_port"], ev.Tags["dst_socket"], ev.Tags["sni"]); svc != "" {
				ev.Tags["dst_app"] = svc
			}
		}
		// Cross-app EDGE scoring for network edges, INDEPENDENT of the per-app
		// BRP DecisionVerify gate (the audit found the CrossApp scorer was
		// unreachable for net edges — it only ran under DecisionVerify, which
		// needs a matched per-app profile). Here we score every attributed
		// (actor_service → target_service) network edge with the same built-in
		// CrossApp table + signed BRP edges, and stamp the result so the
		// topology (nginx→php-fpm→mysql) is visible and feeds correlation.
		p.scoreCrossAppEdge(&ev)
		// snicheck: queue a deferred SNI check for this outbound
		// connect. The detector itself filters by port + allowlist.
		if p.SNICheck != nil {
			if dst := ev.Tags["dst_ip"]; dst != "" {
				if ip := net.ParseIP(dst); ip != nil {
					port := uint16(0)
					if pp := ev.Tags["dst_port"]; pp != "" {
						var n int
						_, _ = fmt.Sscanf(pp, "%d", &n)
						port = uint16(n)
					}
					p.SNICheck.Note(ev.PID, ev.Comm, ev.Image, ev.UID, ip, port)
				}
			}
		}
	}
	// Fuse SP-3 DB semantics onto the cross-app graph: a db_query event is an
	// operation on the (actor_service → db_engine) edge. Recording it at query
	// granularity makes the edge read "php-fpm → mysql: SELECT wp_posts" rather
	// than just "php-fpm → mysql".
	if p.EdgeObserver != nil && ev.Tags["kind"] == "db_query" {
		if verb := ev.Tags["db_verb"]; verb != "" {
			actor := crossAppActorName(ev.Comm, ev.Image)
			target := ev.Tags["db_engine"]
			if actor != "" && target != "" {
				op := verb
				if obj := ev.Tags["db_object"]; obj != "" {
					op = verb + " " + obj
				}
				p.EdgeObserver.ObserveOp(ev.Time, actor, target, "net_connect", op)
				ev.Tags["cross_app_edge"] = actor + "→" + target
			}
		}
	}

	// Root Emitters "B" (app tier): a FastCGI request received by a php-fpm
	// worker mints a per-request web root and attributes the worker's subtree
	// to it, so the worker's later DB/file events inherit the originating
	// request as their source root. Join-free — worker PID + request identity
	// ride the same fcgi_request event. Guarded on kind + non-nil deps inside.
	p.observeRequestScope(ctx, &ev)
	p.attributeWebRoot(ctx, &ev)
	p.stampWorkflowChain(&ev)
	p.hopDB(&ev)
	p.fileChainNote(ctx, &ev)

	// EgressLedger second-pass enrichment (dst_port, bytes, cgroup_id)
	// runs from the top-of-Handle hook above.
	_ = ev

	// Phase H.1 per-image rolling byte counter. Nil-safe.
	if p.FlowStats != nil && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_bytes" && p.flowOutbound(ev) {
		p.guardConsumer(ev, connstate.ConsumerFlowStat)
		img := ev.Image
		if img == "" {
			img = ev.Comm
		}
		if img != "" {
			if b := parseUint(ev.Tags["bytes"]); b > 0 {
				dir := flowstats.DirOut
				if ev.Tags["dir"] == "in" {
					dir = flowstats.DirIn
				}
				p.FlowStats.Add(img, dir, b, ev.Time)
			}
		}
	}
	// Stamp rolling totals on net_connect for CEL rule consumption.
	if p.FlowStats != nil && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
		img := ev.Image
		if img == "" {
			img = ev.Comm
		}
		if img != "" {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["flow_out_bytes_window"] = u64s(p.FlowStats.Sum(img, flowstats.DirOut, ev.Time))
			ev.Tags["flow_in_bytes_window"] = u64s(p.FlowStats.Sum(img, flowstats.DirIn, ev.Time))
		}
	}

	// Procscrape allowlist verdict — tags cred_proc_scrape=true
	// when an unallowlisted reader opened /proc/<other-pid>/{environ,
	// maps,mem,auxv}. Runs before rule eval so rules can branch on
	// the verdict; runs before HotStore.Insert so persisted events
	// carry the tag for forensic review.
	if p.ProcScrape != nil && ev.Tags["kind"] == "proc_scrape" {
		p.ProcScrape.Enrich(&ev)
	}

	// Asset classification (Phase B.1 / J.3). Stamped BEFORE the
	// rules engine so CEL rules can branch on `event.tags["asset_class"]`
	// (e.g. messaging_platform_egress rule from Phase J.3). The
	// per-event chain originally stamped asset_class much later in
	// pipeline.Handle, after Rules.Eval — meaning rules never saw the
	// tag. This block runs the same Resolver but at the right point.
	// Idempotent — the later stamping block re-applies on the same
	// event (no harm; same Resolver, same inputs, same result).
	if p.AssetResolver != nil {
		if ev.Tags == nil {
			ev.Tags = map[string]string{}
		}
		role := ev.Tags["app_role"]
		if path := ev.Tags["path"]; path != "" {
			if c := p.AssetResolver.ClassifyPath(path, role); c != assetclass.ClassUnknown {
				ev.Tags["asset_class"] = string(c)
			}
		} else if sock := ev.Tags["dst_socket"]; sock != "" {
			if c := p.AssetResolver.ClassifySocket(sock); c != assetclass.ClassUnknown {
				ev.Tags["asset_class"] = string(c)
			}
		} else if ip := ev.Tags["dst_ip"]; ip != "" {
			sni := ev.Tags["sni"]
			var port uint16
			if portStr := ev.Tags["dst_port"]; portStr != "" {
				if n, err := strconv.ParseUint(portStr, 10, 16); err == nil {
					port = uint16(n)
				}
			}
			if c := p.AssetResolver.ClassifyHost(ip, sni, port); c != assetclass.ClassUnknown {
				ev.Tags["asset_class"] = string(c)
			}
		}
	}

	// Reputation enrichment must precede rule eval: outbound_to_known_bad,
	// outbound_to_tor and domain_reputation_* match the tags it sets.
	p.DomainRep.EnrichEvent(&ev)

	// Rules
	if p.Rules != nil {
		p.Rules.Eval(ctx, ev)
	}

	// Correlator. Stamp event.CGroupID into Tags so correlator
	// rules can group_by:cgroup_id (Phase J.2 dropped-binary chain
	// rule depends on this; extractGroup only reads Tags).
	if p.Correlator != nil {
		if ev.CGroupID != 0 {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			if ev.Tags["cgroup_id"] == "" {
				ev.Tags["cgroup_id"] = strconv.FormatUint(ev.CGroupID, 10)
			}
		}
		p.Correlator.Ingest(ctx, ev)
	}

	// YARA scan on execve events
	if p.YaraScanner != nil && p.YaraScanner.Enabled() && ev.Sensor == "ebpf.spawn" {
		if a := p.YaraScanner.ScanEvent(ctx, ev); a != nil {
			unitSig |= baseline.UnitSigYara
			p.Emit(*a)
		}
	}

	// ── Detector wire-ups (Integration #4) ──────────────
	// On every spawn event, run argv-shape classifiers.
	if ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc" {
		exe := ev.Image
		argv := splitArgv(ev.Tags["argv"])
		parentExe := ev.Tags["parent_exe"]

		// LOLBin context scoring
		if v := lolbin.Classify(lolbin.Spawn{
			Exe: exe, Argv: argv, ParentExe: parentExe,
			CGroupClass: ev.Tags["cgroup_class"],
		}); v.Severity >= lolbin.SeverityMedium {
			if v.Severity >= lolbin.SeverityHigh {
				unitSig |= baseline.UnitSigLolbinHigh
			} else {
				unitSig |= baseline.UnitSigLolbinMedium
			}
			p.Emit(model.Alert{
				Event: ev, RuleID: "lolbin.suspicious",
				Reason: fmt.Sprintf("LOLBin %s in suspicious context: %s",
					v.Tool, strings.Join(v.Reasons, "; ")),
				Mode: model.ModeDetect,
			})
		}
		// Reverse-shell argv shape
		if rs := revshell.Best(argv); rs.Confidence >= 70 {
			unitSig |= baseline.UnitSigRevshell
			p.Emit(model.Alert{
				Event: ev, RuleID: "revshell.detected",
				Reason: fmt.Sprintf("Reverse-shell pattern %s (conf %d): %s",
					rs.Pattern, rs.Confidence, rs.Description),
				Mode: model.ModeDetect,
			})
		}
		// tmpfs exec
		if p.ShmDet != nil {
			if v := p.ShmDet.Evaluate(shmguard.Spawn{
				Exe: exe, Argv: argv, UID: ev.UID,
			}); v.Severity >= shmguard.SeverityHigh {
				unitSig |= baseline.UnitSigShmExec
				p.Emit(model.Alert{
					Event: ev, RuleID: "shm.exec",
					Reason: "exec from " + v.Mount + ": " + strings.Join(v.Reasons, "; "),
					Mode:   model.ModeDetect,
				})
			}
		}
		// Webshell heuristic (php/python/node/ruby/perl -e with exec patterns)
		if wsh := webshellguard.Scan(webshellguard.Spec{
			Exe: exe, Argv: argv, ParentExe: parentExe,
		}); wsh.Family != webshellguard.FamilyNone && wsh.Confidence >= 70 {
			unitSig |= baseline.UnitSigWebshell
			p.Emit(model.Alert{
				Event: ev, RuleID: "webshell.argv",
				Reason: fmt.Sprintf("webshell %s (conf %d): %s",
					wsh.Family, wsh.Confidence, wsh.Reason),
				Mode: model.ModeDetect,
			})
		}
	}

	// Capability escalation (capset tracepoint).
	//
	// P-PS.25: skip when the runtime-allowlist matched (typically
	// sudo, su, systemd, runc — all of which legitimately gain
	// capability sets by design). The signal is preserved in the
	// event's tags for takeover scoring; only the standalone alert
	// is suppressed to keep operator triage focused on anomalous
	// capability gains.
	if ev.Sensor == "ebpf.cap" && ev.Tags["capset"] == "true" {
		eff := parseHexUint64(ev.Tags["cap_effective"])
		if f := capwatch.Classify(capwatch.Change{
			EffectiveAfter: eff,
			PID:            ev.PID, Comm: ev.Comm, Exe: ev.Image,
		}); f.Severity >= capwatch.SeverityHigh && len(f.Gained) > 0 &&
			ev.Tags["jit_allowlisted"] != "true" {
			p.Emit(model.Alert{
				Event: ev, RuleID: "cap.gained",
				Reason: "gained capabilities: " + strings.Join(f.Gained, ", "),
				Mode:   model.ModeDetect,
			})
		}
	}

	// Container-escape (pivot_root + unshare).
	if ev.Sensor == "ebpf.ns" {
		var spec contescape.Spec
		spec.PID = ev.PID
		spec.Comm = ev.Comm
		spec.Exe = ev.Image
		spec.CGroupClass = ev.Tags["cgroup_class"]
		if ev.Tags["kind"] == "pivot_root" {
			spec.Syscall = contescape.SyscallPivotRoot
		} else if ev.Tags["kind"] == "unshare" {
			spec.Syscall = contescape.SyscallUnshare
			spec.Flags = parseHexUint64(ev.Tags["unshare_flags"])
		}
		if spec.Syscall != 0 {
			if f := contescape.Classify(spec); f.Severity >= contescape.SeverityHigh {
				p.Emit(model.Alert{
					Event: ev, RuleID: "contescape.detected",
					Reason: strings.Join(f.Reasons, "; "),
					Mode:   model.ModeDetect,
				})
			}
		}
	}

	// Ptrace classifier (existing ebpf ptrace events).
	if ev.Tags["ptrace_attach"] == "true" {
		if f := ptraceguard.Classify(ptraceguard.Spec{
			Request:   parseUint32(ev.Tags["ptrace_request"]),
			SourcePID: ev.PID, SourceComm: ev.Comm, SourceExe: ev.Image,
			TargetPID:   parseUint32(ev.Tags["ptrace_target_pid"]),
			TargetComm:  ev.Tags["ptrace_target"],
			CGroupClass: ev.Tags["cgroup_class"],
		}); f.Severity >= ptraceguard.SeverityHigh {
			p.Emit(model.Alert{
				Event: ev, RuleID: "ptrace.suspicious",
				Reason: f.RequestName + " — " + strings.Join(f.Reasons, "; "),
				Mode:   model.ModeDetect,
			})
		}
		// T02 commit 4 — injection attribution: the ptrace target
		// inherits the attacker's source. If the target already had a
		// different source, this flips its CausalSet to Ambiguous,
		// which the verification engine treats as "PrimarySource
		// conflicted" — a hard signal of compromise.
		if p.ProcTree != nil {
			if targetPID := parseUint32(ev.Tags["ptrace_target_pid"]); targetPID != 0 {
				attackerPrimary, attackerSet := p.sourceOfProcessEvent(ev)
				if attackerPrimary != 0 {
					p.ProcTree.AttributeSource(targetPID, attackerPrimary)
				}
				if !attackerSet.IsEmpty() {
					p.ProcTree.MergeCausalSet(targetPID, attackerSet)
				}
			}
		}
	}

	// T02 commit 4 — outbound source attribution: stamp the connecting
	// PID's PrimarySource + CausalSet hash on the event so downstream
	// detectors (connstate, egressmon, cloud-meta, brand-lookalike,
	// IOC match) can attribute the flow to a session without a second
	// lookup. Empty when the PID has no attribution yet (e.g. pre-mint
	// daemons), which is fine — the tag stays absent and downstream
	// rules can branch on its presence.
	if p.ProcTree != nil && ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
		if processID, ok := processIdentity(ev); ok && ev.CGroupID != 0 {
			primary, cs := p.ProcTree.SourceOfProcess(processID, ev.CGroupID)
			if primary != 0 {
				if ev.Tags == nil {
					ev.Tags = map[string]string{}
				}
				ev.Tags["source_anchor_id"] = fmt.Sprintf("%d", uint64(primary))
				ev.Tags["source_set_hash"] = fmt.Sprintf("%016x", cs.Hash())
				if cs.Ambiguous() {
					ev.Tags["source_ambiguous"] = "true"
				}
			}
		}
	}

	// Cloud-metadata abuse on outbound connects.
	// Phase H.4 CDN cloaking detector. Two hooks:
	//   (a) feed DNS qnames per-process into the cache, and
	//   (b) on net_connect, classify (procKey, dst_ip, sni) against
	//       CDN ranges; stamp `cdn_provider` and `cdn_cloaking_reason`
	//       tags so CEL rules can fire.
	if p.CDNDNS != nil {
		if ev.Sensor == "netids" && ev.Tags["event_type"] == "dns" {
			if qname := ev.Tags["dns_qname"]; qname != "" {
				key := ev.Image
				if key == "" {
					key = ev.Comm
				}
				if key != "" {
					p.CDNDNS.Note(key, qname, ev.Time)
				}
			}
		}
		if ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
			key := ev.Image
			if key == "" {
				key = ev.Comm
			}
			reason, prov := cdndetect.Classify(key, ev.Tags["dst_ip"], ev.Tags["sni"], p.CDNDNS, ev.Time)
			if prov != cdndetect.ProviderUnknown {
				if ev.Tags == nil {
					ev.Tags = map[string]string{}
				}
				ev.Tags["cdn_provider"] = string(prov)
				if reason != cdndetect.ReasonNone {
					// Only the SNI/DNS mismatch is recorded: at connect the
					// SNI is usually not yet known, so connect-time
					// "bare IP to CDN" is not evidence of a missing SNI.
					if reason == cdndetect.ReasonSNIDNSMiss {
						unitSig |= baseline.UnitSigCDNFronting
					}
					ev.Tags["cdn_cloaking_reason"] = string(reason)
				}
			}
		}
	}

	// Phase H.2 long-window recorder. Logs (image, "egress_ip", dst_ip)
	// for every net_connect so the long-window poller can fire on
	// slow-burn fan-out (e.g. distinct dst IPs ≥ N over 24h per image).
	// Errors are non-fatal — recording is best-effort.
	if p.LongWindow != nil && ev.Sensor == "ebpf.net" &&
		ev.Tags["kind"] == "net_connect" {
		dst := ev.Tags["dst_ip"]
		img := ev.Image
		if img == "" {
			img = ev.Comm
		}
		if dst != "" && img != "" {
			_ = p.LongWindow.Record(ev.Time, img, "egress_ip", dst)
		}
	}

	if ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_connect" {
		if hit, ok := cloudmeta.Classify(cloudmeta.Context{
			IP: ev.Tags["dst_ip"], Comm: ev.Comm,
			ParentExe: ev.Tags["parent_exe"],
		}); ok && hit.Severity >= cloudmeta.SeverityHigh {
			unitSig |= baseline.UnitSigIMDSUnexpected
			p.Emit(model.Alert{
				Event: ev, RuleID: "metadata.access_by_unexpected",
				Reason: hit.Reason + " (" + string(hit.Provider) + ")",
				Mode:   model.ModeDetect,
			})
		}
	}

	// Brand-local phishing on DNS queries.
	if p.BrandDet != nil && ev.Sensor == "netids" && ev.Tags["event_type"] == "dns" {
		if qname := ev.Tags["dns_qname"]; qname != "" {
			if m := p.BrandDet.Classify(qname); m.Family != brandcheck.FamilyNone &&
				m.Severity >= brandcheck.SeverityHigh {
				p.Emit(model.Alert{
					Event: ev, RuleID: "phishing.brand_lookalike",
					Reason: string(m.Family) + " of " + m.Brand + ": " + m.Reason,
					Mode:   model.ModeDetect,
				})
			}
		}
	}

	// ── End detector wire-ups ─────────────────────────

	// Threat intel on network events. An accepted inbound connection's
	// dst_ip is the remote peer (internet scanners), not a destination this
	// host chose, so net_accept never raises intel.bad_ip.
	if p.IntelMgr != nil && ((ev.Sensor == "ebpf.net" && p.flowOutbound(ev)) || ev.Sensor == "netids") {
		p.guardConsumer(ev, connstate.ConsumerIntel)
		for _, tag := range []string{"dst_ip", "src_ip"} {
			if ipStr := ev.Tags[tag]; ipStr != "" {
				if ip := net.ParseIP(ipStr); ip != nil && p.IntelMgr.IsBad(ip) {
					if tag == "dst_ip" {
						unitSig |= baseline.UnitSigIntelBadIP
					}
					p.Emit(model.Alert{
						Event:  ev,
						RuleID: "intel.bad_ip",
						Reason: fmt.Sprintf("Known malicious IP (%s): %s", tag, ipStr),
						Mode:   model.ModeDetect,
					})
				}
			}
		}
	}

	// Threat-list matching for flows whose DIRECTION is uncertain. Missing data
	// must never raise a tier, but detection must not be lost by labelling:
	// the peer of an unknown-direction flow is still matched against the
	// threat lists. It is emitted as a distinct weak-signal rule (not the
	// incident-category intel.bad_ip), tagged flow_direction=unknown /
	// outbound_capable=unknown, severity capped. It never sets the L1
	// outbound-destination signal and never feeds beacon/ledger/flowstats.
	// Accepted (inbound) flows are NOT alerted (internet scanners) but a listed
	// peer is counted (inbound_listed_peer).
	p.threatListUncertainFlow(&ev)

	// Vhost correlation (P-EGRESS.M1.vhost) — when a worker receives
	// an inbound HTTPS request, note the Host header so subsequent
	// outbound connects from the same pid can be attributed.
	if p.VhostCorr != nil && ev.PID != 0 {
		if host := ev.Tags["http_host"]; host != "" {
			p.VhostCorr.Note(ev.PID, host)
		}
	}
	// Root Emitters "C": an inbound HTTP request (ssl_read carried http_host +
	// the serving PID) gets a non-admin RootWeb lineage root, attributed to the
	// serving process so its request workflow becomes learnable. Mint once per
	// vhost (cached), reuse for every later request to the same vhost. The
	// worker PID is an existing serving process (already graphed), so
	// AttributeSource lands inline — no spawn-ordering concern.

	// Egress observer (P-EGRESS.M1) — classify every outbound connect
	// and stamp the result on event tags; tally bytes on outbound
	// sendmsg events. Mode-1 is pure data: no enforcement.
	// Nil-safe; observer is non-nil only when `egress.observe: true`.
	if p.EgressObserver != nil {
		dst := ev.Tags["dst_ip"]
		if dst != "" {
			ip := net.ParseIP(dst)
			if ip != nil {
				p.guardConsumer(ev, connstate.ConsumerEgress)
				port := uint16(0)
				if pp := ev.Tags["dst_port"]; pp != "" {
					var n int
					_, _ = fmt.Sscanf(pp, "%d", &n)
					port = uint16(n)
				}
				lid := egressmon.LineageID(ev.CGroupID)
				if lid == 0 {
					lid = egressmon.LineageID(ev.PID)
				}
				sni := ev.Tags["sni"]
				if sni == "" {
					sni = ev.Tags["http_host"]
				}
				// Tuning sprint: when SNI isn't on the event (most
				// connect events don't carry it because TLS Hello
				// fires after connect), consult connstate. The dpi
				// sensor attaches SNI to the Conn row when it parses
				// the ClientHello — usually within ~150ms of connect.
				if sni == "" && p.ConnTable != nil && ev.PID != 0 {
					sni = lookupSNIFromConnstate(p.ConnTable, ev.PID, dst, port)
				}
				// Inbound vhost attribution: if a recent HTTPS request
				// noted a Host header for this pid, stamp it onto the
				// outbound event so analytics can roll up by vhost.
				if p.VhostCorr != nil {
					if vh, ok := p.VhostCorr.Lookup(ev.PID); ok {
						if ev.Tags == nil {
							ev.Tags = map[string]string{}
						}
						ev.Tags["inbound_vhost"] = vh
					}
				}
				// Branch on event kind: connect vs sendmsg-out bytes.
				switch {
				case ev.Tags["outbound"] == "true":
					d := p.EgressObserver.Observe(lid, ip, sni, port)
					if ev.Tags == nil {
						ev.Tags = map[string]string{}
					}
					ev.Tags["dest_class"] = string(d.Class)
					if d.Source != "" {
						ev.Tags["dest_class_source"] = d.Source
					}
				case ev.Tags["kind"] == "net_bytes" && ev.Tags["dir"] == "out":
					if bs := ev.Tags["bytes"]; bs != "" {
						var n uint64
						_, _ = fmt.Sscanf(bs, "%d", &n)
						p.EgressObserver.ObserveBytes(lid, ip, sni, port, n)
						if p.IPTimeSeries != nil {
							p.IPTimeSeries.RecordOut(ip, n, ev.Time)
						}
					}
				case ev.Tags["kind"] == "net_bytes" && ev.Tags["dir"] == "in":
					if bs := ev.Tags["bytes"]; bs != "" {
						var n uint64
						_, _ = fmt.Sscanf(bs, "%d", &n)
						if p.IPTimeSeries != nil {
							p.IPTimeSeries.RecordIn(ip, n, ev.Time)
						}
					}
				}
			}
		}
	}

	// Beacon detection on outbound connect events (never inbound accepts:
	// their dst_ip is the remote peer).
	if p.BeaconDet != nil && ((ev.Sensor == "ebpf.net" && p.flowOutbound(ev)) || ev.Sensor == "ebpf.tcp_connect") {
		p.guardConsumer(ev, connstate.ConsumerBeacon)
		// Local plumbing (resolver stub, a service the armed cage policy lists) is not a callback.
		if dst := ev.Tags["dst_ip"]; dst != "" && !p.beaconExemptEvent(ev) {
			port := uint16(0)
			if pp := ev.Tags["dst_port"]; pp != "" {
				var n int
				_, _ = fmt.Sscanf(pp, "%d", &n)
				port = uint16(n)
			}
			bgroup := ""
			if p.WorkloadKey != nil {
				bgroup = p.WorkloadKey(ev)
			}
			if v := p.BeaconDet.Observe(beacon.Event{
				Group:   bgroup,
				PID:     ev.PID,
				Comm:    ev.Comm,
				DstIP:   dst,
				DstPort: port,
				// P-RF.9g H2: use the sensor-stamped event time,
				// not wall-clock. Wall-clock breaks replay
				// determinism + skews beacon-period analysis
				// when events arrive batched.
				At: ev.Time,
			}); v != nil {
				unitSig |= baseline.UnitSigBeacon
				ae := ev
				ae.Tags["beacon_count"] = fmt.Sprintf("%d", v.Count)
				ae.Tags["beacon_mean_gap_s"] = fmt.Sprintf("%.1f", v.MeanGap.Seconds())
				ae.Tags["beacon_jitter_cv"] = fmt.Sprintf("%.3f", v.JitterCV)
				p.Emit(model.Alert{
					Event:  ae,
					RuleID: "beacon.periodic_callback",
					Reason: fmt.Sprintf("Periodic callback to %s:%d every %s (CV %.2f, %d samples)",
						v.Key.DstIP, v.Key.DstPort, v.MeanGap.Round(time.Second), v.JitterCV, v.Count),
					Mode: model.ModeDetect,
				})
			}
		}
	}

	// DNS observation collector — link qname → pid so the
	// next outbound connect to a resolved IP gets the qname
	// stamped on its connstate row.
	if p.DNSCollector != nil && ev.Sensor == "netids" && ev.Tags["event_type"] == "dns" {
		qname := ev.Tags["dns_qname"]
		qtype := ev.Tags["dns_qtype"]
		if qname != "" {
			obs := dnsresolver.Observation{
				Query: dnsresolver.Query{
					At: ev.Time, QName: qname, QType: qtype,
					Upstream: ev.Tags["dns_upstream"],
				},
				Answer: dnsresolver.Answer{
					IPs: splitCSV(ev.Tags["dns_answers"]),
				},
				PID: ev.PID,
				Exe: ev.Image,
			}
			p.DNSCollector.Observe(obs)
		}
	}

	// DNS exfiltration / tunneling
	if p.DNSExfilDet != nil && ev.Sensor == "netids" && ev.Tags["event_type"] == "dns" {
		qname := ev.Tags["dns_qname"]
		qtype := ev.Tags["dns_qtype"]
		if qname != "" {
			if v := p.DNSExfilDet.Observe(dnsexfil.Event{
				// P-RF.9g H2: ev.Time, not time.Now() — same
				// reason as the beacon detector above.
				Domain: qname, QType: qtype, At: ev.Time,
			}); v != nil {
				ae := ev
				ae.Tags["dnsexfil_reasons"] = strings.Join(v.Reasons, ",")
				ae.Tags["dnsexfil_avg_label_len"] = fmt.Sprintf("%.1f", v.AvgLabelLen)
				ae.Tags["dnsexfil_avg_entropy"] = fmt.Sprintf("%.2f", v.AvgEntropy)
				ae.Tags["dnsexfil_txt_frac"] = fmt.Sprintf("%.2f", v.TxtFraction)
				p.Emit(model.Alert{
					Event:  ae,
					RuleID: "dnsexfil.tunnel_pattern",
					Reason: fmt.Sprintf("DNS tunnel-shaped traffic to %s (%d queries, signals: %s)",
						v.RegDomain, v.Queries, strings.Join(v.Reasons, "+")),
					Mode: model.ModeDetect,
				})
			}
		}
	}

	// NetIDS detectors on DNS events
	if ev.Sensor == "netids" && ev.Tags["event_type"] == "dns" {
		qname := ev.Tags["dns_qname"]
		if qname != "" {
			score := netids.DGAScore(qname)
			if score > 0.7 {
				p.Emit(model.Alert{
					Event:  ev,
					RuleID: "netids.dga",
					Reason: fmt.Sprintf("DGA score %.2f for %s", score, qname),
					Mode:   model.ModeDetect,
				})
			}
		}
	}

	// Gated critical alert
	if ev.Severity >= model.SeverityCritical {
		p.Emit(model.Alert{
			Event:  ev,
			RuleID: "ungated",
			Reason: ev.Tags["msg"],
			Mode:   model.ModeDetect,
		})
	}

	// T04 commit 4 — auto-record source-attributed GraphEvent.
	//
	// If the event reached this point with a non-zero source_anchor_id
	// (set by the minter or inherited by proctree propagation) AND the
	// SourceStore is wired, we append a row into source_events. This
	// is what the correlation-graph UI queries.
	//
	// Errors are logged not propagated — graph-store insert failure must
	// not affect the rule engine or other downstream sinks.
	if p.SourceStore != nil {
		p.recordGraphEvent(ctx, ev)
	}

	// Secret-taint observation (Phase B.2). Runs BEFORE the asset-class
	// and BRP eval blocks so subsequent stages see the post-touch
	// state. Two passes:
	//  1. ObserveTouch on secret-source events (file reads to canonical
	//     secret paths, metadata access, procscrape, credbroker).
	//  2. Stamp `secret_class` + `secret_taint` tags on every event
	//     whose lineage is already tainted.
	//
	// Resolve the same generation-checked process-tree source used by
	// outbound attribution so a secret read and a later egress event cannot
	// land in different taint buckets merely because only the egress event
	// carried source_anchor_id.
	if p.SecretTaint != nil {
		generation, generationObserved := secretProcessGeneration(ev)
		if class, isSecret := secrettaint.ClassifyEvent(ev); isSecret {
			lineage := secretTaintLineageID(p, ev)
			if lineage == 0 && ev.PID == 0 && ev.CGroupID == 0 {
				// A sensor with no process behind the event (file integrity
				// watching /etc/shadow) has no lineage to admit. It used to
				// be counted as a dropped admission and raised a
				// "telemetry loss: detection visibility reduced" alarm for
				// every such event: 207 of them in 18 days on vps1, 222
				// /etc/shadow changes, each a false loss. Nothing was lost.
				if ev.Tags == nil {
					ev.Tags = map[string]string{}
				}
				ev.Tags["secret_class"] = string(class)
				ev.Tags["secret_taint_skipped"] = "no_process"
			} else {
				touch := secrettaint.Touch{
					PID:         ev.PID,
					LineageID:   lineage,
					SecretClass: class,
					Path:        ev.Tags["path"],
					At:          ev.Time,
				}
				var tracked bool
				if generationStore, ok := p.SecretTaint.(secrettaint.GenerationStore); ok {
					tracked = generationStore.ObserveTouchForGeneration(touch, generation)
				} else {
					tracked = p.SecretTaint.ObserveTouch(touch)
				}
				if ev.Tags == nil {
					ev.Tags = map[string]string{}
				}
				ev.Tags["secret_class"] = string(class)
				if !tracked {
					ev.Tags["secret_taint"] = secrettaint.TaintTrackingOverflow.String()
					excludeSecretLearning(&ev, "secret-taint lineage could not be retained")
				}
			}
		}
		// Stamp exact generation state. In durable mode a pre-existing process
		// whose generation has no journal record is uncertainty, not clean.
		lineage := secretTaintLineageID(p, ev)
		state, _ := secretTaintStateForEvent(p.SecretTaint, generation, generationObserved, lineage)
		if state != secrettaint.TaintClean {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["secret_taint"] = state.String()
			if state == secrettaint.TaintTrackingOverflow {
				excludeSecretLearning(&ev, "secret-taint process generation is untracked or restart reconciliation is uncertain")
			}
		}
		if isProcessLeaderExitEvent(ev) {
			if generationStore, ok := p.SecretTaint.(secrettaint.GenerationStore); ok && generationObserved {
				generationStore.ForgetGeneration(generation)
			} else if processLineage := processGenerationLineageID(ev); processLineage != 0 {
				p.SecretTaint.ForgetLineage(processLineage, secrettaint.ForgetLineageExit)
			}
		}
	}

	// Asset classification (Phase B.1). Stamp `asset_class` tag from
	// path / socket / host context so the verifier's asset-context
	// domain and incidentgraph evidence weighting have stable semantic
	// classes to read. Runs BEFORE BRP eval so evaluateBRP can include
	// the class in verify.Input.
	if p.AssetResolver != nil && ev.Tags != nil {
		role := ev.Tags["app_role"]
		if path := ev.Tags["path"]; path != "" {
			if c := p.AssetResolver.ClassifyPath(path, role); c != assetclass.ClassUnknown {
				ev.Tags["asset_class"] = string(c)
			}
		} else if sock := ev.Tags["dst_socket"]; sock != "" {
			if c := p.AssetResolver.ClassifySocket(sock); c != assetclass.ClassUnknown {
				ev.Tags["asset_class"] = string(c)
			}
		} else if ip := ev.Tags["dst_ip"]; ip != "" {
			sni := ev.Tags["sni"]
			var port uint16
			if portStr := ev.Tags["dst_port"]; portStr != "" {
				if n, err := strconv.ParseUint(portStr, 10, 16); err == nil {
					port = uint16(n)
				}
			}
			if c := p.AssetResolver.ClassifyHost(ip, sni, port); c != assetclass.ClassUnknown {
				ev.Tags["asset_class"] = string(c)
			}
		}
	}

	// Trust-zone fallback decision (Week 5; reordered Week 4). MUST run
	// before egressguard so the stamped trustzone_action tag can flow
	// into egressguard.Request.PolicyCtx. Only fires on net_connect
	// when no per-binary EgressPolicy stamped a decision (egress_policy_id
	// tag is empty). The trust-zone layer answers "what trust level is
	// this SUBJECT in?" while EgressPolicy answers "what is THIS binary
	// allowed to do?" — per-binary wins when both have an opinion.
	if p.TrustZone != nil && ev.Sensor == "ebpf.net" &&
		ev.Tags != nil && ev.Tags["kind"] == "net_connect" &&
		ev.Tags["egress_policy_id"] == "" {
		var dport uint16
		if pp := ev.Tags["dst_port"]; pp != "" {
			if n, err := strconv.ParseUint(pp, 10, 16); err == nil {
				dport = uint16(n)
			}
		}
		za, lbl, why := p.TrustZone.Decide(trustzone.DecisionInput{
			Subject: trustzone.Subject{
				UID:         ev.UID,
				CGroupUnit:  ev.Tags["cgroup_unit"],
				CGroupClass: ev.Tags["cgroup_class"],
				Comm:        ev.Comm,
			},
			DestIP:    parseIPOrNil(ev.Tags["dst_ip"]),
			DestPort:  dport,
			Protocol:  ev.Tags["protocol"],
			SNI:       ev.Tags["sni"],
			DestClass: ev.Tags["dest_class"],
			Country:   ev.Tags["country"],
		})
		ev.Tags["trustzone_action"] = za.String()
		ev.Tags["trustzone_label"] = string(lbl)
		if why != "" {
			ev.Tags["trustzone_reason"] = why
		}
	}

	// Egressguard decision (Phase C.2; Week 4 forwards policy+zone tags).
	// For net_connect events only, build a Request from BRP+asset+secret
	// context already stamped above and call Guard.Decide. The decision
	// is stamped on the event tags; if mode==Enforce and decision==Deny,
	// ApplyDenyEndpointWithReadback submits to a scoped backend and records
	// exact map/hook state separately from the requested decision. Week 4: the
	// pre-computed egress_policy_action + trustzone_action tags are
	// forwarded as PolicyCtx so signed policies actually enforce.
	if p.EgressGuard != nil && ev.Sensor == "ebpf.net" &&
		ev.Tags != nil && ev.Tags["kind"] == "net_connect" {
		req := egressguard.Request{
			PID:         ev.PID,
			LineageID:   secretTaintLineageID(p, ev),
			CGroupID:    ev.CGroupID,
			AppName:     ev.Tags["app_name"],
			AppRole:     ev.Tags["app_role"],
			DestIP:      ev.Tags["dst_ip"],
			Protocol:    ev.Tags["protocol"],
			SNI:         ev.Tags["sni"],
			DNSName:     ev.Tags["dst_dns"],
			DestClass:   ev.Tags["dest_class"],
			AssetClass:  ev.Tags["asset_class"],
			SecretTaint: ev.Tags["secret_taint"],
			At:          ev.Time,
			PolicyCtx: egressguard.PolicyContext{
				EgressPolicyAction: ev.Tags["egress_policy_action"],
				TrustZoneAction:    ev.Tags["trustzone_action"],
				PolicyID:           ev.Tags["egress_policy_id"],
				PolicyMatchedBy:    ev.Tags["egress_policy_matched_by"],
				ZoneLabel:          ev.Tags["trustzone_label"],
			},
		}
		if portStr := ev.Tags["dst_port"]; portStr != "" {
			if n, err := strconv.ParseUint(portStr, 10, 16); err == nil {
				req.DestPort = uint16(n)
			}
		}
		d, reason := p.EgressGuard.Decide(req)
		// A secret-touched generation crossing its declared role-peer
		// boundary is the concrete "secret then novel egress" transition.
		// Promote the durable taint before the remaining pipeline stages so
		// later events inherit the restriction and this event's guard decision
		// is recomputed as a deny. Other verify reasons (missing identity or
		// scoped authorization) are uncertainty, not proof of a novel peer.
		if d == egressguard.EgressVerify && req.SecretTaint == "secret_touched" &&
			egressguard.IsUndeclaredPeerReason(reason) && p.SecretTaint != nil && req.LineageID != 0 {
			p.SecretTaint.PromoteOutboundRestricted(req.LineageID, ev.Time, reason)
			req.SecretTaint = "outbound_restricted"
			ev.Tags["secret_taint"] = req.SecretTaint
			ev.Tags["secret_taint_promotion"] = "secret_then_undeclared_peer"
			d, reason = p.EgressGuard.Decide(req)
		}
		ev.Tags["egress_decision"] = d.String()
		ev.Tags["egress_reason"] = reason
		if d == egressguard.EgressDeny {
			endpoint, endpointErr := egressEndpoint(req.DestIP, req.Protocol, req.DestPort)
			var applyErr error
			var mutation egressguard.MutationReport
			if endpointErr != nil {
				applyErr = endpointErr
			} else {
				mutation, applyErr = p.EgressGuard.ApplyDenyEndpointWithReadback(req.LineageID, req.CGroupID, endpoint, 5*time.Minute)
			}
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			alertRule := "egressguard.shadow_deny"
			switch {
			case errors.Is(applyErr, egressguard.ErrSafetyNetVeto):
				ev.Tags["egress_enforcement_state"] = "vetoed"
				ev.Tags["egress_enforcement_error"] = applyErr.Error()
				alertRule = "egressguard.deny_vetoed"
			case applyErr != nil:
				ev.Tags["egress_enforcement_state"] = "failed"
				message := applyErr.Error()
				if len(message) > 256 {
					message = message[:256]
				}
				ev.Tags["egress_enforcement_error"] = message
				alertRule = "egressguard.enforcement_failed"
			case p.EgressGuard.Mode() == egressguard.ModeEnforce:
				if mutation.Submitted && mutation.Readback.Verified() && mutation.Readback.Status == egressguard.ReadbackInstalled {
					ev.Tags["egress_enforcement_state"] = "kernel_state_verified"
					ev.Tags["egress_enforcement_evidence"] = "exact_map_expiry_and_effective_hook_readback"
					// The enforcement event is asynchronous relative to the
					// application's connect syscall. The newly installed map entry
					// protects subsequent matching connect/sendmsg calls; it cannot
					// retroactively deny this observation or close an existing socket.
					ev.Tags["egress_enforcement_applies_to"] = "subsequent_matching_connect_sendmsg_calls"
					ev.Tags["egress_hook_ownership_verified"] = strconv.FormatBool(mutation.Readback.HookOwnershipMatches)
					ev.Tags["egress_deny_entry_unexpired"] = strconv.FormatBool(mutation.Readback.EntryUnexpired)
					alertRule = "egressguard.deny_kernel_state_verified"
				} else {
					// Preserve an honest failure if a backend ever reports success
					// without the complete exact-key and effective-hook receipt.
					ev.Tags["egress_enforcement_state"] = "unverified"
					ev.Tags["egress_enforcement_evidence"] = "matching_kernel_state_readback_missing"
					alertRule = "egressguard.deny_unverified"
				}
			default:
				ev.Tags["egress_enforcement_state"] = "shadow_only"
			}
			if p.Emit != nil {
				p.Emit(model.Alert{
					Event:  ev,
					RuleID: alertRule,
					Reason: fmt.Sprintf("egressguard deny: %s (mode=%s backend=%s)",
						reason, p.EgressGuard.Mode().String(), p.EgressGuard.BackendName()),
					Mode:  model.ModeDetect,
					Class: 2,
				})
			}
		}
	}

	// BRP runtime evaluation (T06). When a profile library is loaded,
	// resolve the actor and stamp brp_decision / brp_reason on the
	// event tags. DecisionHardDeny additionally emits a critical alert
	// via the bus so response/enforce sinks see it.
	//
	// Nil-safe: if BRPMatcher or BRPRuntime is unset, do nothing.
	if p.BRPMatcher != nil && p.BRPRuntime != nil {
		p.evaluateBRP(ev)
	}

	// SSH brute-force detection (Phase J.1). Observe identity.sshd
	// failures; emit ssh_bruteforce alert when threshold crossed.
	if p.SSHBrute != nil && p.Emit != nil &&
		ev.Sensor == "identity.sshd" && ev.Tags["outcome"] == "failure" {
		obs := p.SSHBrute.Observe(ev.Tags["src_ip"], ev.Tags["user"], ev.Time)
		if obs.Fired {
			users := make([]string, 0, len(obs.UserAttempts))
			for u := range obs.UserAttempts {
				users = append(users, u)
			}
			alertEv := model.NewEvent("identity.sshd", model.SeverityHigh)
			alertEv.Host = ev.Host
			alertEv.Tags["service"] = "sshd"
			alertEv.Tags["src_ip"] = obs.SourceIP
			alertEv.Tags["failures"] = strconv.Itoa(obs.Failures)
			alertEv.Tags["window"] = obs.Window.String()
			alertEv.Tags["users"] = strings.Join(users, ",")
			p.Emit(model.Alert{
				Event:  alertEv,
				RuleID: "ssh_bruteforce",
				Reason: "SSH brute-force pattern: " + strconv.Itoa(obs.Failures) +
					" failures from " + obs.SourceIP + " in " + obs.Window.String(),
				Mode:  model.ModeDetect,
				Class: 2,
			})
		}
	}

	if ev.Execution != nil && ev.Execution.Authenticated && ev.Tags["runtime_contract_violation"] == "true" {
		if p.FreezeLearning != nil {
			id, err := p.FreezeLearning(ev)
			if err != nil {
				ev.Tags["learning_exclusion"] = "detector incident admission failed"
				ev.Tags["learning_incident_error"] = err.Error()
			} else {
				ev.Tags["learning_incident_id"] = id
			}
		}
		if p.Emit != nil {
			p.Emit(model.Alert{Event: ev, RuleID: "runtime.module_sensitive_access", Reason: "Authenticated runtime adapter reported module access outside its declared database/secret contract", Mode: model.ModeDetect, Action: "log", Class: 1})
		}
	}

	// Final learning decision includes the risk context computed above.
	if p.DatabaseVolumeOperation != nil {
		anomalous, err := p.DatabaseVolumeOperation(ctx, ev)
		if err != nil {
			ev.Tags["database_volume_fast_error"] = err.Error()
			ev.Tags["learnable"] = "false"
			ev.Tags["learning_exclusion"] = "database volume fast scoring unavailable"
		} else if anomalous {
			ev.Tags["database_volume_fast_anomaly"] = "true"
			ev.Tags["learnable"] = "false"
			ev.Tags["learning_exclusion"] = "database volume fast anomaly"
		}
	}
	p.stampWorkflowChain(&ev)
	if ev.Tags["learning_exclusion"] != "" {
		ev.Tags["learnable"] = "false"
	}
	if ev.Tags["brp_decision"] == "hard_deny" || ev.Tags["verify_outcome"] == "promote" || ev.Tags["verify_outcome"] == "suspicious" || ev.Tags["egress_decision"] == "deny" {
		ev.Tags["learnable"] = "false"
		ev.Tags["learning_exclusion"] = "suspicious behavior verdict"
	}
	if err := p.learningAllowed(ev); err != nil {
		ev.Tags["learnable"] = "false"
		ev.Tags["learning_exclusion"] = err.Error()
		delete(ev.Tags, "baseline_known")
	}
	if p.BaselineAgg != nil {
		admission := baseline.LearningAdmission{Allowed: true}
		if reason := ev.Tags["learning_exclusion"]; reason != "" {
			admission.Allowed = false
			admission.Reason = reason
		}
		p.BaselineAgg.ObserveWithAdmission(ev, admission)
	}
	// Phase L1 unit learning: separately gated, lower-assurance admission
	// fed with kernel-derived identity and the risk verdicts above only.
	p.observeUnitBaselineWithSignals(ev, unitSig)
	// Legacy observation and volume expectations receive the final risk context.
	if p.AutoBaseline != nil && ev.Tags["learning_exclusion"] == "" {
		if b, ok := autobaseline.EventToBehavior(ev); ok {
			p.AutoBaseline.Observe(autobaseline.ImageKey(ev), b)
		}
	}
	// ML anomaly detection
	if p.MLDetector != nil && p.MLDetector.Observe(ev) {
		p.Emit(model.Alert{
			Event:  ev,
			RuleID: "ml.anomaly",
			Reason: fmt.Sprintf("Anomalous behavior: %s uid=%d", ev.Comm, ev.UID),
			Mode:   model.ModeDetect,
		})
	}

	if p.Recorder != nil {
		p.Recorder.Observe(ev)
	}
	// Persist the enriched event, including final application/secret/BRP tags.
	// Persist enriched evidence. Non-blocking; the cold
	// store drops on overflow and counts it.
	//
	// HIGH-VOLUME FILTER (2026-05-25): drop noisy event classes from
	// cold persistence. ebpf.net alone produced 15.8M rows/day (~89%
	// of cold.db) and pushed disk to 98% in <24h. Network telemetry
	// stays in the hot store, the forensic chain, and the source
	// graph — those are the actually-queried surfaces. Cold persists
	// only the events operators ever forensically replay against.
	//
	// Filter strategy:
	//   - ebpf.net: drop entirely (15.8M/day; high volume, low forensic value)
	//   - ebpf.fork: drop (fork-only lineage; kept in hot store + proctree)
	//   - heartbeat: drop (liveness only; chain already has it)
	//   - ebpf.self: drop (daemon internal noise)
	//   - everything else: persist
	skipStores := p.StoreFilter != nil && p.StoreFilter.Skip(ev, storeMark)
	if p.ColdStore != nil && !skipStores && shouldPersistCold(ev) {
		evCopy := ev
		p.ColdStore.Submit(&evCopy)
	}
	// Store. Submit is a non-blocking enqueue onto the hot store's async
	// write-behind queue (when StartWriter was called at setup): a SQLite
	// stall can no longer block this single dispatch goroutine and back-
	// pressure sensors into event drops. If the writer was not started,
	// Submit falls back to a synchronous Insert.
	if p.HotStore != nil && !skipStores {
		p.HotStore.Submit(ev)
	}

	// Chain
	if p.ForensicsChain != nil {
		if err := p.ForensicsChain.Add(ev); err != nil {
			if p.Log != nil {
				p.Log.Warn("chain add failed", "err", err)
			}
		}
	}

	// Incident-graph observation (Phase D.1). Bridges every enriched
	// event into the incidentgraph engine, where it's grouped by
	// source_anchor_id (or lineage fallback) into an Incident. Alerts
	// fan in via the daemon's Emit wrapper, not from here.
	// Nil-safe.
	if p.IncidentGraph != nil {
		p.observeIncident(ev)
	}
}

func excludeSecretLearning(ev *model.Event, reason string) {
	if ev == nil {
		return
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	ev.Tags["learnable"] = "false"
	if ev.Tags["learning_exclusion"] == "" {
		ev.Tags["learning_exclusion"] = reason
	}
}

// populateHotGraph inserts a node into the hot causal DAG on process
// spawn (P6). It resolves the spawning PID and its parent to canonical
// (PID,StartTicks) keys, then inherits lineage + origin IP from the
// parent's existing graph node so those propagate down the tree without
// a separate lineage lookup. Nil-safe and best-effort — a /proc resolve
// failure (ultra-short-lived process) just skips that node.
func (p *Pipeline) populateHotGraph(ev model.Event, explicitSource lineage.LineageID) {
	if p.HotGraph == nil || p.ProcKeys == nil || ev.PID == 0 {
		return
	}
	pk, err := p.ProcKeys.Resolve(ev.PID)
	if err != nil {
		return
	}
	node := hotgraph.ProcessNode{
		Key:       pk,
		UID:       ev.UID,
		CgroupID:  ev.CGroupID,
		Cgroup:    ev.Container,
		Comm:      ev.Comm,
		ExePath:   firstNonEmpty(ev.Tags["image"], ev.Image),
		ExeSHA:    ev.Tags["exe_sha256"],
		Argv:      ev.Tags["argv"],
		LineageID: explicitSource,
		OriginIP:  ev.Tags["origin_ip"],
		SpawnedAt: ev.Time,
	}
	if ev.ParentPID != 0 {
		if ppk, perr := p.ProcKeys.Resolve(ev.ParentPID); perr == nil {
			node.Parent = ppk
			// Inherit lineage / origin from the parent node already in the
			// graph, so a root anchor (SSH login, web request) propagates
			// to every descendant — making ByLineage / ByOriginIP useful.
			if node.LineageID == 0 || node.OriginIP == "" {
				if pn, ok := p.HotGraph.Get(ppk); ok {
					if node.LineageID == 0 {
						node.LineageID = pn.LineageID
					}
					if node.OriginIP == "" {
						node.OriginIP = pn.OriginIP
					}
				}
			}
		}
	}
	p.HotGraph.Insert(node)
}

// stampWorkflowChain labels ev with its workflow-chain identity (chain_id,
// root_id, root_type, phase, learnable, fidelity). Runs after AppIdent has
// stamped app_id and before BRP eval, so the chain fields ride into the BRP /
// Recorder consumers. Pure enrichment: no alerts, no enforcement. SP-2.
func (p *Pipeline) stampWorkflowChain(ev *model.Event) {
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	in := workflowchain.Inputs{
		AppID:            ev.Tags["app_id"],
		RequestID:        ev.Tags["request_id"],
		RequestVerified:  ev.Tags["request_context_verified"] == "true",
		JobID:            ev.Tags["job_id"],
		RedZone:          ev.Severity >= model.SeverityCritical,
		RecordWindowOpen: p.RecordWindow.Open(),
	}
	if p.ProcTree != nil && ev.PID != 0 {
		rootID, causalSet := p.sourceOfProcessEvent(*ev)
		if rootID == 0 {
			rootID = p.sessionRootFallback(ev)
		}
		if rootID != 0 {
			if causalSet.Ambiguous() {
				in.Ambiguous = true
			}
			if p.Requests != nil {
				// Per-request chain: every effect of the request and of its
				// descendants shares one chain id and carries the request id
				// and route of the request ITS root was minted for.
				if rec, ok := p.Requests.RootRecord(rootID); ok {
					in.RequestID = rec.RID
					in.RequestTail = rec.Ended
					in.RequestChain = true
					in.LearnRequestChains = p.LearnRequestChains
					in.ChainSuspect = ev.Severity >= model.SeverityWarn
					ev.Tags["request_id"] = rec.RID
					if rec.Route != "" {
						ev.Tags["request_route"] = rec.Route
						ev.Tags["request_route_norm"] = requestscope.NormalizeRoute(rec.Route)
					}
					if rec.Method != "" {
						ev.Tags["request_method"] = rec.Method
					}
					if rec.Ingress.Valid {
						stampIngress(ev.Tags, rec.Ingress)
					}
				}
			}
			in.RootID = rootID
			if p.Origins != nil {
				if o, ok := p.Origins.Get(rootID); ok {
					in.RootType = o.Type
					switch o.Type {
					case lineage.RootSSH, lineage.RootSudo, lineage.RootPAM:
						// P2b-H campaign source: the login's ORIGIN IP (minted by the
						// root emitter from the sshd/sudo/pam record) paired with the
						// kernel audit login session, so two logins never merge.
						if net.ParseIP(o.SourceIP) != nil {
							if lu, sid, ok := ev.KernelIdentity.AuditSession(); ok {
								ev.Tags["session_origin_ip"] = o.SourceIP
								ev.Tags["session_audit_id"] = strconv.FormatUint(uint64(lu), 10) + "." + strconv.FormatUint(uint64(sid), 10)
							}
						}
					}
					switch o.Type {
					case lineage.RootSSH, lineage.RootSudo, lineage.RootPAM, lineage.RootLocal:
						// Interactive sessions (SSH, sudo, PAM, local console) are
						// admin noise that must never become learnable (scope-lock §4).
						in.AdminShell = true
					}
				}
			}
		}
	}
	if ev.Execution != nil && ev.Execution.Authenticated && ev.Workload != nil && ev.Workload.Authenticated {
		in.RuntimeKey = ev.Execution.Key
		in.CausalChainID = ev.Execution.CausalChainID
		in.RuntimeKind = ev.Execution.Kind
		in.RuntimeLearningAllowed = ev.Execution.LearningAllowed
		in.RequestID = ""
		in.JobID = ""
		if ev.Execution.Kind == "request" {
			in.RequestID = ev.Execution.Key
		} else {
			in.JobID = ev.Execution.Key
		}
	}

	res := workflowchain.Compute(in)
	res.Apply(ev.Tags)
	if ev.Execution != nil && ev.Execution.Authenticated {
		ev.Tags["causal_context_state"] = ev.Execution.CausalContextState
	}
	// Diagnostic (debug-level): pin why candidate events do/don't become
	// learnable. Fires only for events with a resolved lineage root OR an
	// app-scoped spawn/net event — low volume. Enable with log_level: debug
	// and grep the journal for "learnable-diag". SP-4 recorder bring-up.
	if p.Log != nil && (in.RootID != 0 ||
		(in.AppID != "" && (ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc" ||
			ev.Sensor == "net_connect" || ev.Sensor == "ebpf.net"))) {
		p.Log.Debug("learnable-diag",
			"learnable", res.Learnable, "app_id", in.AppID, "root_id", uint64(in.RootID),
			"root_type", res.RootType, "admin", in.AdminShell, "redzone", in.RedZone,
			"record_window", in.RecordWindowOpen, "comm", ev.Comm, "sensor", ev.Sensor)
	}
}

// attributeSystemdRoot mints (once per unit, cached) and attributes a
// RootSystemd lineage anchor to pid when pid runs under a real service unit,
// so the unit's processes + descendants get a non-admin causal root and their
// workflows become learnable. Must be called AFTER ProcTree.OnSpawn(pid) so
// AttributeSource lands on a graphed node. Nil-safe. Root Emitters "B".
func (p *Pipeline) attributeSystemdRoot(ctx context.Context, ev model.Event) {
	pid := ev.PID
	if p.SystemdRoots == nil || p.CGroupClassifier == nil ||
		p.SourceMinter == nil || p.ProcTree == nil || pid == 0 {
		return
	}
	info := p.CGroupClassifier.Classify(pid)
	if !systemdroot.IsServiceUnit(info.Unit) {
		return
	}
	// P2b-E: a request root is more specific than the unit root and must never
	// be overwritten by it (a child spawned during request N inherits N's root
	// at OnSpawn; the unit stays the parent scope, see request_unit_root_id).
	if cur, _ := p.sourceOfProcessEvent(ev); cur != 0 && p.isRequestRootID(cur) {
		return
	}
	id, ok := p.SystemdRoots.Get(info.Unit)
	if !ok {
		sev := model.NewEvent("identity.systemd", model.SeverityInfo)
		sev.PID = pid
		sev.Tags["service"] = "systemd"
		sev.Tags["unit_action"] = "start"
		sev.Tags["unit"] = info.Unit
		newID, err := p.SourceMinter.MintFromEvent(ctx, sev)
		if err != nil || newID == 0 {
			return
		}
		id = newID
		p.SystemdRoots.Put(info.Unit, id)
	}
	p.attributeProcessEvent(ev, id)
}

// burstAllowlistedChild reports whether a spawned child's comm is a well-known,
// high-benign-base-rate spawner that should not count toward a parent's
// process-spawn-burst. On a container host the runtime churns network-policy
// tools constantly (Docker re-applies iptables rules on every container
// start/stop/health-check), which otherwise inflates the parent's burst count
// and — worse — feeds the correlator into critical verdict.incidents. These are
// firewall/runtime-management binaries, not attacker primitives; a genuine
// attacker burst manifests through the many OTHER children they spawn.
// (Live FP source on vps-4, 2026-07-02: Docker → iptables burst → verdict.incident.)
func burstAllowlistedChild(comm string) bool {
	switch comm {
	case "iptables", "ip6tables", "iptables-restore", "iptables-save",
		"ip6tables-restore", "ip6tables-save", "xtables-nft-mu", "xtables-legacy-mu",
		"nft", "ipset", "runc", "containerd-shim", "docker-proxy":
		return true
	}
	return false
}

// crossAppActorName normalises the actor process's comm/image basename to the
// service-name vocabulary the CrossApp scorer keys on (nginx / php-fpm / mysql
// …), stripping common version suffixes (php-fpm7.4 → php-fpm, mariadbd →
// mariadb). Returns "" when the process isn't a recognised service actor.
func crossAppActorName(comm, image string) string {
	name := comm
	if image != "" {
		if idx := strings.LastIndex(image, "/"); idx >= 0 {
			name = image[idx+1:]
		} else {
			name = image
		}
	}
	name = strings.ToLower(name)
	switch {
	case strings.HasPrefix(name, "php-fpm") || strings.HasPrefix(name, "php_fpm") || name == "php":
		return "php-fpm"
	case strings.HasPrefix(name, "nginx"):
		return "nginx"
	case strings.HasPrefix(name, "apache") || name == "httpd":
		return "apache"
	case strings.HasPrefix(name, "haproxy"):
		return "haproxy"
	case name == "mysqld" || strings.HasPrefix(name, "mariadb"):
		return "mysql"
	case strings.HasPrefix(name, "postgres"):
		return "postgres"
	case strings.HasPrefix(name, "redis"):
		return "redis"
	}
	return ""
}

// scoreCrossAppEdge scores an attributed (actor → target) network edge using
// the built-in CrossApp table + any operator-signed BRP edge, and stamps the
// edge, score and reason onto the event. Runs on every net_connect (not gated
// on a per-app BRP profile), so the inter-app topology is observable and feeds
// the verifier/incident correlation. Nil-safe; a no-op when either end is
// unresolved.
func (p *Pipeline) scoreCrossAppEdge(ev *model.Event) {
	actor := crossAppActorName(ev.Comm, ev.Image)
	target := ev.Tags["dst_app"]
	if actor == "" || target == "" {
		return
	}
	edgeAllowed := false
	if p.BRPEdges != nil {
		dest := ev.Tags["dst_socket"]
		if dest == "" {
			if ip, port := ev.Tags["dst_ip"], ev.Tags["dst_port"]; ip != "" && port != "" {
				dest = ip + ":" + port
			}
		}
		if ok, _ := p.BRPEdges.Allows(actor, target, "net_connect", dest); ok {
			edgeAllowed = true
		}
	}
	score, reason := verify.CrossApp{}.Score(verify.Input{ActorApp: actor, TargetApp: target, EdgeAllowed: edgeAllowed})
	if reason == "" {
		return
	}
	ev.Tags["cross_app_edge"] = actor + "→" + target
	ev.Tags["cross_app_score"] = fmt.Sprintf("%.1f", score)
	ev.Tags["cross_app_reason"] = reason
	// Accumulate the observed edge for operator review / promotion to a signed
	// BRP edge (Pillar 2 topology learning).
	if p.EdgeObserver != nil {
		dest := ev.Tags["dst_socket"]
		if dest == "" {
			if ip, port := ev.Tags["dst_ip"], ev.Tags["dst_port"]; ip != "" && port != "" {
				dest = ip + ":" + port
			}
		}
		p.EdgeObserver.Observe(ev.Time, actor, target, "net_connect", dest, score, reason)
	}
}

// destPortService maps a well-known destination port to the target SERVICE
// NAME used by the CrossApp verifier domain (pkg/verify/domains.go edges map).
// These are the canonical backing-service ports; the names deliberately match
// the scorer's vocabulary so a php-fpm→3306 edge resolves to "mysql", etc.
var destPortService = map[string]string{
	"3306": "mysql", "5432": "postgres", "27017": "mongodb",
	"6379": "redis", "11211": "memcached",
	"5672": "rabbitmq", "9092": "kafka",
	"9000": "php-fpm", // standard FastCGI
}

// destServiceName infers the destination's target service name from the port,
// a unix socket path, or the SNI. Returns "" when the destination is not a
// recognised backing service (leaving the cross-app edge unscored rather than
// guessing). Coarse fidelity by construction — port/socket inference cannot
// prove the peer's identity, only its likely role.
func destServiceName(dstPort, dstSocket, sni string) string {
	if dstSocket != "" {
		s := strings.ToLower(dstSocket)
		switch {
		case strings.Contains(s, "php-fpm") || strings.Contains(s, "php") || strings.Contains(s, "fpm") || strings.Contains(s, "fcgi"):
			return "php-fpm"
		case strings.Contains(s, "mysql") || strings.Contains(s, "mariadb"):
			return "mysql"
		case strings.Contains(s, "postgres"):
			return "postgres"
		case strings.Contains(s, "redis"):
			return "redis"
		}
	}
	if svc, ok := destPortService[dstPort]; ok {
		return svc
	}
	// FastCGI is commonly published on docker-mapped ports (9100-9199) as well
	// as 9000; treat that band as php-fpm when nothing more specific matched.
	if len(dstPort) == 4 && strings.HasPrefix(dstPort, "91") {
		return "php-fpm"
	}
	return ""
}

// attributeContainerRoot mints (once per container id, cached) and attributes
// a RootContainer lineage anchor to pid when pid runs inside a container
// payload cgroup, so the container's processes + descendants get a non-admin
// causal root and their workflows become learnable/lockable. Must be called
// AFTER ProcTree.OnSpawn(pid) so AttributeSource lands on a graphed node, and
// AFTER attributeSystemdRoot so a real host service unit takes precedence.
// Nil-safe. Root Emitters "D".
func (p *Pipeline) attributeContainerRoot(ctx context.Context, ev model.Event) {
	pid := ev.PID
	if p.ContainerRoots == nil || p.CGroupClassifier == nil ||
		p.SourceMinter == nil || p.ProcTree == nil || pid == 0 {
		return
	}
	// Don't overwrite an already-attributed root (e.g. a systemd service that
	// itself runs in a container, or a prior anchor on this lineage).
	if existing, _ := p.sourceOfProcessEvent(ev); existing != 0 {
		return
	}
	info := p.CGroupClassifier.Classify(pid)
	if info.ContainerID == "" {
		return
	}
	id, ok := p.ContainerRoots.Get(info.ContainerID)
	if !ok {
		sev := model.NewEvent("identity.container", model.SeverityInfo)
		sev.PID = pid
		sev.Tags["service"] = "container"
		sev.Tags["container_id"] = info.ContainerID
		newID, err := p.SourceMinter.MintFromEvent(ctx, sev)
		if err != nil || newID == 0 {
			return
		}
		id = newID
		p.ContainerRoots.Put(info.ContainerID, id)
	}
	p.attributeProcessEvent(ev, id)
}

// attributeWebRoot mints (once per vhost, cached) and attributes a RootWeb
// lineage anchor to the process serving an inbound HTTP request, so the
// request's workflow gets a non-admin causal root and becomes learnable. The
// http_host + serving PID come from the same ssl_read event; the PID is an
// existing serving worker (already graphed) so AttributeSource lands inline.
// Nil-safe. Root Emitters "C".
func (p *Pipeline) attributeWebRoot(ctx context.Context, ev *model.Event) {
	if p.WebRoots == nil || p.SourceMinter == nil || p.ProcTree == nil || ev.PID == 0 {
		return
	}
	// fcgi_request events are the app tier ("B"): attributeFcgiRoot already
	// minted a more-specific per-request root for them earlier in Handle.
	// Yield so the coarse per-vhost root does not clobber that attribution.
	if ev.Tags["kind"] == "fcgi_request" {
		return
	}
	host := ev.Tags["http_host"]
	if host == "" {
		return
	}
	id, ok := p.WebRoots.Get(host)
	if !ok {
		sev := model.NewEvent("identity.web", model.SeverityInfo)
		sev.PID = ev.PID
		sev.Tags["service"] = "web"
		sev.Tags["http_host"] = host
		if rl := ev.Tags["http_request_line"]; rl != "" {
			sev.Tags["path"] = rl
		}
		newID, err := p.SourceMinter.MintFromEvent(ctx, sev)
		if err != nil || newID == 0 {
			return
		}
		id = newID
		p.WebRoots.Put(host, id)
	}
	p.attributeProcessEvent(*ev, id)
}

// attributeFcgiRoot mints a per-request web root from a FastCGI request
// received by a php-fpm worker and attributes the worker's subtree to it, so
// the worker's subsequent DB/file events inherit the originating request as
// their source root. Join-free: the receiving worker PID and the request
// identity arrive on the same fcgi_request event (no nginx→php-fpm 4-tuple
// correlation). When the event carries no request_id, one is synthesized as
// "f"+pid+"-"+fcgi_request_id+"-"+base36(seq) — the "f" prefix marks the
// app tier as distinct from the nginx tier's "n" ids. Nil-safe.
func (p *Pipeline) attributeFcgiRoot(ctx context.Context, ev *model.Event) {
	if p.SourceMinter == nil || p.WebRoots == nil || p.ProcTree == nil ||
		ev.Tags["kind"] != "fcgi_request" || ev.PID == 0 {
		return
	}
	host := ev.Tags["http_host"]
	if host == "" {
		return
	}
	rid := ev.Tags["request_id"]
	if rid == "" {
		rid = "f" + strconv.Itoa(int(ev.PID)) + "-" + ev.Tags["fcgi_request_id"] +
			"-" + strconv.FormatUint(p.WebRoots.NextSeq(host), 36)
		ev.Tags["request_id"] = rid
	}
	id, minted := p.WebRoots.MintRequest(ctx, p.SourceMinter, *ev, rid)
	if !minted || id == 0 {
		return
	}
	p.attributeProcessEvent(*ev, id)
}

// recordGraphEvent translates a model.Event into a source.GraphEvent
// when the event carries source_anchor_id, then appends to the
// persistent store. Filters out noise (events without source attribution
// or with kinds we don't graph) before the SQL insert.
func (p *Pipeline) recordGraphEvent(ctx context.Context, ev model.Event) {
	if ev.Tags == nil {
		return
	}
	saStr := ev.Tags["source_anchor_id"]
	if saStr == "" || saStr == "0" {
		return
	}
	sa, err := strconv.ParseUint(saStr, 10, 64)
	if err != nil || sa == 0 {
		return
	}
	kind := classifyEventKind(ev)
	if kind == "" {
		// Not a graphable event class.
		return
	}
	g := source.GraphEvent{
		SourceAnchorID: lineage.LineageID(sa),
		Time:           ev.Time,
		PID:            ev.PID,
		ParentPID:      ev.ParentPID,
		Kind:           kind,
		Comm:           ev.Comm,
		UID:            ev.UID,
		Severity:       severityFromModel(ev.Severity),
	}
	// Pull target-* fields from common tag positions.
	if path := ev.Tags["path"]; path != "" {
		g.TargetPath = path
	}
	if image := ev.Tags["image"]; image != "" {
		g.TargetImage = image
	}
	if host := ev.Tags["dst_ip"]; host != "" {
		g.TargetHost = host
	} else if host := ev.Tags["dst_host"]; host != "" {
		g.TargetHost = host
	}
	if portStr := ev.Tags["dst_port"]; portStr != "" {
		if n, perr := strconv.ParseUint(portStr, 10, 16); perr == nil {
			g.TargetPort = uint16(n)
		}
	}
	if sock := ev.Tags["dst_socket"]; sock != "" {
		g.TargetSocket = sock
	}
	if hash := ev.Tags["source_set_hash"]; hash != "" {
		// Hex string from net_connect stamping; store raw hash.
		if n, perr := strconv.ParseUint(hash, 16, 64); perr == nil {
			g.CausalSetHash = n
		}
	}
	if _, err := p.SourceStore.RecordEvent(ctx, g); err != nil && p.Log != nil {
		p.Log.Debug("source graph event record failed", "err", err, "kind", kind)
	}
}

// classifyEventKind maps a model.Event onto a source.EventKind based
// on Sensor + Tags. Returns "" for events we don't graph (rules-only
// alerts, health probes, etc.).
func classifyEventKind(ev model.Event) source.EventKind {
	tags := ev.Tags
	// Identity events (from sensors/identity).
	if strings.HasPrefix(ev.Sensor, "identity.") || tags["service"] == "sshd" ||
		tags["service"] == "pam" || tags["service"] == "sudo" ||
		tags["service"] == "su" || tags["service"] == "cron" {
		return source.KindIdentity
	}
	// Spawn / exit / exec.
	if ev.Sensor == "ebpf.spawn" || ev.Sensor == "ebpf.proc" {
		switch tags["kind"] {
		case "proc_spawn":
			return source.KindSpawn
		case "proc_exit":
			return source.KindExit
		case "proc_exec":
			return source.KindExec
		}
	}
	// Network.
	if ev.Sensor == "ebpf.net" {
		switch tags["kind"] {
		case "net_connect":
			return source.KindNetConnect
		case "net_listen":
			return source.KindNetListen
		case "net_accept":
			return source.KindNetAccept
		}
	}
	if ev.Sensor == "netids" && tags["event_type"] == "dns" {
		return source.KindDNSQuery
	}
	// File events: FIM writes/creates, ebpf file_open for tracked paths.
	if ev.Sensor == "fim" || ev.Sensor == "fim.drift" {
		if tags["write"] == "true" || tags["create"] == "true" || tags["delete"] == "true" {
			return source.KindFileWrite
		}
	}
	if isEBPFFileOpen(ev) {
		return source.KindFileRead
	}
	// Capability + namespace.
	if ev.Sensor == "ebpf.cap" && tags["capset"] == "true" {
		return source.KindCapChange
	}
	if ev.Sensor == "ebpf.ns" {
		return source.KindNSChange
	}
	// High-signal kernel events (any sensor).
	if tags["ptrace_attach"] == "true" {
		return source.KindPtrace
	}
	if tags["memfd_exec"] == "true" {
		return source.KindMemfdExec
	}
	if tags["cred_proc_scrape"] == "true" || tags["secret_read"] == "true" {
		return source.KindSecretAccess
	}
	if tags["persistence"] == "true" {
		return source.KindPersistence
	}
	return ""
}

// severityFromModel maps the daemon's model.Severity to source.Severity.
func severityFromModel(s model.Severity) source.Severity {
	switch s {
	case model.SeverityHigh:
		return source.SeverityHigh
	case model.SeverityCritical:
		return source.SeverityCritical
	case model.SeverityWarn:
		return source.SeverityWarn
	case model.SeverityNotice:
		return source.SeverityInfo
	}
	return source.SeverityInfo
}

// evaluateBRP resolves a profile for the actor and runs the runtime
// decision. The decision is always stamped onto event tags (brp_decision,
// brp_reason, brp_profile, brp_confidence, brp_phase); a DecisionHardDeny
// additionally emits an alert via the bus so response/enforce sinks can
// act on it.
//
// Match input derives from event-time fields. App / version / role are
// pulled from tags set by AppIdent (P-AB.18) if present; otherwise the
// matcher will see empty fields and fall back to ConfidenceUnprofiled.
// That's the conservative default — no profile, no enforcement.
func (p *Pipeline) evaluateBRP(ev model.Event) {
	// Action classification: only known actions get a meaningful
	// envelope check. For everything else evaluateBRP still runs
	// (invariants like ptrace / memfd_exec must fire regardless of
	// matched profile), but the envelope check is a no-op.
	action := brpActionFromEvent(ev)
	if action == "" {
		return
	}

	// Prefer app_name (bare name, set by AppIdent block) over app_id
	// (name:vhost) — the matcher's ProfileKey.App is the bare name.
	appName := ev.Tags["app_name"]
	if appName == "" {
		appName = ev.Tags["app_id"]
	}
	mi := brp.MatchInput{
		BinaryHash: ev.Tags["sha256"],
		App:        appName,
		Version:    ev.Tags["app_version"],
		OSFamily:   ev.Tags["os_family"],
		Role:       ev.Tags["app_role"],
	}
	mr := p.BRPMatcher.Match(mi)

	facts := brp.EventFacts{
		PID:     ev.PID,
		Comm:    ev.Comm,
		ExePath: ev.Image,
		Action:  action,
	}
	// Writer attribution recovery: if this is a FIM-style event with no
	// actor info, look up a recent eBPF write to the same path.
	if facts.PID == 0 && facts.Comm == "" && p.BRPWriterCache != nil {
		pathTag := ev.Tags["path"]
		if pathTag != "" && isWriteActionString(action) {
			if w, ok := p.BRPWriterCache.Lookup(pathTag, ev.Time); ok {
				facts.PID = w.PID
				facts.Comm = w.Comm
				facts.ExePath = w.ExePath
				ev.Tags["brp_attribution"] = "writerattr_cache"
			}
		}
	}
	// Multi-signal trust corroboration (BRP rule B requires score >= 2).
	if p.IntegrityTester != nil && facts.PID != 0 && isWriteActionString(action) {
		if v := p.IntegrityTester.Verify(facts.PID, ev.Tags["path"], ev.Tags["sha256"]); v.Authentic {
			facts.Trust.IntegrityAuthentic = true
		}
	}
	if cgcls := ev.Tags["cgroup_class"]; cgcls == "system" {
		facts.Trust.CGroupRole = "system"
	}
	if p.ProcTree != nil && facts.PID != 0 {
		if anc := p.ProcTree.Ancestors(facts.PID, 0); len(anc) > 0 {
			for _, a := range anc {
				if brp.TrustedSystemWriters[a.Comm] {
					facts.Trust.ParentTrusted = true
					break
				}
			}
		}
	}
	if path := ev.Tags["path"]; path != "" {
		facts.Path = path
	}
	if mode := ev.Tags["mode"]; mode != "" {
		facts.Mode = mode
	}
	if target := ev.Tags["image"]; target != "" {
		facts.TargetImage = target
	} else if ev.Image != "" && (action == "exec" || action == "process_spawn") {
		facts.TargetImage = ev.Image
	}
	if host := ev.Tags["dst_ip"]; host != "" {
		facts.DestHost = host
	} else if host := ev.Tags["dst_host"]; host != "" {
		facts.DestHost = host
	}
	if portStr := ev.Tags["dst_port"]; portStr != "" {
		if n, err := strconv.ParseUint(portStr, 10, 16); err == nil {
			facts.DestPort = uint16(n)
		}
	}
	if sock := ev.Tags["dst_socket"]; sock != "" {
		facts.DestSocket = sock
	}
	if mr.Profile != nil {
		facts.Role = mr.Profile.Key.Role
	}

	// Record eBPF-derived write events into the writer-attribution cache
	// so any FIM event for the same path arriving moments later can
	// recover the writer identity.
	if p.BRPWriterCache != nil && facts.PID != 0 && facts.Comm != "" &&
		isWriteActionString(action) && ev.Sensor != "fim" && ev.Sensor != "fim.drift" {
		if pathTag := ev.Tags["path"]; pathTag != "" {
			p.BRPWriterCache.Record(pathTag, writerattr.Writer{
				PID: facts.PID, Comm: facts.Comm, ExePath: facts.ExePath,
				When: ev.Time,
			})
		}
	}

	decision, reason := p.BRPRuntime.Evaluate(mr, facts)

	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	ev.Tags["brp_decision"] = decision.String()
	ev.Tags["brp_reason"] = reason
	ev.Tags["brp_confidence"] = mr.Confidence.String()
	if mr.Profile != nil {
		ev.Tags["brp_profile"] = mr.Profile.ProfileID
	}
	if p.BRPPhases != nil && ev.PID != 0 {
		// Signal-driven transitions: SIGHUP → Reload, SIGSEGV/abort → Degraded.
		if sig := ev.Tags["signal"]; sig != "" {
			p.BRPPhases.ObserveSignal(ev.PID, sig, ev.Time)
		}
		ph := p.BRPPhases.Observe(ev.PID, ev.Time)
		ev.Tags["brp_phase"] = ph.String()
	}

	if p.Emit != nil {
		profileID := ""
		if mr.Profile != nil {
			profileID = mr.Profile.ProfileID
		}
		switch decision {
		case brp.DecisionHardDeny:
			p.Emit(model.Alert{
				Event:  ev,
				RuleID: "brp.hard_deny",
				Reason: fmt.Sprintf("BRP hard-deny (profile=%s): %s", profileID, reason),
				Mode:   model.ModeDetect,
				Class:  1,
			})
		case brp.DecisionVerify:
			// Route through the verifier engine (T07) when wired. The
			// engine scores the event across multiple domains and returns
			// a final outcome: benign / suspicious / promote.
			//
			// Behavior by outcome:
			//   benign     — suppress (do not alert)
			//   suspicious — emit brp.verify_protected_path Class=3
			//   promote    — emit brp.hard_deny Class=1 (re-promoted)
			//
			// If no verifier is wired, fall back to the interim path:
			// emit Class=3 only for protected-path writes.
			if p.VerifyEngine != nil {
				// Build aux context for the verifier from event tags. All
				// fields are optional — domains zero-score on missing data.
				vin := verify.Input{
					Facts:              facts,
					Decision:           decision,
					BRPReason:          reason,
					Phase:              ev.Tags["brp_phase"],
					IntegrityAuthentic: facts.Trust.IntegrityAuthentic,
					DestClass:          ev.Tags["dest_class"],
					JITAllowlisted:     ev.Tags["jit_allowlisted"] == "true",
				}
				// BaselineKnown — prefer direct AutoBaseline.Manager
				// call (explicit dependency); fall back to the tag set
				// earlier in Handle. Both end up false in ModeObserve.
				if p.baselineFamiliarityAllowed(ev) && p.AutoBaseline != nil {
					if b, ok := autobaseline.EventToBehavior(ev); ok {
						vin.BaselineKnown = p.AutoBaseline.IsKnown(
							autobaseline.ImageKey(ev), b)
					}
				}
				if p.baselineFamiliarityAllowed(ev) && !vin.BaselineKnown {
					vin.BaselineKnown = ev.Tags["baseline_known"] == "true"
				}
				if saStr := ev.Tags["source_anchor_id"]; saStr != "" {
					if n, err := strconv.ParseUint(saStr, 10, 64); err == nil {
						vin.SourceAnchorID = n
					}
				}
				vin.AnchorKind = ev.Tags["source_anchor_kind"]
				vin.ActorApp = ev.Tags["app_name"]
				// Phase B.3: feed asset-class + secret-taint into the
				// verifier. Tags were stamped earlier in Handle by the
				// B.1 (assetclass) and B.2 (secrettaint) blocks.
				vin.AssetClass = ev.Tags["asset_class"]
				vin.SecretTaint = ev.Tags["secret_taint"]
				if p.SecretTaint != nil {
					lineage := secretTaintLineageID(p, ev)
					generation, observed := secretProcessGeneration(ev)
					_, classes := secretTaintStateForEvent(p.SecretTaint, generation, observed, lineage)
					for _, c := range classes {
						vin.SecretClasses = append(vin.SecretClasses, string(c))
					}
				}
				// TargetApp: for exec/spawn use the target image basename;
				// for net_connect use the dst app classification if set.
				if action == "exec" || action == "process_spawn" {
					if ti := facts.TargetImage; ti != "" {
						if idx := strings.LastIndex(ti, "/"); idx >= 0 {
							vin.TargetApp = ti[idx+1:]
						} else {
							vin.TargetApp = ti
						}
					}
				} else if action == "net_connect" {
					vin.TargetApp = ev.Tags["dst_app"]
				}
				// Operator-signed edge corroboration.
				if p.BRPEdges != nil && vin.ActorApp != "" && vin.TargetApp != "" {
					dest := facts.DestSocket
					if dest == "" && facts.DestHost != "" {
						dest = fmt.Sprintf("%s:%d", facts.DestHost, facts.DestPort)
					}
					if ok, _ := p.BRPEdges.Allows(vin.ActorApp, vin.TargetApp, action, dest); ok {
						vin.EdgeAllowed = true
					}
				}
				vr := p.VerifyEngine.Evaluate(vin)
				ev.Tags["verify_outcome"] = vr.Outcome.String()
				ev.Tags["verify_score"] = fmt.Sprintf("%.2f", vr.Score)
				outcome := vr.Outcome
				if p.AttributionBlind && facts.Comm == "" && facts.PID == 0 {
					ev.Tags["attribution_blind"] = "true"
					if outcome == verify.OutcomePromote {
						outcome = verify.OutcomeSuspicious // no actor is a scope artefact, not evidence
					}
					if outcome != verify.OutcomeBenign {
						now := time.Now()
						// The same change once an hour; a DIFFERENT change to the
						// same file is reported at once, up to blindPathMax per hour.
						if !p.blindLimit.allow(blindKey(facts.Path, facts.Action, ev.Tags), now, blindRepeatEvery) ||
							!p.blindLimit.allowN("path|"+facts.Path, now, blindPathWindow, blindPathMax) {
							outcome = verify.OutcomeBenign
						}
					}
				}
				switch outcome {
				case verify.OutcomePromote:
					p.Emit(model.Alert{
						Event:  ev,
						RuleID: "brp.hard_deny",
						Reason: fmt.Sprintf("BRP verify→promote (profile=%s, score=%.2f): %s [%s]",
							profileID, vr.Score, reason, vr.Reason),
						Mode:  model.ModeDetect,
						Class: 1,
					})
				case verify.OutcomeSuspicious:
					p.Emit(model.Alert{
						Event:  ev,
						RuleID: "brp.verify_protected_path",
						Reason: fmt.Sprintf("BRP verify→suspicious (profile=%s, score=%.2f): %s [%s]",
							profileID, vr.Score, reason, vr.Reason),
						Mode:  model.ModeDetect,
						Class: 3,
					})
				}
				// OutcomeBenign → no alert
			} else if strings.Contains(reason, "protected path") {
				p.Emit(model.Alert{
					Event:  ev,
					RuleID: "brp.verify_protected_path",
					Reason: fmt.Sprintf("BRP verify (profile=%s): %s", profileID, reason),
					Mode:   model.ModeDetect,
					Class:  3,
				})
			}
		}
	}
}

// shouldPersistCold returns true if the event should land in the cold
// store. Used to filter out the highest-volume noise classes that
// otherwise destroy disk space. Hot store + forensic chain + source
// graph still receive every event — only the long-retention cold
// archive is filtered.
//
// Class drops (driven by 2026-05-25 incident analysis):
//   - ebpf.net: 15.8M events/day on a single dev host. Persisted
//     connect/listen tuples are queryable via hot.db for hours and
//     via the source graph indefinitely. Cold persistence adds little
//     forensic value at this volume.
//   - ebpf.fork: one record per fork (no exec). Lineage lives in the
//     proctree and the hot store; the exec that follows (if any) is an
//     ebpf.proc record that IS persisted.
//   - heartbeat: liveness only. Chain has it.
//   - ebpf.self: daemon-internal events. Not useful for IR.
//
// All other sensors persist normally. The drop list is intentionally
// SHORT to minimize risk of dropping evidence operators actually need.
// isEBPFFileOpen matches the eBPF file_open record. The decoder names its
// sensor "ebpf.file" (sensors/ebpf sensorForKind); bare "ebpf" is the
// decoder's fallback for unknown kinds and is accepted for older producers.
func isEBPFFileOpen(ev model.Event) bool {
	return (ev.Sensor == "ebpf.file" || ev.Sensor == "ebpf") && ev.Tags["kind"] == "file_open"
}

func shouldPersistCold(ev model.Event) bool {
	switch ev.Sensor {
	case "ebpf.net", "ebpf.fork", "heartbeat", "ebpf.self":
		return false
	}
	return true
}

// isNetAccept reports an ebpf.net inbound-accept record. Its dst_* tags are
// the REMOTE peer (socket perspective), so consumers that treat dst_ip as a
// destination this host chose (threat intel, beacon) must skip it. The
// outbound=="true" tag is not a substitute: the decoder sets it on
// net_connect AND net_bind, and never on net_bytes/net_close/net_udp_close.
func isNetAccept(ev model.Event) bool {
	return ev.Sensor == "ebpf.net" && ev.Tags["kind"] == "net_accept"
}

// lineageIDFromEvent returns the strongest event-local identity available:
// source anchor, cgroup, then a hash of trusted process-generation identity.
// Raw PID is not sufficient because PID reuse could transfer stale taint.
//
// Returns 0 if none of the above is available — taint cannot be
// keyed without trustworthy identity, and the caller must surface uncertainty.
func lineageIDFromEvent(ev model.Event) uint64 {
	if id := sourceAnchorIDFromEvent(ev); id != 0 {
		return id
	}
	if ev.CGroupID != 0 {
		return ev.CGroupID
	}
	return processGenerationLineageID(ev)
}

func isProcessLeaderExitEvent(ev model.Event) bool {
	if ev.PID == 0 || ev.TID != 0 && ev.TID != ev.PID {
		return false
	}
	return ev.Sensor == "ebpf.exit" || ev.Sensor == "ebpf.proc" && ev.Tags["kind"] == "proc_exit"
}

func processGenerationLineageID(ev model.Event) uint64 {
	k := ev.KernelIdentity
	if ev.PID == 0 || k == nil || !k.Observed || k.BootID == "" || len(k.BootID) > 64 ||
		strings.ContainsRune(k.BootID, '\x00') || k.StartBootNS == 0 || k.EventBootNS < k.StartBootNS {
		return 0
	}
	var identity [20]byte
	binary.BigEndian.PutUint32(identity[0:4], ev.PID)
	binary.BigEndian.PutUint64(identity[4:12], k.StartBootNS)
	binary.BigEndian.PutUint64(identity[12:20], k.PIDNamespaceID)
	input := append([]byte("xhelix.secret-taint.process.v1\x00"), []byte(k.BootID)...)
	input = append(input, 0)
	input = append(input, identity[:]...)
	digest := sha256.Sum256(input)
	// Reserve the high-bit namespace for process-generation keys. The
	// remaining 63 bits are cryptographically derived from boot, PID, start
	// generation, and namespace, making PID reuse a distinct identity.
	return binary.BigEndian.Uint64(digest[:8])&((uint64(1)<<63)-1) | uint64(1)<<63
}

// isWriteActionString mirrors brp's internal isWriteAction. Kept here so
// the pipeline doesn't need to import every brp internal — and so the
// runtime stays the single source of truth for write-action classification
// while the pipeline can still cheaply gate writer-attribution lookups.
func isWriteActionString(a string) bool {
	switch a {
	case "file_write", "file_create", "file_truncate", "file_append",
		"file_chmod", "file_chown", "file_link", "file_rename", "file_unlink":
		return true
	}
	return false
}

// brpActionFromEvent maps a model.Event to a brp.EventFacts.Action token.
// Returns "" for events the BRP runtime has no decision for (e.g. DNS,
// health probes, identity events that are anchor-mints not behavior).
func brpActionFromEvent(ev model.Event) string {
	tags := ev.Tags
	switch ev.Sensor {
	case "ebpf.proc", "ebpf.spawn":
		switch tags["kind"] {
		case "proc_spawn":
			return "process_spawn"
		case "proc_exec":
			return "exec"
		case "ptrace_attach":
			return "ptrace_attach"
		case "memfd_exec":
			return "memfd_exec"
		case "process_vm_writev":
			return "process_vm_writev"
		}
	case "ebpf.file", "fim", "fim.drift":
		switch tags["kind"] {
		case "file_write", "file_create", "file_truncate", "file_append":
			return tags["kind"]
		case "file_open", "file_read":
			return "file_open"
		}
		// FIM (inotify) stamps boolean tags (create/write/delete/attrib)
		// rather than `kind`. fim.drift sometimes emits no kind at all.
		// Map both shapes onto BRP write actions so the runtime gets a
		// chance to evaluate protected-path writes from these sensors.
		switch {
		case tags["create"] == "true":
			return "file_create"
		case tags["write"] == "true":
			return "file_write"
		case tags["attrib"] == "true":
			return "file_chmod"
		}
		if ev.Sensor == "fim.drift" {
			return "file_write"
		}
	case "ebpf.net":
		switch tags["kind"] {
		case "net_connect":
			return "net_connect"
		case "net_listen":
			return "net_listen"
		}
	}
	return ""
}

// Run is the standard event-loop wrapper. Returns when ctx is
// cancelled or events is closed. The daemon's dispatch goroutine
// can now be reduced to:
//
//	go p.Run(ctx, eventsCh)
func (p *Pipeline) Run(ctx context.Context, events <-chan model.Event) {
	if p.Log != nil {
		p.Log.Info("pipeline starting",
			"egress_ledger_wired", p.EgressLedger != nil,
			"flow_stats_wired", p.FlowStats != nil)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			p.Handle(ctx, ev)
		}
	}
}

// isCronPath reports whether path is a cron drop-in location worth
// classifying. Keeping the list short avoids running the classifier
// on every FIM event.
func isCronPath(path string) bool {
	if path == "" {
		return false
	}
	if path == "/etc/crontab" || path == "/etc/anacrontab" {
		return true
	}
	switch {
	case strings.HasPrefix(path, "/etc/cron."):
		return true
	case strings.HasPrefix(path, "/var/spool/cron/"):
		return true
	}
	return false
}

// emitBurst constructs and emits a burst alert. Centralised so
// file-read-burst and process-spawn-burst share the same shape;
// the rule engine doesn't need an explicit rule because the burst
// IS the detection.
func (p *Pipeline) emitBurst(triggerEv model.Event, ruleID string, pid uint32, count int, reason string, sev model.Severity) {
	if p.Emit == nil {
		return
	}
	ev := model.NewEvent("burstdet", sev)
	ev.Time = time.Now().UTC()
	ev.Host = triggerEv.Host
	ev.PID = pid
	ev.Comm = triggerEv.Comm
	ev.Image = triggerEv.Image
	ev.UID = triggerEv.UID
	ev.ProcTree = triggerEv.ProcTree
	ev.Tags["kind"] = ruleID
	ev.Tags["count"] = fmt.Sprintf("%d", count)
	ev.Tags["reason"] = reason
	ev.Tags["trigger_sensor"] = triggerEv.Sensor
	p.Emit(model.Alert{
		Event:  ev,
		RuleID: ruleID,
		Reason: reason,
		Class:  2, // strong exploit signal
	})
}

// firstNonEmpty returns the first non-empty string from the args.
func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func egressEndpoint(ip, protocol string, port uint16) (egressguard.Endpoint, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return egressguard.Endpoint{}, fmt.Errorf("egressguard: exact destination IP unavailable")
	}
	var proto uint64
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "tcp":
		proto = 6
	case "udp":
		proto = 17
	default:
		proto, err = strconv.ParseUint(strings.TrimSpace(protocol), 10, 8)
		if err != nil || (proto != 6 && proto != 17) {
			return egressguard.Endpoint{}, fmt.Errorf("egressguard: unsupported or missing IP protocol")
		}
	}
	e := egressguard.Endpoint{IP: addr.Unmap(), Protocol: uint8(proto), Port: port}
	if err := e.Validate(); err != nil {
		return egressguard.Endpoint{}, err
	}
	return e, nil
}

// parseIPOrNil parses an IP string or returns nil.
func parseIPOrNil(s string) net.IP {
	if s == "" {
		return nil
	}
	return net.ParseIP(s)
}

// webdropModelSeverity maps pkg/webdrop severity to model.Severity.
func webdropModelSeverity(s webdrop.Severity) model.Severity {
	switch s {
	case webdrop.SeverityCritical:
		return model.SeverityCritical
	case webdrop.SeverityHigh:
		return model.SeverityHigh
	default:
		return model.SeverityWarn
	}
}

func (p *Pipeline) identifyApplication(ev *model.Event) {
	if ev.Workload != nil && ev.Workload.Authenticated {
		return
	}
	// App identification (P-EGRESS.M1.app) — derive a sticky AppID
	// for this lineage and stamp ev.Tags["app_id"]. Nil-safe.
	// Done before the egress observer block so the observer sees the
	// app via SetAppID.
	if p.AppIdent != nil && (ev.PID != 0 || ev.CGroupID != 0) {
		sig := appident.Signals{
			LineageID:  uint64(ev.CGroupID),
			CgroupPath: ev.Container, // ev.Container holds cgroup path on Linux events
			ExePath:    ev.Image,
			ArgvJoined: ev.Tags["argv"],
			Comm:       ev.Comm,
		}
		// Stable-lineage fix: when the sensor didn't stamp CGroupID,
		// resolve it from /proc/<pid>/cgroup → /sys/fs/cgroup/... inode.
		// Survives worker PID churn within the same cgroup.
		if sig.LineageID == 0 && ev.PID != 0 {
			if cgid := appident.ResolveCGroupID(ev.PID); cgid != 0 {
				sig.LineageID = cgid
				ev.CGroupID = cgid
				if ev.Tags == nil {
					ev.Tags = map[string]string{}
				}
				ev.Tags["cgroup_id_resolved"] = "proc"
			}
		}
		if sig.LineageID == 0 {
			sig.LineageID = uint64(ev.PID)
		}
		// Many sensor event types don't populate Container/Image/argv
		// (e.g. tcp_connect from kprobe only has PID + dst). Enrich
		// from /proc/<pid>/* before identification so heuristics get
		// the signals they need. The identifier caches per-lineage so
		// this proc work happens only on first sight per lineage.
		if sig.CgroupPath == "" || sig.ExePath == "" || sig.ArgvJoined == "" {
			sig = appident.EnrichFromProc(ev.PID, sig)
		}
		a := p.AppIdent.Identify(sig)
		if !a.Empty() {
			if ev.Tags == nil {
				ev.Tags = map[string]string{}
			}
			ev.Tags["app_id"] = a.String()
			ev.Tags["app_identity_source"] = a.Source
			// app_name is the bare app name (no :vhost suffix). BRP's
			// matcher compares against ProfileKey.App which is just the
			// name — using app_id would never match because it carries
			// the vhost.
			ev.Tags["app_name"] = a.Name
			if a.Kind != "" {
				ev.Tags["app_kind"] = string(a.Kind)
			}
			if p.EgressObserver != nil {
				lid := egressmon.LineageID(ev.CGroupID)
				if lid == 0 {
					lid = egressmon.LineageID(ev.PID)
				}
				p.EgressObserver.SetAppID(lid, a.String(), string(a.Kind))
			}
		}
	}

}

// learningAllowed remains independent of hourly aggregation so disabling that
// optional recorder cannot bypass persistent incident admission.
func (p *Pipeline) learningAllowed(e model.Event) error {
	if p.RequireAuthenticatedAttribution {
		if err := model.AssessAttribution(e).CheckLearning(); err != nil {
			return err
		}
	}
	if p.knownMaliciousIndicator(e) {
		return fmt.Errorf("known malicious indicator")
	}
	if p.LearningGate != nil {
		if err := p.LearningGate(e); err != nil {
			return err
		}
	}
	if p.BaselineAgg != nil {
		return p.BaselineAgg.LearningAllowed(e)
	}
	return nil
}
