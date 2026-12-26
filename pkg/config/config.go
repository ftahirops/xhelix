// Package config loads and validates the agent's YAML configuration.
//
// The config is read from a single file (default
// /etc/xhelix/xhelix.yaml). Three preset profiles are bundled to
// give operators a sensible starting point per workload class:
// desktop, server, container-host.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/xhelix/xhelix/pkg/landlock"
	"github.com/xhelix/xhelix/pkg/protectedsvc"
	"github.com/xhelix/xhelix/pkg/selfseccomp"
)

// Config is the root document.
type Config struct {
	NativeRelease      NativeReleaseConfig           `yaml:"native_release"`
	RuntimeAdapter     RuntimeAdapterConfig          `yaml:"runtime_adapter"`
	WorkloadIdentity   WorkloadIdentityConfig        `yaml:"workload_identity"`
	Preset             string                        `yaml:"preset"`
	Logging            LoggingConfig                 `yaml:"logging"`
	Agent              AgentConfig                   `yaml:"agent"`
	Storage            StorageConfig                 `yaml:"storage"`
	Ruleset            RulesetConfig                 `yaml:"ruleset"`
	Sensors            SensorsConfig                 `yaml:"sensors"`
	Alerts             AlertsConfig                  `yaml:"alerts"`
	YARA               YARAConfig                    `yaml:"yara"`
	SBOM               SBOMConfig                    `yaml:"sbom"`
	Intel              IntelConfig                   `yaml:"intel"`
	ML                 MLConfig                      `yaml:"ml"`
	Chain              ChainConfig                   `yaml:"chain"`
	Posture            PostureConfig                 `yaml:"posture"`
	SelfProtect        SelfProtectConfig             `yaml:"selfprotect"`
	Response           ResponseConfig                `yaml:"response"`
	Netban             NetbanConfig                  `yaml:"netban"`
	Remediate          RemediateConfig               `yaml:"remediate"`
	Session            SessionConfig                 `yaml:"session"`
	UI                 UIConfig                      `yaml:"ui"`
	Webhook            WebhookConfig                 `yaml:"webhook"`
	Credbroker         CredbrokerConfig              `yaml:"credbroker"`
	SNICheck           SNICheckConfig                `yaml:"snicheck"`
	TelemetryHealth    TelemetryHealthConfig         `yaml:"telemetry_health"`
	TelemetryMetrics   TelemetryMetricsConfig        `yaml:"telemetry_metrics"`
	XGenStackIncidents XGenStackIncidentBridgeConfig `yaml:"xgenstack_incident_bridge"`

	// v0.0.7: detect → snapshot → memscan → block → lockout → contain.
	Forensic       ForensicConfig       `yaml:"forensic"`
	MemScan        MemScanConfig        `yaml:"memscan"`
	Lockout        LockoutConfig        `yaml:"lockout"`
	ExecGuard      ExecGuardConfig      `yaml:"execguard"`
	HostQuarantine HostQuarantineConfig `yaml:"host_quarantine"`

	// v0.0.9: elite-tier detection — beaconing, tamper, kernel
	// integrity, threat intel, DNS exfil.
	Beacon      BeaconConfig      `yaml:"beacon"`
	TamperGuard TamperGuardConfig `yaml:"tamperguard"`
	KIntegrity  KIntegrityConfig  `yaml:"kintegrity"`
	ThreatFeed  ThreatFeedConfig  `yaml:"threatfeed"`
	DNSExfil    DNSExfilConfig    `yaml:"dnsexfil"`
	Baseline    BaselineConfig    `yaml:"baseline"`

	// Takeover — P-RF.9b daemon wiring for the planner pipeline.
	// Default: shadow mode (planner runs, Executor logs only).
	Takeover TakeoverConfig `yaml:"takeover"`

	// ProtectedServices — operator declares nginx/apache services
	// that should be locked down with Ring 1 + Ring 2.
	// See PROTECTED_SERVICES_TRAP.md.
	ProtectedServices ProtectedServicesConfig `yaml:"protected_services"`

	// Hardening — runtime hardening config (Phase C+G).
	// Includes egressguard mode + protected-role allowlist.
	Hardening HardeningConfig `yaml:"hardening"`

	// Cage — workload cage options (pkg/cagedns).
	Cage CageConfig `yaml:"cage"`

	// Containment — T11/T12 9-step ladder. Default observe-only.
	Containment ContainmentConfig `yaml:"containment"`

	// Firerate — operator overrides for the Phase H.3 per-rule
	// fire-rate cap. Map of rule_id → policy. Rules not listed fall
	// back to DefaultPolicy (30/min). Entries with max_fires=0
	// effectively disable the cap for that rule.
	Firerate map[string]FirerateRulePolicy `yaml:"firerate"`

	// BaselineGate — Phase L1. When autobaseline tags an event as
	// baseline_known (the host has done this same action before in
	// observation window) the gate decides whether the alert still
	// fires, gets downgraded, or is fully suppressed. Default:
	// no suppression without eligible_rules. AlwaysFire has a fixed safety floor in
	// pkg/baselinegate.DefaultAlwaysFire (hard-deny invariants,
	// revshell, IMDS, cron persistence, etc — these fire regardless
	// of baseline).
	BaselineGate BaselineGateConfig `yaml:"baseline_gate"`

	// ForensicIngest — JSON-lines ingest path config (P-RF.9e).
	// (Named ForensicIngest, not Forensic, because the existing
	// Forensic field above is the /proc snapshot subsystem.)
	ForensicIngest ForensicIngestConfig `yaml:"forensic_ingest"`

	// Integrity — binary integrity baseline + verifier (B1+B2+B3).
	// Default off; operator opts in. See
	// docs/EGRESS_C2_DISARM_AND_BINARY_INTEGRITY_2026-05-22.md.
	Integrity IntegrityConfig `yaml:"integrity"`

	// Egress — Mode 1 (observe + classify) per
	// docs/EGRESS_C2_DISARM_AND_BINARY_INTEGRITY_2026-05-22.md §1.2.
	// Default off. Operator opts in by setting `egress.observe: true`.
	// Zero enforcement at this milestone — pure data layer that
	// classifies every outbound connect and records per-lineage
	// counters for the takeover scorer + operator CLI.
	Egress EgressConfig `yaml:"egress"`

	// FleetCohort identifies this host's peer group for fleet
	// comparison in xhub rollups. All fields are optional — empty
	// cohort means "uncategorized, compare against the global fleet."
	FleetCohort FleetCohortConfig `yaml:"fleet_cohort"`

	// EgressLedger is the per-host portmaster-style telemetry store.
	EgressLedger EgressLedgerConfig `yaml:"egress_ledger"`

	// TLSPlaintext controls the L2 plaintext capture ledger (Phase
	// TLS-L2). Default DISABLED — operator must explicitly enable
	// AND opt-in per binary. See pkg/tlsledger for redaction +
	// audit-log details. Hot, in-memory only; no persistence.
	TLSPlaintext TLSPlaintextConfig `yaml:"tls_plaintext"`

	// SafetyNet — global never-block allow list + block-with-observe list.
	// AlwaysAllow vetoes any block decision in netban / egressguard /
	// containment. BlockObserve installs an nftables drop+log rule and
	// surfaces every blocked attempt to the operator.
	SafetyNet SafetyNetConfig `yaml:"safety_net"`

	// Detection — verdict-engine alert gating. Default visibility.
	Detection DetectionConfig `yaml:"detection"`

	// Pipeline carries event-pipeline controls.
	Pipeline PipelineConfig `yaml:"pipeline"`

	// WorkflowChain configures the SP-2 chain-stamping engine.
	// Zero value (RecordWindow: false) is the safe default — no events
	// are marked learnable until the operator explicitly opens a window.
	WorkflowChain WorkflowChainConfig `yaml:"workflow_chain"`

	// Recorder configures the SP-4 exemplar recorder. Default disabled.
	// When enabled, learnable events are accumulated into workflow chains
	// and stored as shape exemplars for the Cycle-2 synthesizer.
	Recorder RecorderConfig `yaml:"recorder"`

	// Reputation — Phase L2 domain/IP reputation (pkg/domainrep):
	// offline blocklist feeds + filtering-resolver oracles + DGA
	// scorer. Default ON (owner decision 9); see ReputationConfig.
	Reputation ReputationConfig `yaml:"reputation"`
}

// ReputationConfig configures pkg/domainrep.
//
// Privacy: when oracles are enabled, every domain name the host resolves
// (never SNI/Host headers) is sent, with this server's IP, to the oracle
// vendors. Vendor ToS confirmation for automated lookups is pending.
type ReputationConfig struct {
	Enabled bool `yaml:"enabled"`
	// CacheDir holds the on-disk feed cache. Empty = <agent.state_dir>/reputation.
	CacheDir        string        `yaml:"cache_dir"`
	RefreshInterval time.Duration `yaml:"refresh_interval"` // per-feed minimums still apply
	// EnabledFeeds turns on default-off feeds (e.g. hagezi_nrd14_8,
	// hagezi_dga14); DisabledFeeds turns off default-on ones. Names are
	// validated against domainrep.Catalog() at daemon start.
	EnabledFeeds  []string          `yaml:"enabled_feeds"`
	DisabledFeeds []string          `yaml:"disabled_feeds"`
	FeedURLs      map[string]string `yaml:"feed_urls"`
	// AbuseCHAuthKey unlocks URLhaus + ThreatFox (free tier is
	// non-commercial: the operator is responsible for the licence).
	AbuseCHAuthKey string `yaml:"abusech_auth_key"`
	// RankListURL is a Tranco / Umbrella top-1M zip used as the
	// "popular" damper. Empty = off. Default is the Tranco list (see Default()).
	RankListURL string                 `yaml:"rank_list_url"`
	RankTopN    int                    `yaml:"rank_top_n"`
	Oracles     ReputationOracleConfig `yaml:"oracles"`
}

// ReputationOracleConfig configures the filtering-resolver oracles.
type ReputationOracleConfig struct {
	Enabled    bool `yaml:"enabled"`
	Quad9      bool `yaml:"quad9"`
	Cloudflare bool `yaml:"cloudflare"`
	// NextDNS: empty profile = off. APIKey (optional) fetches block
	// reasons from the logs API. TestDomain must be a name the profile
	// blocks (self-test); default malware.testcategory.com.
	NextDNSProfile    string `yaml:"nextdns_profile"`
	NextDNSAPIKey     string `yaml:"nextdns_api_key"`
	NextDNSTestDomain string `yaml:"nextdns_test_domain"`
	// SpamhausDQSKey enables Spamhaus DBL lookups via DQS. Empty = off.
	SpamhausDQSKey   string        `yaml:"spamhaus_dqs_key"`
	CacheTTL         time.Duration `yaml:"cache_ttl"`
	Timeout          time.Duration `yaml:"timeout"`
	SelfTestInterval time.Duration `yaml:"self_test_interval"`
	GlobalQPS        float64       `yaml:"global_qps"`
	PerOracleQPS     float64       `yaml:"per_oracle_qps"`
	QueueSize        int           `yaml:"queue_size"`
}

func (c Config) validateReputation() error {
	r := c.Reputation
	if !r.Enabled {
		return nil
	}
	if r.CacheDir != "" && (!filepath.IsAbs(r.CacheDir) || filepath.Clean(r.CacheDir) != r.CacheDir) {
		return fmt.Errorf("reputation.cache_dir must be an absolute clean path")
	}
	if r.RefreshInterval < 15*time.Minute {
		return fmt.Errorf("reputation.refresh_interval must be >= 15m")
	}
	if r.RankTopN < 0 || r.RankTopN > 1_000_000 {
		return fmt.Errorf("reputation.rank_top_n must be 0..1000000")
	}
	// https only, for every feed: key-gated feeds (abuse.ch) carry the auth
	// key in the URL path and the Auth-Key header, and every feed's content
	// raises alerts, so plaintext would let an on-path attacker steal the
	// key or inject/suppress indicators. All catalog defaults are https.
	for name, u := range r.FeedURLs {
		if !strings.HasPrefix(u, "https://") {
			return fmt.Errorf("reputation.feed_urls[%s] must be an https URL", name)
		}
	}
	if r.RankListURL != "" && !strings.HasPrefix(r.RankListURL, "https://") {
		return fmt.Errorf("reputation.rank_list_url must be https")
	}
	o := r.Oracles
	if !o.Enabled {
		return nil
	}
	if o.CacheTTL < time.Hour {
		return fmt.Errorf("reputation.oracles.cache_ttl must be >= 1h")
	}
	if o.Timeout <= 0 || o.Timeout > time.Minute {
		return fmt.Errorf("reputation.oracles.timeout must be in (0, 1m]")
	}
	if o.SelfTestInterval < time.Hour {
		return fmt.Errorf("reputation.oracles.self_test_interval must be >= 1h")
	}
	if o.GlobalQPS <= 0 || o.GlobalQPS > 50 || o.PerOracleQPS <= 0 || o.PerOracleQPS > 50 {
		return fmt.Errorf("reputation.oracles qps values must be in (0, 50]")
	}
	if o.QueueSize < 1 || o.QueueSize > 1_000_000 {
		return fmt.Errorf("reputation.oracles.queue_size must be 1..1000000")
	}
	if o.NextDNSAPIKey != "" && o.NextDNSProfile == "" {
		return fmt.Errorf("reputation.oracles.nextdns_api_key requires nextdns_profile")
	}
	for _, ch := range o.NextDNSProfile {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9') {
			return fmt.Errorf("reputation.oracles.nextdns_profile must be lower-case alphanumeric")
		}
	}
	return nil
}

// TelemetryHealthConfig controls operational evidence-loss alarms. These only
// report reduced visibility and never authorize process or network enforcement.
type TelemetryHealthConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
	MinLost  uint64        `yaml:"min_lost"`
	Cooldown time.Duration `yaml:"cooldown"`
}

// TelemetryMetricsConfig controls the optional local Prometheus scrape endpoint.
type TelemetryMetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

// XGenStackIncidentBridgeConfig exposes only durable behavior-incident
// restrictions to one explicitly selected local Unix peer. It is disabled by
// default and uses a dedicated socket, not the root operator control socket.
type XGenStackIncidentBridgeConfig struct {
	Enabled    bool   `yaml:"enabled"`
	SocketPath string `yaml:"socket_path"`
	PeerUID    uint32 `yaml:"peer_uid"`
}

// RecorderConfig controls the SP-4 exemplar recorder.
type RecorderConfig struct {
	// Enabled is the master toggle. Default false — operator opts in.
	Enabled bool `yaml:"enabled"`
	// Path is the on-disk SQLite database. Default /var/lib/xhelix/recorder.db.
	Path string `yaml:"path"`
	// ExemplarsPerShape caps how many raw-value exemplars are stored per
	// (app_id, shape_hash). Default 20.
	ExemplarsPerShape int `yaml:"exemplars_per_shape"`
	// RetentionDays caps how long shapes are kept. Default 30.
	RetentionDays int `yaml:"retention_days"`
	// IdleFlushSeconds is the chain-idle timeout before a workflow chain
	// is flushed to the store. Default 60.
	IdleFlushSeconds int `yaml:"idle_flush_seconds"`
}

// PipelineConfig controls event-pipeline behaviour.
type PipelineConfig struct {
	// DedupeConnect (default TRUE) recognises the second raw record of ONE
	// connect() (sys_enter_connect tracepoint + kprobe/tcp_connect) before rule
	// evaluation, so rules, the correlator, stores and scorers see one connect.
	// Set false to restore the legacy behaviour (both records evaluated).
	DedupeConnect bool `yaml:"dedupe_connect"`
}

// WorkflowChainConfig controls the SP-2 workflow chain stamping engine.
type WorkflowChainConfig struct {
	// RecordWindow, when true, marks the host as inside a trusted clean
	// recording window so the chain engine stamps eligible events
	// learnable. Operator-asserted, not self-certified (scope-lock §11).
	// Default false — zero value is the safe default; no explicit set in
	// Default() is needed (the omission is deliberate).
	RecordWindow bool `yaml:"record_window"`
	// LearnRequestChains lets per-request chains (roots minted per web request,
	// P2b-E) become learnable. Default false and UNSAFE until the owner-review
	// phase: request effects are attacker-influenced, so an attacker's own
	// request could be recorded as "normal" while the record window is open.
	// When true an event that is itself warn-or-higher is still not learnable
	// (per event, not retroactive over the chain); request_tail never is.
	LearnRequestChains bool `yaml:"learn_request_chains"`
}

// DetectionConfig bundles the verdict-engine controls. AlertMode gates
// which rule categories actually emit alerts at the alert bus:
//
//	visibility — only CategoryHardDeny and CategoryIncident emit alerts.
//	             fact and weak_signal categories are recorded but never
//	             paged. SAFE DEFAULT.
//	detection  — every category emits (legacy behavior). Use for
//	             trace-replay regression testing only.
type DetectionConfig struct {
	AlertMode      string `yaml:"alert_mode"`
	FleetRarity    bool   `yaml:"fleet_rarity"`     // default false — fleet too small to matter by default
	FleetMinCohort int    `yaml:"fleet_min_cohort"` // default 5

	// OnlineReputation enables optional external IP-reputation lookups
	// (VirusTotal / AbuseIPDB). DEFAULT OFF. When enabled, destination
	// IPs are sent to a third-party service — this PUBLISHES egress
	// metadata externally and is not appropriate for air-gapped hosts.
	OnlineReputation OnlineReputationConfig `yaml:"online_reputation"`
}

// OnlineReputationConfig controls optional external IP-reputation lookups.
// Enabled defaults to false: when false, NO external request is ever made.
type OnlineReputationConfig struct {
	Enabled   bool   `yaml:"enabled"`     // default false — no external calls
	Provider  string `yaml:"provider"`    // "virustotal" | "abuseipdb"
	APIKeyEnv string `yaml:"api_key_env"` // env var holding the API key
}

// normalize validates and defaults the detection config. Empty AlertMode
// becomes "visibility"; unknown values are an error.
func (d *DetectionConfig) normalize() error {
	switch d.AlertMode {
	case "", "visibility":
		d.AlertMode = "visibility"
	case "detection":
		// allowed
	default:
		return fmt.Errorf("detection.alert_mode: unknown %q (want visibility|detection)", d.AlertMode)
	}
	if d.FleetMinCohort <= 0 {
		d.FleetMinCohort = 5
	}
	if d.OnlineReputation.Enabled {
		switch d.OnlineReputation.Provider {
		case "virustotal", "abuseipdb":
		default:
			return fmt.Errorf("detection.online_reputation.provider: unknown %q (want virustotal|abuseipdb)", d.OnlineReputation.Provider)
		}
		if d.OnlineReputation.APIKeyEnv == "" {
			return fmt.Errorf("detection.online_reputation.api_key_env must be set when online_reputation.enabled is true")
		}
	}
	return nil
}

// SafetyNetConfig is the bootstrap content of the safety net at
// daemon start. Modifiable at runtime via REST API / xhelixctl.
type SafetyNetConfig struct {
	Enabled        bool     `yaml:"enabled"`         // default true
	AlwaysAllow    []string `yaml:"always_allow"`    // CIDRs that veto any block
	BlockObserve   []string `yaml:"block_observe"`   // CIDRs to drop+log (v4 only)
	AttemptHistory int      `yaml:"attempt_history"` // ring size; default 1000
	// AutoAddSSHSource, if true, adds $SSH_CLIENT's IP to AlwaysAllow at
	// startup. Defaults true for fail-safe — the operator's current
	// management session must remain reachable even if a buggy auto-block
	// fires against it.
	AutoAddSSHSource bool `yaml:"auto_add_ssh_source"`
}

// EgressLedgerConfig controls the 3-tier egress telemetry ledger
// (memory + badger + parquet). RetentionDays governs the cold tier.
type EgressLedgerConfig struct {
	Enabled       bool `yaml:"enabled"`
	RetentionDays int  `yaml:"retention_days"`
	// ExcludePrivate, if true, drops private/loopback/link-local
	// destinations at write time. Saves ~30-50% on storage for
	// operators who only care about external egress.
	ExcludePrivate bool `yaml:"exclude_private"`
	// RecentRingCap bounds the in-memory (PID → dest) side ring used
	// by the country drilldown for historical PID recall. Default
	// 65536 (~1-3 hours on a busy host). The ring is persisted to
	// disk so it survives daemon restart.
	RecentRingCap int `yaml:"recent_ring_cap"`
}

// TLSPlaintextConfig controls the TLS plaintext ledger. Default
// DISABLED — operator must explicitly enable and opt-in binaries
// via AllowedBinaries. Hot in-memory only.
type TLSPlaintextConfig struct {
	Enabled         bool     `yaml:"enabled"`
	AllowedBinaries []string `yaml:"allowed_binaries"`
	MaxBodyKB       int      `yaml:"max_body_kb"`
	RingSize        int      `yaml:"ring_size"`
}

// FleetCohortConfig identifies this host's peer group for fleet
// comparison. All fields optional — empty cohort means "uncategorized,
// compare against the global fleet."
//
// TODO: detect OSFamily from /etc/os-release on first start if the
// operator left it blank. Until then operators set tags manually.
type FleetCohortConfig struct {
	HostRole      string `yaml:"host_role,omitempty"`
	AppRole       string `yaml:"app_role,omitempty"`
	OSFamily      string `yaml:"os_family,omitempty"`
	PackageOrigin string `yaml:"package_origin,omitempty"`
	VersionFamily string `yaml:"version_family,omitempty"`
	Environment   string `yaml:"environment,omitempty"`
	ControlPanel  string `yaml:"control_panel,omitempty"`
	NetworkZone   string `yaml:"network_zone,omitempty"`
	Tenant        string `yaml:"tenant,omitempty"`
}

// IntegrityConfig controls the B1+B2+B3 binary integrity subsystem.
type IntegrityConfig struct {
	// Enabled is the master toggle. Default false — operator opts in
	// (the first boot builds a baseline, which takes ~30s on a normal
	// host but is observable load).
	Enabled bool `yaml:"enabled"`
	// Mode: "off" / "detect" / "enforce". Default "detect" — log
	// mismatches but don't deny execve. Operator promotes to
	// "enforce" once they're satisfied with detect-mode signal.
	Mode string `yaml:"mode"`
	// BaselineDB is the SQLite path. Default /var/lib/xhelix/integrity-baseline.db.
	BaselineDB string `yaml:"baseline_db"`
	// AcceptTOFU controls TOFU policy for first-seen paths. Default
	// true (record and allow). False = deny anything not in baseline.
	AcceptTOFU bool `yaml:"accept_tofu"`
	// Paths overrides the built-in critical-path list. Empty = default.
	Paths []string `yaml:"paths"`
}

// EgressConfig controls the Mode-1 egress observer.
type EgressConfig struct {
	// Observe enables the destclass + per-lineage observer. Default
	// false — explicit opt-in.
	Observe bool `yaml:"observe"`
	// SampleTTL bounds retention of the per-lineage forensic sample.
	// Aggregate counters survive prune; only the recent-observation
	// slice is age-capped. Default 10m.
	SampleTTL time.Duration `yaml:"sample_ttl"`
	// MinFleetSeen — destinations seen by ≥ this many fleet hosts
	// graduate from "unknown" to "fleet_baseline". Default 3.
	MinFleetSeen int `yaml:"min_fleet_seen"`
	// CIDRFeedSync — if true, pull AWS / Cloudflare CIDRs from their
	// authoritative endpoints every 24h. Reduces "unknown" rate
	// significantly. Default false — requires outbound HTTPS from
	// the daemon (some ops postures forbid that).
	CIDRFeedSync bool `yaml:"cidr_feed_sync"`
}

// ForensicIngestConfig controls the directory tailer that consumes
// JSON-lines streams from the Ring 2 deception binaries.
// Disabled by default — operators opt in by setting enabled: true
// and pointing dir at a writable directory the deception binaries
// also write to.
type ForensicIngestConfig struct {
	Enabled      bool          `yaml:"enabled"`
	Dir          string        `yaml:"dir"`
	ScanInterval time.Duration `yaml:"scan_interval"`
	PollInterval time.Duration `yaml:"poll_interval"`
}

// ProtectedServicesConfig wraps the operator's list of declared
// services. Empty by default; the daemon's Registry stays empty
// and xhelixctl protect list returns nothing — correct posture
// when no services are configured.
type ProtectedServicesConfig struct {
	Enabled  bool                            `yaml:"enabled"`
	Services []protectedsvc.ProtectedService `yaml:"services"`
}

// TakeoverConfig — pkg/daemon/wire knobs.
type TakeoverConfig struct {
	// Active flips authority: false (default) = shadow mode (log
	// only), true = planner ActionPlans actually run via Executor.
	Active bool `yaml:"active"`
	// TickInterval is how often the planner walks active lineages.
	// Default 5s.
	TickInterval time.Duration `yaml:"tick_interval"`
	// MinScore — sub-threshold scores produce no plan.
	// Default 50 (the planner's own default).
	MinScore int `yaml:"min_score"`
	// BastionAvailable + OffHostMirror — Layer-5 IsolateHost
	// preconditions. Both required for the planner to emit
	// contained-tier plans; otherwise it downgrades to isolated.
	BastionAvailable bool `yaml:"bastion_available"`
	OffHostMirror    bool `yaml:"off_host_mirror"`
}

// LoggingConfig configures the agent's own log output.
type LoggingConfig struct {
	Level       string `yaml:"level"`       // trace|debug|info|warn|error
	Format      string `yaml:"format"`      // text|json
	Destination string `yaml:"destination"` // stdout|stderr|<path>
}

// AgentConfig holds runtime knobs for the daemon process itself.
type AgentConfig struct {
	PIDFile           string        `yaml:"pid_file"`
	StateDir          string        `yaml:"state_dir"`
	LogDir            string        `yaml:"log_dir"`
	HeartbeatURL      string        `yaml:"heartbeat_url"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	// StrictConfigAudit promotes the startup config audit from
	// warn-only to fail-closed: if any non-default config knob has no
	// registered consumer, the daemon refuses to start instead of
	// merely logging. Default off so an unknown knob can never brick a
	// running deployment; operators opt in (and CI runs with it on).
	StrictConfigAudit bool `yaml:"strict_config_audit"`
}

// StorageConfig describes the hot/warm/cold tiers.
type StorageConfig struct {
	Hot  HotStorageConfig  `yaml:"hot"`
	Warm WarmStorageConfig `yaml:"warm"`
	Cold ColdStorageConfig `yaml:"cold"`
	// Archive is the LOCAL compressed event archive under the state
	// directory (pkg/coldstore). It is unrelated to Cold, which is the
	// off-host S3 tier.
	Archive ArchiveStorageConfig `yaml:"archive"`
	// NoveltyFilter (default false): once a workload's cage is armed, events
	// that are an EXACT instance of an allowed policy entry (exec path+sha256,
	// egress ip/port/protocol) are counted per entry and not written to the
	// hot/cold stores, except a 1-in-100 exemplar. Detection, rules,
	// correlation, learning, shadow evaluation and the forensic chain still
	// see every event. Only meaningful with sensors.ebpf.scope: workloads.
	NoveltyFilter bool `yaml:"novelty_filter"`
}

// ArchiveStorageConfig bounds the local event archive. The byte budget is a
// hard limit enforced on every write; it cannot be turned off.
type ArchiveStorageConfig struct {
	// MaxSizeMB is the hard size budget. 0 = default (1024).
	MaxSizeMB uint `yaml:"max_size_mb"`
	// RetentionDays deletes older data even when under budget. 0 = default (3).
	RetentionDays uint `yaml:"retention_days"`
	// MinFreeMB: when the filesystem has less free space than this the
	// archive prunes itself and then stops writing. 0 = default (2048).
	MinFreeMB uint `yaml:"min_free_mb"`
}

type HotStorageConfig struct {
	Path           string `yaml:"path"`
	RetentionHours uint   `yaml:"retention_hours"`
	MaxSizeMB      uint   `yaml:"max_size_mb"`
}

type WarmStorageConfig struct {
	Enabled bool   `yaml:"enabled"`
	Dir     string `yaml:"dir"`
}

type ColdStorageConfig struct {
	Enabled        bool   `yaml:"enabled"`
	S3Bucket       string `yaml:"s3_bucket"`
	ObjectLockDays uint   `yaml:"object_lock_days"`
}

// RulesetConfig points at bundled and custom rule sources.
type RulesetConfig struct {
	Bundled        string `yaml:"bundled"` // core|falco|none
	CustomDir      string `yaml:"custom_dir"`
	ReloadOnChange bool   `yaml:"reload_on_change"`
}

// CredbrokerConfig holds credbroker-side knobs. Sealed/honey behavior
// lives inside the broker itself; this struct adds the plaintext
// credential gate (P-PLAINTEXT) which has its own
// detect-vs-enforce switch.
type CredbrokerConfig struct {
	Plaintext PlaintextGateConfig `yaml:"plaintext"`
}

// PlaintextGateConfig governs the plaintext credential gate.
//
// Default behavior (detect-only): every open of a watched plaintext
// credential file emits an alert with the full reader lineage. The
// open is allowed.
//
// Enforce mode: opens by readers not in ExtraReaderComms /
// ExtraReaderImages (plus the baked-in defaults) are DENIED at
// FAN_OPEN_PERM time. Self-reads (UID-matching the file owner) are
// always allowed.
type PlaintextGateConfig struct {
	// Enforce flips kernel-side denial on. False = detect-only.
	Enforce bool `yaml:"enforce"`
	// ExtraPaths appends to DefaultPlaintextPaths(). Useful when
	// the host has site-specific credential locations.
	ExtraPaths []string `yaml:"extra_paths"`
	// ExtraReaderComms appends to DefaultPlaintextReaderComms().
	ExtraReaderComms []string `yaml:"extra_reader_comms"`
	// ExtraReaderImages appends to DefaultPlaintextReaderImages().
	ExtraReaderImages []string `yaml:"extra_reader_images"`
	// ExtraReaderImageGlobs appends to DefaultPlaintextReaderImageGlobs().
	ExtraReaderImageGlobs []string `yaml:"extra_reader_image_globs"`
}

// SNICheckConfig governs the SNI-required-for-TLS detector.
//
// Default: enabled in detect mode. Every outbound TLS connect that
// doesn't carry an SNI extension (after ~EvalDelay) produces a
// tls_no_sni alert. Allowlisted readers (systemd-resolved, apt,
// chronyd, etc.) are silenced.
type SNICheckConfig struct {
	// Enabled controls whether the detector runs at all.
	Enabled bool `yaml:"enabled"`
	// EvalDelay (e.g. "800ms") is the wait between connect and
	// SNI check. Zero = default (800ms).
	EvalDelay time.Duration `yaml:"eval_delay"`
	// TLSPorts overrides the default {443, 8443, 853, 993, 995} set.
	TLSPorts []uint16 `yaml:"tls_ports"`
	// AllowCIDRs exempts destination subnets known to legitimately
	// use bare-IP TLS (NTP, time servers, intentional IMDS allow).
	AllowCIDRs []string `yaml:"allow_cidrs"`
	// AllowReaderComms appends to the baked-in default set.
	AllowReaderComms []string `yaml:"allow_reader_comms"`
}

// SensorsConfig toggles each sensor plane.
type SensorsConfig struct {
	EBPF       EBPFSensorConfig       `yaml:"ebpf"`
	FIM        FIMSensorConfig        `yaml:"fim"`
	Decoys     DecoysSensorConfig     `yaml:"decoys"`
	NetIDS     NetIDSConfig           `yaml:"netids"`
	Identity   IdentityConfig         `yaml:"identity"`
	Memory     MemoryConfig           `yaml:"memory"`
	LSMAudit   LSMAuditConfig         `yaml:"lsm_audit"`
	Heartbeat  HeartbeatSensorConfig  `yaml:"heartbeat"`
	ProcScrape ProcScrapeSensorConfig `yaml:"procscrape"`
	DNSCapture DNSCaptureConfig       `yaml:"dns_capture"`
	FCGI       FCGIConfig             `yaml:"fcgi"`
	FileChain  FileChainConfig        `yaml:"filechain"`
	DPI        DPISensorConfig        `yaml:"dpi"`
}

// DPISensorConfig controls the AF_PACKET TLS ClientHello (SNI) reader.
type DPISensorConfig struct {
	Enabled         bool `yaml:"enabled"`          // default true; false = reader not started
	IncludeLoopback bool `yaml:"include_loopback"` // default false: loopback is excluded by the kernel filter
}

// DefaultFCGIPorts is the FastCGI TCP port set used when sensors.fcgi.ports is
// empty. Keep in sync with pipeline.defaultFCGIPorts.
var DefaultFCGIPorts = []uint16{9000, 9001, 9002, 9003}

// MaxFCGIPorts bounds the configured set (the kernel map holds 64).
const MaxFCGIPorts = 64

// FCGIConfig governs the FastCGI request-boundary capture (per-request chains,
// P2b-E). The SAME port set arms the kernel gate and the pipeline's net_close
// handling. Only TCP is covered: php-fpm on a unix socket (the Ubuntu default)
// is not observed until P2b-F, and request.stats says so when it sees nothing.
type FCGIConfig struct {
	// Ports are the FastCGI server TCP ports (the worker's LOCAL port). Empty =
	// 9000-9003.
	Ports []int `yaml:"ports"`
	// UnixPaths are FastCGI AF_UNIX listener paths (globs allowed; P2b-F). They
	// are resolved in userspace to socket-file inodes and refreshed on a timer.
	// Unset = DefaultFCGIUnixPaths (Ubuntu/Debian/RHEL php-fpm); an explicit
	// empty list (`unix_paths: []`) disables the unix capture.
	UnixPaths []string `yaml:"unix_paths"`
	// ClientExes are the canonical exe paths accepted as the FastCGI CLIENT (the
	// web server) when joining a php-fpm request to its edge connection (P2b-F).
	// Exact match against the kernel-observed exec path; never basename/comm, so
	// a copied /tmp/nginx cannot qualify. Unset = DefaultFCGIClientExes; an
	// explicit empty list (`client_exes: []`) accepts no writer, i.e. disables
	// the edge join (every attempt is counted writer_not_web_server).
	ClientExes []string `yaml:"client_exes"`
	// WorkerExes are exe path globs (filepath.Match on the whole canonical path)
	// of FastCGI worker masters; the exec of one triggers an immediate,
	// rate-limited refresh of the unix listener set besides the timer. Unset =
	// DefaultFCGIWorkerExes; an explicit empty list disables the trigger.
	WorkerExes []string `yaml:"worker_exes"`
	// PendingTTLSeconds is how long a web-server-side capture waits for its
	// php-fpm read (queue time behind a saturated pool included). 0 = 60. It
	// bounds memory only; the pair+payload match itself has no time window.
	PendingTTLSeconds int `yaml:"pending_ttl_seconds"`
}

// DefaultFCGIClientExes are the canonical web-server exe paths accepted as the
// FastCGI client. Only the kernel-observed exec path of the writing process is
// compared; package ownership / a known-good digest are NOT checked (no cheap
// synchronous oracle exists in the daemon), so this list is a path trust
// decision: the listed files must not be writable by the web-app user.
var DefaultFCGIClientExes = []string{
	"/usr/sbin/nginx", "/usr/sbin/apache2", "/usr/sbin/httpd", "/usr/bin/caddy",
	"/usr/sbin/haproxy", "/usr/sbin/lighttpd", "/usr/local/nginx/sbin/nginx",
}

// DefaultFCGIWorkerExes match the usual php-fpm / php-cgi masters.
var DefaultFCGIWorkerExes = []string{
	"/usr/sbin/php-fpm*", "/usr/sbin/php*-fpm*", "/usr/local/sbin/php-fpm*",
	"/usr/bin/php-fpm*", "/usr/bin/php-cgi*", "/usr/local/bin/php-cgi*",
}

// MaxFCGIExes bounds each configured exe list.
const MaxFCGIExes = 64

func cleanExeList(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range in {
		if p == "" || p[0] != '/' || seen[p] || len(out) >= MaxFCGIExes {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// FCGIClientExeList returns the effective web-server exe allowlist: the
// defaults when unset, nothing when explicitly empty; non-absolute entries are
// dropped (they could never match a canonical exec path).
func (c FCGIConfig) FCGIClientExeList() []string {
	if c.ClientExes == nil {
		return append([]string(nil), DefaultFCGIClientExes...)
	}
	return cleanExeList(c.ClientExes)
}

// FCGIWorkerExeList returns the effective worker-master exe globs.
func (c FCGIConfig) FCGIWorkerExeList() []string {
	if c.WorkerExes == nil {
		return append([]string(nil), DefaultFCGIWorkerExes...)
	}
	return cleanExeList(c.WorkerExes)
}

// FCGIPendingTTL returns the pending-capture TTL (default 60 s, capped at 1 h).
func (c FCGIConfig) FCGIPendingTTL() time.Duration {
	if c.PendingTTLSeconds <= 0 {
		return 60 * time.Second
	}
	if c.PendingTTLSeconds > 3600 {
		return time.Hour
	}
	return time.Duration(c.PendingTTLSeconds) * time.Second
}

// DefaultFCGIUnixPaths are the usual php-fpm socket locations.
var DefaultFCGIUnixPaths = []string{
	"/run/php/*.sock", "/var/run/php/*.sock", "/run/php-fpm/*.sock", "/var/run/php-fpm/*.sock",
}

// MaxFCGIUnixPaths bounds the configured pattern list.
const MaxFCGIUnixPaths = 32

// FCGIUnixPathList returns the effective unix listener patterns: the defaults
// when unset, nothing when explicitly empty; blank entries are dropped and the
// list is capped at MaxFCGIUnixPaths.
func (c FCGIConfig) FCGIUnixPathList() []string {
	if c.UnixPaths == nil {
		return append([]string(nil), DefaultFCGIUnixPaths...)
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range c.UnixPaths {
		if p == "" || seen[p] || len(out) >= MaxFCGIUnixPaths {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// FCGIPorts returns the effective, validated, de-duplicated port set: invalid
// (outside 1-65535) entries are dropped and the set is capped at MaxFCGIPorts;
// an empty result selects DefaultFCGIPorts.
func (c FCGIConfig) FCGIPorts() []uint16 {
	seen := map[int]bool{}
	var out []uint16
	for _, p := range c.Ports {
		if p < 1 || p > 65535 || seen[p] || len(out) >= MaxFCGIPorts {
			continue
		}
		seen[p] = true
		out = append(out, uint16(p))
	}
	if len(out) == 0 {
		return append([]uint16(nil), DefaultFCGIPorts...)
	}
	return out
}

// DNSCaptureConfig governs the Phase L2.5 PID-attributed DNS capture: kernel
// probes on the process's own socket send/recv paths copy a bounded prefix
// of DNS queries/answers (port 53, UDP + TCP) to userspace, where answers are
// matched to the same socket's query and become per-process name hints. It
// runs only when sensors.ebpf is enabled. Observe-only (no packet is ever
// dropped or changed). Zero caps take the defaults.
type DNSCaptureConfig struct {
	Enabled bool `yaml:"enabled"`
	// RatePerCPU caps kernel capture events per second per CPU (0 = 2048).
	RatePerCPU uint32 `yaml:"rate_per_cpu"`
	// MaxPending bounds outstanding queries awaiting a response (0 = 4096).
	MaxPending int `yaml:"max_pending"`
	// MaxProcesses bounds process generations with attribution state (0 = 16384).
	MaxProcesses int `yaml:"max_processes"`
	// AttributionHorizon: dns_attribution requires an accepted response for
	// the process generation at most this long ago (0 = 10m).
	AttributionHorizon time.Duration `yaml:"attribution_horizon"`
	// TTLGrace is added to an answer's TTL for the name hint (0 = 300s).
	TTLGrace time.Duration `yaml:"ttl_grace"`
	// MaxTTL clamps answer TTLs (0 = 1h).
	MaxTTL time.Duration `yaml:"max_ttl"`
	// MaxPendingPerProc / MaxHintsPerProc are per-process-generation quotas
	// on outstanding queries (0 = 64) and live name hints (0 = 1024): one
	// flooding process exhausts only its own share (anti-blanking).
	MaxPendingPerProc int `yaml:"max_pending_per_proc"`
	MaxHintsPerProc   int `yaml:"max_hints_per_proc"`
}

// ProcScrapeSensorConfig governs the /proc-scrape detector. The
// kernel hook lives in sensors/ebpf and emits proc_scrape events
// for every openat() against /proc/<pid>/{environ,maps,mem,auxv}.
// This config wires the userspace allowlist that turns the raw
// signal into a cred_proc_scrape verdict.
type ProcScrapeSensorConfig struct {
	// Enabled controls only the userspace enrichment. The eBPF
	// program itself is attached as part of sensors.ebpf when
	// EBPF.Enabled is true; disabling here means events flow
	// without the allowlist verdict (rules that test
	// cred_proc_scrape will simply never match).
	Enabled bool `yaml:"enabled"`
	// AllowlistFile overlays additional comm/image/glob entries
	// onto the baked-in default. Missing file is not an error.
	AllowlistFile string `yaml:"allowlist_file"`
}

// CageConfig holds workload-cage options.
type CageConfig struct {
	// DNSRefresh turns on hostname-aware egress: the hostnames listed in a
	// workload's ACTIVE SIGNED policy (egress_named) are resolved periodically
	// (the retired unsigned NAME.dns.json files have no effect) and the
	// resolved addresses are added to the workload's kernel allow set (the
	// kernel still matches IP:port only). DEFAULT false.
	DNSRefresh bool `yaml:"dns_refresh"`
	// TwinThreshold / TwinWindowSeconds: a workload alerts
	// (workload_cage_twin_refusals) when more than TwinThreshold UDP "twin"
	// connects (refused where the cage allows the same ip:port over TCP, the
	// getaddrinfo sort probe) are refused within one window. 0 = defaults
	// (1000 per 300 s). The refusals are always counted, whatever the value.
	TwinThreshold     int `yaml:"twin_threshold"`
	TwinWindowSeconds int `yaml:"twin_window_seconds"`
}

type EBPFSensorConfig struct {
	Enabled       bool `yaml:"enabled"`
	RingbufSizeMB uint `yaml:"ringbuf_size_mb"`
	// Scope selects what the kernel sensor collects.
	//   "host" (default): every process on the host.
	//   "workloads": ONLY processes inside a registered workload's cage slice
	//     (/etc/xhelix/workloads.d). Everything else is filtered in the
	//     kernel and never reaches the daemon. With no workload registered,
	//     or none running in its slice, nothing is collected.
	Scope string `yaml:"scope"`
	// DeepCapture gates EO.5c deep L7 capture (QUIC long-header peek on
	// udp/443, raw first-payload). DEFAULT false — new hot-path eBPF that
	// must be soak-validated for verifier acceptance + overhead before use.
	DeepCapture bool `yaml:"deep_capture"`
}

type FIMSensorConfig struct {
	Enabled      bool     `yaml:"enabled"`
	WatchPaths   []string `yaml:"watch_paths"`
	WebRoots     []string `yaml:"web_roots"`
	PackageDiff  bool     `yaml:"package_diff"`
	SUIDBaseline bool     `yaml:"suid_baseline"`
}

type DecoysSensorConfig struct {
	Enabled        bool            `yaml:"enabled"`
	HoneyFiles     []HoneyFileSpec `yaml:"honey_files"`
	HoneyServices  []HoneyService  `yaml:"honey_services"`
	HoneyDNS       HoneyDNSConfig  `yaml:"honey_dns"`
	CanaryTokenURL string          `yaml:"canary_token_url"`
}

type HoneyFileSpec struct {
	Path          string   `yaml:"path"`
	Persona       string   `yaml:"persona"`
	AllowlistComm []string `yaml:"allowlist_comm,omitempty"`
}

type HoneyService struct {
	Port    int    `yaml:"port"`
	Persona string `yaml:"persona"`
	Bind    string `yaml:"bind"`
}

type HoneyDNSConfig struct {
	Hostnames []string `yaml:"hostnames"`
	PlantIn   []string `yaml:"plant_in"`
}

type NetIDSConfig struct {
	Enabled    bool              `yaml:"enabled"`
	Interfaces []string          `yaml:"interfaces"`
	DropMode   string            `yaml:"drop_mode"`
	Threat     ThreatIntelConfig `yaml:"threat_intel"`
}

type ThreatIntelConfig struct {
	SpamhausDROP bool       `yaml:"spamhaus_drop"`
	MISP         MISPConfig `yaml:"misp"`
}

type MISPConfig struct {
	URL string `yaml:"url"`
	Key string `yaml:"key"`
}

type IdentityConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MemoryConfig struct {
	Enabled bool `yaml:"enabled"`
}

type LSMAuditConfig struct {
	Enabled bool `yaml:"enabled"`
}

type HeartbeatSensorConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
}

// AlertsConfig configures the alert bus and its sinks.
type AlertsConfig struct {
	Sinks             []SinkConfig    `yaml:"sinks"`
	SeverityThreshold string          `yaml:"severity_threshold"`
	RateLimit         RateLimitConfig `yaml:"rate_limit"`
}

type SinkConfig struct {
	Kind         string        `yaml:"kind"`
	Path         string        `yaml:"path,omitempty"`
	URL          string        `yaml:"url,omitempty"`
	Facility     string        `yaml:"facility,omitempty"`
	TimeoutSec   int           `yaml:"timeout_sec,omitempty"`
	RotateSizeMB uint          `yaml:"rotate_size_mb,omitempty"`
	Keep         uint          `yaml:"keep,omitempty"`
	Timeout      time.Duration `yaml:"-"`
}

type RateLimitConfig struct {
	PerRulePerMinute uint `yaml:"per_rule_per_minute"`
	GlobalPerSecond  uint `yaml:"global_per_second"`
}

type YARAConfig struct {
	Enabled  bool   `yaml:"enabled"`
	RulesDir string `yaml:"rules_dir"`
}

type SBOMConfig struct {
	Enabled      bool   `yaml:"enabled"`
	BaselinePath string `yaml:"baseline_path"`
}

type IntelConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MLConfig struct {
	Enabled   bool    `yaml:"enabled"`
	Window    int     `yaml:"window"`
	Threshold float64 `yaml:"threshold"`
}

type ChainConfig struct {
	Enabled bool              `yaml:"enabled"`
	Dir     string            `yaml:"dir"`
	KeyPath string            `yaml:"key_path"`
	Mirror  ChainMirrorConfig `yaml:"mirror"`
	// MaxBatches caps the number of *.bin batch files kept under Dir.
	// 0 = use default (2000). Negative = unbounded (legacy unsafe;
	// destroyed disk in 2026-05-24 incident — 5571 files / 20GB in 28h).
	MaxBatches int `yaml:"max_batches"`
	// MaxBytes caps the total bytes of *.bin batch files under Dir (oldest
	// pruned first, same as MaxBatches). 0 = use default (1 GiB).
	MaxBytes int64 `yaml:"max_bytes"`
	// AdoptUnanchoredPrefix is DEPRECATED and ignored (the daemon logs a warning
	// if it is set): a standing flag also laundered an attacker's deletion of the
	// prefix and checkpoint.json for as long as it stayed on. Adopt a chain pruned
	// by a build without checkpoints offline, once, with the daemon stopped:
	// `xhelix-verify adopt --chain DIR --key KEYFILE`.
	AdoptUnanchoredPrefix bool `yaml:"adopt_unanchored_prefix"`
	// AnchorEvery writes the head (batch id + hash) to syslog every N batches so
	// deleting the newest batches is detectable offline against an off-host copy
	// of the log (xhelix-verify --expect-head). 0 = default 60; negative = off.
	AnchorEvery int `yaml:"anchor_every"`
}

// ChainMirrorConfig opts into best-effort off-host chain mirroring. A URL
// requires explicit host identity and mutual-TLS client credentials. The
// local chain remains authoritative; pending retries are stored in a bounded
// authenticated outbox under the chain directory and replayed on restart.
type ChainMirrorConfig struct {
	URL              string        `yaml:"url"`
	HostID           string        `yaml:"host_id"`
	ClientCert       string        `yaml:"client_cert"`
	ClientKey        string        `yaml:"client_key"`
	CABundle         string        `yaml:"ca_bundle"`
	Timeout          time.Duration `yaml:"timeout"`
	MaxQueue         int           `yaml:"max_queue"`
	MaxInFlight      int           `yaml:"max_in_flight"`
	MaxOutboxEntries int           `yaml:"max_outbox_entries"`
	MaxOutboxBytes   int           `yaml:"max_outbox_bytes"`
}

// HardeningConfig is the operator surface for the runtime hardening
// substrate (Phase C egressguard + Phase G daemon hardening). All
// fields default to safe values; the daemon ships with everything in
// the most permissive setting and operators promote per-feature.
type HardeningConfig struct {
	// FailClosed aborts daemon startup when a REQUESTED self-seccomp or Landlock
	// filter could not be installed (default false: log and continue unfiltered,
	// the historical behaviour). Mode strings are validated at load either way.
	FailClosed  bool              `yaml:"fail_closed"`
	Egressguard EgressguardConfig `yaml:"egressguard"`
	// EgressRefreshEnforce promotes the live FQDN egress refresher
	// (SP-1b.2b.2) from shadow (log-only) to ENFORCE (writes 51- drop-ins
	// + daemon-reload). Default false. High blast radius — only flip after
	// reviewing each live service's shadow allow-set.
	EgressRefreshEnforce bool `yaml:"egress_refresh_enforce,omitempty"`
	// Seccomp controls the daemon's self-applied seccomp allowlist
	// (Phase G.2). Default mode = "off" (no filter). Operator promotes
	// to "audit" (filter installed, denied syscalls logged to
	// /var/log/audit/audit.log but not blocked) for 24-48h soak,
	// inspects the audit log for any denied syscall, then promotes
	// to "enforce" (denied syscalls return EPERM; daemon will die if
	// any required syscall is denied). High self-DoS risk — do NOT
	// enable enforce without audit-mode soak.
	Seccomp SeccompConfig `yaml:"seccomp"`
	// Landlock controls the daemon's Linux Landlock filesystem ACL
	// (Phase G.3). Default mode = "off"; promote to "dry-run" for
	// preview then "enforce" to actually restrict.
	Landlock LandlockConfig `yaml:"landlock"`
	// BPFLSM controls the Phase I synchronous-deny BPF-LSM program.
	// HARD prerequisite: kernel cmdline must include `bpf` in
	// lsm=...; xhelix probes /sys/kernel/security/lsm at startup
	// and refuses to load if absent. Default mode = "off".
	BPFLSM BPFLSMConfig `yaml:"bpflsm"`
	// MemHardening tunes Go runtime memory ceiling + GC (Phase G.4).
	// hardened_malloc doesn't apply to a CGO_ENABLED=0 binary;
	// this is the equivalent intent through the Go runtime.
	MemHardening MemHardeningConfig `yaml:"mem_hardening"`
}

// MemHardeningConfig — Go-runtime memory caps. See pkg/memhardening.
type MemHardeningConfig struct {
	// MemoryLimitMB: >0 explicit Go soft memory limit; 0 (default) derives
	// ~65% of min(host RAM, tightest cgroup limit), floor 256 MB; <0
	// (e.g. -1) disables the limit. SOFT limit: it makes the GC work harder
	// near the limit and does not prevent an OOM kill if the live heap
	// exceeds the host.
	MemoryLimitMB int64 `yaml:"memory_limit_mb"`
	GCPercent     int   `yaml:"gc_percent"`
}

// FirerateRulePolicy maps directly into firerate.Policy. Window /
// cooldown accept Go duration strings ("60s", "10m", etc.).
type FirerateRulePolicy struct {
	MaxFires int           `yaml:"max_fires"`
	Window   time.Duration `yaml:"window"`
	Cooldown time.Duration `yaml:"cooldown"`
}

// BaselineGateConfig controls the Phase L1 baseline-aware alert gate.
// SuppressKnown wins over DowngradeKnown when both are true.
type BaselineGateConfig struct {
	// EligibleRules explicitly permits baseline noise reduction for these rules.
	// Empty disables suppression/downgrading. Hard invariants always fire.
	EligibleRules []string `yaml:"eligible_rules"`
	// SuppressKnown: drop alerts whose event.tags[baseline_known]=true
	// only for explicitly eligible rules outside the safety floor.
	SuppressKnown bool `yaml:"suppress_known"`
	// DowngradeKnown: emit but tag `baseline_suppressed=downgraded`
	// for visibility. Less aggressive than SuppressKnown.
	DowngradeKnown bool `yaml:"downgrade_known"`
	// AlwaysFire is a list of rule_ids that ignore baseline_known and
	// always alert. Defaults to pkg/baselinegate.DefaultAlwaysFire
	// when empty. Explicit entries extend the immutable default safety floor.
	AlwaysFire []string `yaml:"always_fire"`
}

// ContainmentConfig drives the T11/T12 9-step response ladder.
// Default is observe-only: max_step="alert" + sensible bands.
// Raise max_step (one of: observe, alert, throttle, block_net,
// kill_proc, quarantine_file, quarantine_dir, host_isolate,
// panic_switch) and tune the per-step thresholds to enable
// enforce-tier responses. Evaluator runs every eval_interval.
type ContainmentConfig struct {
	Enabled           bool          `yaml:"enabled"`
	EvalInterval      time.Duration `yaml:"eval_interval"`
	MaxStep           string        `yaml:"max_step"`
	MinAlert          int           `yaml:"min_alert"`
	MinThrottle       int           `yaml:"min_throttle"`
	MinBlockNet       int           `yaml:"min_block_net"`
	MinKillProc       int           `yaml:"min_kill_proc"`
	MinQuarantineFile int           `yaml:"min_quarantine_file"`
	MinQuarantineDir  int           `yaml:"min_quarantine_dir"`
	MinHostIsolate    int           `yaml:"min_host_isolate"`
	MinPanicSwitch    int           `yaml:"min_panic_switch"`
}

// BPFLSMConfig controls the daemon Phase I BPF-LSM program.
type BPFLSMConfig struct {
	// Mode is "off" | "load" | "enforce". Empty = "off".
	// load: program loaded but NOT attached (operator preview)
	// enforce: attached to security_bprm_check; synchronous deny live
	Mode string `yaml:"mode"`
	// DenyPaths is the initial exact-path deny-list seeded into the kernel
	// map on startup. Operator can add/remove at runtime via xhelixctl.
	DenyPaths []string `yaml:"deny_paths"`
	// DenyPrefixes is the initial path-PREFIX deny-list seeded into the LPM
	// trie: any execve under one of these directories is refused (e.g.
	// "/var/www/site/wp-content/uploads/"). One entry covers a whole subtree.
	DenyPrefixes []string `yaml:"deny_prefixes"`
	// DenyIPs is the initial IPv4 egress deny-list: any connect() to one of
	// these addresses is refused in-kernel at the socket_connect LSM hook —
	// inline C2/exfil prevention. Operator can add at runtime.
	DenyIPs []string `yaml:"deny_ips"`
	// ObjectPath is where to find the compiled BPF-LSM object.
	// Default: /usr/lib/xhelix/xhelix-lsm.o
	ObjectPath string `yaml:"object_path"`
}

// SeccompConfig controls the daemon self-seccomp filter (Phase G.2).
type SeccompConfig struct {
	// Mode is "off" | "audit" | "enforce". Empty = "off".
	Mode string `yaml:"mode"`
}

// LandlockConfig controls the daemon filesystem-ACL via Linux Landlock
// (Phase G.3). Default mode = "off" (no restriction). Operator promotes
// to "dry-run" (log what would be allowed; no actual restriction) for
// preview, then "enforce" (irreversible filesystem restriction —
// daemon and all children can only read/write paths in the policy).
// IMPORTANT: enforce mode is irreversible per-process; if the allowlist
// is wrong, the daemon will fail to write its own state.
type LandlockConfig struct {
	// Mode is "off" | "dry-run" | "enforce". Empty = "off".
	Mode string `yaml:"mode"`
	// ExtraReadOnly extends the default read-only allowlist (operator-
	// supplied paths added on top of DefaultPolicy().ReadOnly).
	ExtraReadOnly []string `yaml:"extra_read_only"`
	// ExtraReadWrite extends the default read-write allowlist.
	// Use with care — every entry expands the daemon's write surface.
	ExtraReadWrite []string `yaml:"extra_read_write"`
}

// EgressguardConfig controls the per-event egress decision plane.
//
// Mode rollout discipline (build spec §0 lock):
//
//	observe  — classify only, no logging or kernel push (default)
//	shadow   — log would-be denies; no kernel push; safe for FP soak
//	enforce  — push denies to kernel backend; production gate
//
// Operator promotes observe → shadow → enforce, with a soak between
// each stage. Auto-rollback on FP budget breach is a Phase E.1 feature.
type EgressguardConfig struct {
	// Mode is "observe" | "shadow" | "enforce". Empty = "observe".
	Mode string `yaml:"mode"`
	// DedicatedCgroupRoot is an operator-asserted cgroup-v2 subtree reserved
	// for Xhelix-owned connect hooks. Empty disables scoped BPF enforcement.
	DedicatedCgroupRoot string `yaml:"dedicated_cgroup_root"`
	// ProtectedRoles overrides the default protected-role allowlist
	// (nginx-*, apache-*, mysql-*, sshd-*, etc.). When non-empty,
	// replaces the default. When empty, the default is used.
	ProtectedRoles []string `yaml:"protected_roles"`
}

type PostureConfig struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
}

type SelfProtectConfig struct {
	Enabled   bool `yaml:"enabled"`
	Immutable bool `yaml:"immutable"`
	Watchdog  bool `yaml:"watchdog"`
	Integrity bool `yaml:"integrity"`
}

// ResponseConfig wires the active-response engine.
//
// The engine subscribes to alerts and translates them to per-rule
// actions (quarantine, netban, remediate, webhook). Disabled by
// default — operators must opt in.
type ResponseConfig struct {
	Enabled bool `yaml:"enabled"`
	// SoakDays gates auto-quarantine: a rule must run this many
	// consecutive days without an operator-marked false positive
	// before it can take destructive action. Default 30.
	SoakDays uint `yaml:"soak_days"`
	// MonitorMode, when true, runs the engine observe-only — every
	// per-alert action is masked to ActionLog|ActionWebhook before
	// dispatch. Use this for learning-mode deployments where you
	// want to see what xhelix would have done without it actually
	// SIGSTOPping production processes. Default false (enforce).
	MonitorMode bool `yaml:"monitor_mode"`

	// EnforceRules is an operator-supplied list of rule IDs that
	// bypass MonitorMode and execute their full destructive action
	// mask on fire. The intended use is graduating individual
	// Class-1 hard-invariant rules out of monitor mode after
	// operators have verified the rule has zero FPs on this
	// specific host class.
	//
	// Empty = no rules promoted (every rule still respects
	// MonitorMode). Promotion is a per-rule operator decision
	// done via `xhelixctl rules promote <rule_id>`.
	//
	// Safety: even promoted rules still respect the autobaseline
	// gates (baseline_observing strips destructive actions; only
	// when autobaseline is sealed AND lineage hits baseline_known
	// is the rule's destructive mask stripped). The promotion
	// only bypasses the GLOBAL MonitorMode flag.
	EnforceRules []string `yaml:"enforce_rules"`
}

// NetbanConfig configures the IP banning subsystem.
type NetbanConfig struct {
	Enabled     bool `yaml:"enabled"`
	UseNFTables bool `yaml:"use_nftables"`
}

// RemediateConfig sets up the file-restore subsystem.
type RemediateConfig struct {
	Enabled       bool     `yaml:"enabled"`
	BackupDir     string   `yaml:"backup_dir"`
	QuarantineDir string   `yaml:"quarantine_dir"`
	BackupPaths   []string `yaml:"backup_paths"`
}

// SessionConfig toggles the SSH session tracker.
type SessionConfig struct {
	Enabled             bool `yaml:"enabled"`
	MaxEventsPerSession int  `yaml:"max_events_per_session"`
}

// UIConfig is the web dashboard's protection layer.
type UIConfig struct {
	Enabled bool `yaml:"enabled"`
	// NoAuth disables bearer-token + CSRF checks. IP allowlist still
	// applies. Use ONLY when the network/SSH layer is the boundary.
	NoAuth           bool     `yaml:"no_auth"`
	Bind             string   `yaml:"bind"` // 0.0.0.0:18443
	TLSEnabled       bool     `yaml:"tls_enabled"`
	TLSCert          string   `yaml:"tls_cert"`
	TLSKey           string   `yaml:"tls_key"`
	HTTPRedirect     bool     `yaml:"http_redirect"` // listen on :18080 too
	HTTPRedirectAddr string   `yaml:"http_redirect_addr"`
	AllowIPs         []string `yaml:"allow_ips"`
	TrustedProxies   []string `yaml:"trusted_proxies"`
	AutoDetectSSH    bool     `yaml:"auto_detect_ssh"`
	TokenFile        string   `yaml:"token_file"`
	AuditLog         string   `yaml:"audit_log"`
	RateLimit        int      `yaml:"rate_limit_per_second"`
	TrustForwarded   bool     `yaml:"trust_forwarded_for"`
	// RoleTokens optionally maps a role name ("viewer"|"operator") to a
	// token file, enabling RBAC-on-arm. The primary token_file is always
	// admin. Omitted → single-token (admin-only) behavior, unchanged.
	RoleTokens map[string]string `yaml:"role_tokens"`
}

// WebhookConfig is a single webhook endpoint for response.
type WebhookConfig struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"`
}

// ForensicConfig configures the pre-kill evidence capture.
type ForensicConfig struct {
	Enabled     bool   `yaml:"enabled"`
	EvidenceDir string `yaml:"evidence_dir"`
}

// MemScanConfig toggles in-memory pattern scanning of suspect pids.
type MemScanConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxRegionMB caps a single mapping read. 0 = 64 MB default.
	MaxRegionMB int `yaml:"max_region_mb"`
}

// LockoutConfig toggles account-lockout actions.
type LockoutConfig struct {
	Enabled bool `yaml:"enabled"`
}

// ExecGuardConfig configures the fanotify exec-deny guard.
//
// MountPoints defaults to {"/"}. DenyPaths is the deny-list; when
// empty, execguard.DefaultRules() is used (denies /tmp, /var/tmp,
// /dev/shm, /proc/self/fd/*).
type ExecGuardConfig struct {
	Enabled     bool     `yaml:"enabled"`
	MountPoints []string `yaml:"mount_points"`
	DenyPaths   []string `yaml:"deny_paths"`
}

// HostQuarantineConfig configures the response action that isolates
// the host from the network. AllowIPs is the management allow-list
// — typically the operator's SSH client IP.
type HostQuarantineConfig struct {
	Enabled  bool     `yaml:"enabled"`
	AllowIPs []string `yaml:"allow_ips"`
}

// BeaconConfig tunes the C2 beaconing detector.
type BeaconConfig struct {
	Enabled        bool     `yaml:"enabled"`
	MinSamples     int      `yaml:"min_samples"`
	MaxJitterCV    float64  `yaml:"max_jitter_cv"`
	MinSpanSeconds int      `yaml:"min_span_seconds"`
	AllowList      []string `yaml:"allow_list"`
}

// TamperGuardConfig tunes the sensor self-protection watchdog.
type TamperGuardConfig struct {
	Enabled         bool `yaml:"enabled"`
	IntervalSeconds int  `yaml:"interval_seconds"`
	CheckAuditd     bool `yaml:"check_auditd"`
}

// KIntegrityConfig tunes the kernel-integrity checker.
type KIntegrityConfig struct {
	Enabled         bool `yaml:"enabled"`
	IntervalSeconds int  `yaml:"interval_seconds"`
}

// ThreatFeedConfig tunes the public IP-feed fetcher (Spamhaus etc.)
// — distinct from the existing ThreatIntelConfig which configures the
// internal NetIDS intel manager.
type ThreatFeedConfig struct {
	Enabled      bool               `yaml:"enabled"`
	RefreshHours int                `yaml:"refresh_hours"`
	AllowOffline bool               `yaml:"allow_offline"`
	ExtraSources []ThreatFeedSource `yaml:"extra_sources"`
}

type ThreatFeedSource struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

// BaselineConfig configures per-binary feature aggregation. The
// aggregator records hourly windows of syscall histograms, network
// endpoints, file writes, and child processes per binary. The output
// is written as JSONL (gzip-rotated daily) under StoreDir, and is
// the foundation for any future ML/baseline scoring.
type BaselineConfig struct {
	RequiredIntelligence []RequiredIntelligenceSource `yaml:"required_intelligence"`
	Enabled              bool                         `yaml:"enabled"`
	StoreDir             string                       `yaml:"store_dir"`           // default <state_dir>/baseline
	KeepHours            int                          `yaml:"keep_hours"`          // 0 = 2
	MaxKeysPerWindow     int                          `yaml:"max_keys_per_window"` // 0 = 64
	IgnoreBinaries       []string                     `yaml:"ignore_binaries"`     // skip these comms/images
	RetentionDays        int                          `yaml:"retention_days"`      // 0 = 30; 0 disables prune

	// Phase 2: scoring on top of the baseline.
	Scoring BaselineScoringConfig `yaml:"scoring"`

	// Phase 3: optional fleet hub upload.
	Hub BaselineHubConfig `yaml:"hub"`

	// Phase L1: per-(systemd unit, exe sha256) learning. Effective only
	// when baseline.enabled is true.
	UnitLearning BaselineUnitLearningConfig `yaml:"unit_learning"`
}

// BaselineUnitLearningConfig gates Phase L1 unit learning: a separate,
// lower-assurance admission (kernel cgroup -> systemd .service unit + verified
// exe digest) that does not require signed workload intent. Default ON.
type BaselineUnitLearningConfig struct {
	Enabled       bool   `yaml:"enabled"`        // default true
	StoreDir      string `yaml:"store_dir"`      // default <baseline store_dir>/units
	RetentionDays int    `yaml:"retention_days"` // default 30; minimum 14
	MaxDayBytes   int64  `yaml:"max_day_bytes"`  // default 48 MiB per daily file
	MaxWindows    int    `yaml:"max_windows"`    // default 4096 in-memory windows
	MaxBytes      int64  `yaml:"max_bytes"`      // default 64 MiB accounting budget
}
type RequiredIntelligenceSource struct {
	Name   string        `yaml:"name"`
	MaxAge time.Duration `yaml:"max_age"`
}

// BaselineScoringConfig tunes the set-diff scorer + rate detector.
type BaselineScoringConfig struct {
	Enabled            bool `yaml:"enabled"`
	WarmupHours        int  `yaml:"warmup_hours"`         // 0 = 24
	HysteresisN        int  `yaml:"hysteresis_n"`         // 0 = 2
	MinFeatureClasses  int  `yaml:"min_feature_classes"`  // 0 = 1
	LookbackDays       int  `yaml:"lookback_days"`        // 0 = 7
	RebuildHours       int  `yaml:"rebuild_hours"`        // 0 = 6
	RateAlphaPercent   int  `yaml:"rate_alpha_percent"`   // 0 = 10  (alpha = 0.10)
	RateSigmaThreshold int  `yaml:"rate_sigma_threshold"` // 0 = 5
	RateMinHistory     int  `yaml:"rate_min_history"`     // 0 = 24
	RateMinEvents      int  `yaml:"rate_min_events"`      // 0 = 100
}

// BaselineHubConfig configures the agent's upload to a fleet hub.
// Empty URL = no upload, agent runs standalone.
type BaselineHubConfig struct {
	URL                   string `yaml:"url"`                      // e.g. https://xhub.example.com:18444
	UploadIntervalMin     int    `yaml:"upload_interval_min"`      // 0 = 5
	HostTag               string `yaml:"host_tag"`                 // e.g. "web-prod-01"
	RoleTag               string `yaml:"role_tag"`                 // e.g. "web", "db"
	AuthToken             string `yaml:"auth_token"`               // bearer
	TLSInsecureSkipVerify bool   `yaml:"tls_insecure_skip_verify"` // dev only
	QueueDir              string `yaml:"queue_dir"`                // default <state_dir>/hubqueue
}

// DNSExfilConfig tunes the DNS-tunnel detector.
type DNSExfilConfig struct {
	Enabled             bool    `yaml:"enabled"`
	WindowSeconds       int     `yaml:"window_seconds"`
	MinQueriesPerWindow int     `yaml:"min_queries_per_window"`
	MaxLabelLen         float64 `yaml:"max_label_len"`
	MaxEntropy          float64 `yaml:"max_entropy"`
	MaxTxtFraction      float64 `yaml:"max_txt_fraction"`
}

// Default returns a Config with safe out-of-the-box values.
func Default() Config {
	return Config{
		Preset:   "server",
		Pipeline: PipelineConfig{DedupeConnect: true},
		TelemetryHealth: TelemetryHealthConfig{
			Enabled: true, Interval: 10 * time.Second, MinLost: 1, Cooldown: 5 * time.Minute,
		},
		TelemetryMetrics: TelemetryMetricsConfig{Enabled: false, Listen: "127.0.0.1:9464"},
		EgressLedger: EgressLedgerConfig{
			Enabled:       true,
			RetentionDays: 14,
		},
		SafetyNet: SafetyNetConfig{
			Enabled:          true,
			AlwaysAllow:      []string{"127.0.0.1/32", "::1/128"},
			AttemptHistory:   1000,
			AutoAddSSHSource: true,
		},
		Logging: LoggingConfig{
			Level:       "info",
			Format:      "text",
			Destination: "stdout",
		},
		Agent: AgentConfig{
			PIDFile:           "/run/xhelix/xhelix.pid",
			StateDir:          "/var/lib/xhelix",
			LogDir:            "/var/log/xhelix",
			HeartbeatInterval: time.Second,
		},
		Storage: StorageConfig{
			Hot: HotStorageConfig{
				Path:           "/var/lib/xhelix/hot.db",
				RetentionHours: 24,
				MaxSizeMB:      2048,
			},
			Archive: ArchiveStorageConfig{MaxSizeMB: 1024, RetentionDays: 3, MinFreeMB: 2048},
		},
		Ruleset: RulesetConfig{
			Bundled:        "core",
			CustomDir:      "/etc/xhelix/rules.d",
			ReloadOnChange: true,
		},
		Sensors: SensorsConfig{
			DPI: DPISensorConfig{Enabled: true},
			Heartbeat: HeartbeatSensorConfig{
				Enabled:  true,
				Interval: time.Second,
			},
			ProcScrape: ProcScrapeSensorConfig{
				// Detect-only ships on by default; the rule
				// (ruleset/core/cred_proc_scrape.yaml) is
				// medium-sev with no auto-response.
				Enabled:       true,
				AllowlistFile: "/etc/xhelix/procscrape-allowlist.conf",
			},
			// Phase L2.5 PID-attributed DNS capture: observe-only, bounded,
			// effective only with sensors.ebpf.enabled.
			DNSCapture: DNSCaptureConfig{Enabled: true},
			FileChain:  FileChainConfig{Enabled: true},
		},
		SNICheck: SNICheckConfig{
			Enabled: true,
		},
		Alerts: AlertsConfig{
			Sinks: []SinkConfig{
				{Kind: "stdout"},
			},
			SeverityThreshold: "notice",
			RateLimit: RateLimitConfig{
				PerRulePerMinute: 60,
				GlobalPerSecond:  500,
			},
		},
		Detection: DetectionConfig{AlertMode: "visibility", FleetMinCohort: 5},
		Baseline:  BaselineConfig{UnitLearning: BaselineUnitLearningConfig{Enabled: true}},
		Recorder: RecorderConfig{
			Enabled:           false,
			Path:              "/var/lib/xhelix/recorder.db",
			ExemplarsPerShape: 20,
			RetentionDays:     30,
			IdleFlushSeconds:  60,
		},
		Reputation: ReputationConfig{
			Enabled:         true,
			RefreshInterval: 6 * time.Hour,
			// Tranco top-1M popularity list: dampens single-feed threat-list hits on
			// top-ranked apex domains (docs §8.19). Owner approved enabling it by
			// default on 2026-11-30; confirm Tranco's current terms before shipping
			// outside this deployment. Set rank_list_url: "" to turn it off.
			RankListURL: "https://tranco-list.eu/top-1m.csv.zip",
			RankTopN:    100_000,
			Oracles: ReputationOracleConfig{
				Enabled:          true,
				Quad9:            true,
				Cloudflare:       true,
				CacheTTL:         24 * time.Hour,
				Timeout:          5 * time.Second,
				SelfTestInterval: 24 * time.Hour,
				GlobalQPS:        2,
				PerOracleQPS:     1,
				QueueSize:        1024,
			},
		},
	}
}

// Load reads a YAML config from disk and merges it over the default.
//
// If path is empty or the file is missing, Default() is returned
// without error so the agent can boot in development without a
// config file.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Detection.normalize(); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	cfg = ApplyPreset(cfg)
	if cfg.Chain.Mirror.URL != "" && !cfg.Chain.Enabled {
		return cfg, fmt.Errorf("config: chain.mirror.url requires chain.enabled")
	}
	if err := cfg.validateHardeningModes(); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	if err := cfg.validateNativeRelease(); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	if err := cfg.validateXGenStackIncidentBridge(); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	if err := cfg.validateReputation(); err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

// validateHardeningModes refuses an unknown seccomp/landlock mode: a typo such
// as "enfroce" used to parse as "off" and silently disable the filter.
func (c Config) validateHardeningModes() error {
	if _, err := selfseccomp.ParseModeStrict(c.Hardening.Seccomp.Mode); err != nil {
		return fmt.Errorf("hardening.seccomp.mode: %w", err)
	}
	if _, err := landlock.ParseModeStrict(c.Hardening.Landlock.Mode); err != nil {
		return fmt.Errorf("hardening.landlock.mode: %w", err)
	}
	return nil
}

func (c Config) validateXGenStackIncidentBridge() error {
	b := c.XGenStackIncidents
	if !b.Enabled {
		if b.SocketPath != "" || b.PeerUID != 0 {
			return fmt.Errorf("xgenstack incident bridge fields require enabled=true")
		}
		return nil
	}
	if b.PeerUID == 0 {
		return fmt.Errorf("xgenstack incident bridge requires a dedicated non-root peer_uid")
	}
	if !c.Baseline.Enabled {
		return fmt.Errorf("xgenstack incident bridge requires baseline.enabled for durable incident state")
	}
	if b.SocketPath == "" || len(b.SocketPath) > 4096 || !filepath.IsAbs(b.SocketPath) || filepath.Clean(b.SocketPath) != b.SocketPath || filepath.Dir(b.SocketPath) != "/run/xhelix-runtime" || filepath.Base(b.SocketPath) != "xhelix-xgenstack-incidents.sock" || strings.ContainsAny(b.SocketPath, "\x00\r\n") {
		return fmt.Errorf("xgenstack incident bridge socket_path must be /run/xhelix-runtime/xhelix-xgenstack-incidents.sock")
	}
	return nil
}

// NativeReleaseConfig opts into the independently provisioned native boundary.
// Authority keys and kernel expectations belong to its protected policy, not
// to unreviewed application-supplied configuration.
type NativeReleaseConfig struct {
	Enabled    bool   `yaml:"enabled"`
	PolicyPath string `yaml:"policy_path"`
}

func (c Config) validateNativeRelease() error {
	if !c.NativeRelease.Enabled {
		return nil
	}
	if !c.WorkloadIdentity.Enabled {
		return fmt.Errorf("native_release requires workload_identity.enabled")
	}
	if !c.Baseline.Enabled {
		return fmt.Errorf("native_release requires baseline.enabled for durable detector restrictions")
	}
	p := c.NativeRelease.PolicyPath
	if p == "" || len(p) > 4096 || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("native_release requires an explicit absolute clean policy_path")
	}
	return nil
}

// WorkloadIdentityConfig enables signed intent, separately from approval keys.
type WorkloadIdentityConfig struct {
	Enabled         bool   `yaml:"enabled"`
	TrustPolicyPath string `yaml:"trust_policy_path"`
	StorePath       string `yaml:"store_path"`
}

// RuntimeAdapterConfig exposes a narrow, signed telemetry-only Unix packet endpoint.
type RuntimeAdapterConfig struct {
	Enabled         bool   `yaml:"enabled"`
	SocketPath      string `yaml:"socket_path"`
	TrustPolicyPath string `yaml:"trust_policy_path"`
}

// DefaultFileChainClasses are the droppable locations tracked by default
// (globs of directories). A file that already carries an exec bit when opened
// for write, or gains one by chmod, is tracked anywhere regardless (the
// protected map), so the classes only decide where a NON-executable payload
// (a script run by an interpreter, a data blob a loader execs later) is seen.
//
// Coverage/false-positive trade-off, per entry:
//   - /tmp /var/tmp /dev/shm /run/user/*: the classic world-writable stages.
//   - /var/www /srv: web roots; the main webshell/dropper target. Busy (CMS
//     caches, uploads): the per-writer insert budget and the protected map keep
//     that churn from evicting droppers.
//   - /home/*/Downloads, /root/Downloads, and the dot-dir launch roots
//     ~/.local/bin and ~/.config/autostart: where a user-session download or a
//     persistence stub lands. A blanket /home was removed: it tracked every
//     editor save, browser cache and build tree, evicting real droppers.
//   - REMOVED: /opt, /usr/local, /mnt (package/admin land: an exec-bit file
//     written there is still tracked by the exec-bit rule; a non-executable
//     payload dropped there by an attacker is the accepted blind spot) and
//     blanket /home and /root.
//
// A process writing outside these (e.g. ~/projects/x then `bash x`) is NOT
// seen unless it carries an exec bit; add the path to sensors.filechain.classes.
var DefaultFileChainClasses = []string{
	"/tmp", "/var/tmp", "/dev/shm", "/run/user/*", "/var/www", "/srv",
	"/home/*/Downloads", "/home/*/.local/bin", "/home/*/.config/autostart",
	"/root/Downloads", "/root/.local/bin", "/root/.config/autostart",
}

// MaxFileChainClasses bounds the class pattern list (the kernel class index is
// 4 bits of reporting and 16 patterns).
const MaxFileChainClasses = 16

// FileChainConfig governs the P2b-G file chain (download -> write -> exec): the
// kernel records the writer of files written into droppable locations, and an
// exec / exec-mmap / interpreter-or-copier read of such a file carries the
// writer's identity and causal context as dropped_* tags. Evidence only.
type FileChainConfig struct {
	// Enabled arms the kernel tracker and the userspace engine (default true).
	// The kernel hooks are fentry programs: without kernel BTF they are skipped
	// and filechain.stats says so.
	Enabled bool `yaml:"enabled"`
	// MaxAgeHours bounds how long after a write an exec still counts as
	// "executing a recently written file" (default 24, max 720).
	MaxAgeHours int `yaml:"max_age_hours"`
	// Classes are directory globs whose subtrees are the droppable locations.
	// Unset = DefaultFileChainClasses; an explicit empty list tracks only files
	// that carry/gain an exec bit.
	Classes []string `yaml:"classes"`
	// BenignWriterExes are CANONICAL absolute path globs (a bare name expands
	// over /usr/bin /usr/sbin /bin /sbin /usr/local/{bin,sbin}) of writers whose
	// output is expected to be executed (compilers, package managers, build
	// tools): the exec is tagged dropped_benign_writer and never merged. A writer
	// counts ONLY when its kernel-recorded exec image matches AND the image and
	// every directory above it are root-owned and not group/world writable AND
	// it runs in the daemon's PID namespace; a name, comm, argv[0] or
	// environment never grants it (a lookalike is tagged
	// dropped_benign_claimed_unverified and fully tracked). /tmp /var/tmp
	// /dev/shm /home are refused even if listed. Unset = the built-in list; an
	// explicit empty list disables the allow list.
	BenignWriterExes []string `yaml:"benign_writer_exes"`
	// ReaderExes are canonical interpreter/copier image globs (bare names
	// expand as above) whose plain READ of a written file counts as running or
	// copying it; the kernel only emits read hits for readers whose exe INODE is
	// in this set. Residual: a custom/static reader not listed breaks read-based
	// chains (exec-based chains are unaffected); `cat x | sh` is not trackable.
	// Unset = built-in list.
	ReaderExes []string `yaml:"reader_exes"`
	// MergeOnRead lets a plain read by an interpreter/copier merge the writer's
	// causal set into a reader that has NO root of its own (default false: reads
	// are tags only; an existing session/request/unit root is never rewritten).
	MergeOnRead bool `yaml:"merge_on_read"`
	// MaxHops bounds taint propagation through readers/copiers (default 4).
	MaxHops int `yaml:"max_hops"`
}

// FileChainClassList returns the effective class globs.
func (c FileChainConfig) FileChainClassList() []string {
	if c.Classes == nil {
		return append([]string(nil), DefaultFileChainClasses...)
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range c.Classes {
		if p == "" || p[0] != '/' || seen[p] || len(out) >= MaxFileChainClasses {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// FileChainMaxAge returns the effective entry age bound (default 24h, max 30d).
func (c FileChainConfig) FileChainMaxAge() time.Duration {
	h := c.MaxAgeHours
	if h <= 0 {
		h = 24
	}
	if h > 720 {
		h = 720
	}
	return time.Duration(h) * time.Hour
}
