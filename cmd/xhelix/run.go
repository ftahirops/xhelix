package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/xhelix/xhelix/pkg/activity"
	"github.com/xhelix/xhelix/pkg/alert"
	"github.com/xhelix/xhelix/pkg/alertdedupe"
	"github.com/xhelix/xhelix/pkg/appident"
	"github.com/xhelix/xhelix/pkg/appregistry"
	"github.com/xhelix/xhelix/pkg/assetclass"
	"github.com/xhelix/xhelix/pkg/autobaseline"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/baselinegate"
	"github.com/xhelix/xhelix/pkg/beacon"
	"github.com/xhelix/xhelix/pkg/bpflsm"
	"github.com/xhelix/xhelix/pkg/brandcheck"
	"github.com/xhelix/xhelix/pkg/brp"
	brpphase "github.com/xhelix/xhelix/pkg/brp/phase"
	"github.com/xhelix/xhelix/pkg/brp/writerattr"
	"github.com/xhelix/xhelix/pkg/budget"
	"github.com/xhelix/xhelix/pkg/burstdet"
	"github.com/xhelix/xhelix/pkg/canonical"
	"github.com/xhelix/xhelix/pkg/catalog"
	"github.com/xhelix/xhelix/pkg/causalengine"
	"github.com/xhelix/xhelix/pkg/cdndetect"
	"github.com/xhelix/xhelix/pkg/cgroupclass"
	"github.com/xhelix/xhelix/pkg/chain"
	"github.com/xhelix/xhelix/pkg/chainmirror"
	"github.com/xhelix/xhelix/pkg/coldstore"
	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/configaudit"
	"github.com/xhelix/xhelix/pkg/connstate"
	"github.com/xhelix/xhelix/pkg/containerroot"
	"github.com/xhelix/xhelix/pkg/containment"
	"github.com/xhelix/xhelix/pkg/contractcompiler"
	"github.com/xhelix/xhelix/pkg/contracthealth"
	"github.com/xhelix/xhelix/pkg/correlator"
	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/daemon/forensicingest"
	"github.com/xhelix/xhelix/pkg/daemon/lifecycle"
	"github.com/xhelix/xhelix/pkg/daemon/wire"
	"github.com/xhelix/xhelix/pkg/destclass"
	"github.com/xhelix/xhelix/pkg/diskwarden"
	"github.com/xhelix/xhelix/pkg/dnsexfil"
	"github.com/xhelix/xhelix/pkg/domainrep"
	"github.com/xhelix/xhelix/pkg/edgeobserve"
	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/egressledger"
	"github.com/xhelix/xhelix/pkg/egressmon"
	"github.com/xhelix/xhelix/pkg/egresspolicy"
	"github.com/xhelix/xhelix/pkg/egressrefresh"
	"github.com/xhelix/xhelix/pkg/egressresolve"
	"github.com/xhelix/xhelix/pkg/endpointscore"
	"github.com/xhelix/xhelix/pkg/enforce"
	"github.com/xhelix/xhelix/pkg/execguard"
	"github.com/xhelix/xhelix/pkg/filechain"
	"github.com/xhelix/xhelix/pkg/firerate"
	"github.com/xhelix/xhelix/pkg/fleetrarity"
	"github.com/xhelix/xhelix/pkg/flowstats"
	"github.com/xhelix/xhelix/pkg/forensic"
	"github.com/xhelix/xhelix/pkg/forensicapi"
	"github.com/xhelix/xhelix/pkg/geoip"
	"github.com/xhelix/xhelix/pkg/hopjoin"
	"github.com/xhelix/xhelix/pkg/hotgraph"
	"github.com/xhelix/xhelix/pkg/idlehint"
	"github.com/xhelix/xhelix/pkg/imagecache"
	"github.com/xhelix/xhelix/pkg/incidentgraph"
	"github.com/xhelix/xhelix/pkg/integrity"
	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/kintegrity"
	"github.com/xhelix/xhelix/pkg/landlock"
	"github.com/xhelix/xhelix/pkg/lineage"
	"github.com/xhelix/xhelix/pkg/lineagescore"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/lockout"
	"github.com/xhelix/xhelix/pkg/longwindow"
	"github.com/xhelix/xhelix/pkg/memhardening"
	"github.com/xhelix/xhelix/pkg/memscan"
	"github.com/xhelix/xhelix/pkg/ml"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/netban"
	"github.com/xhelix/xhelix/pkg/pcap"
	"github.com/xhelix/xhelix/pkg/pipeline"
	"github.com/xhelix/xhelix/pkg/pkglifecycle"
	"github.com/xhelix/xhelix/pkg/pkgmgr"
	"github.com/xhelix/xhelix/pkg/posture"
	posturehost "github.com/xhelix/xhelix/pkg/posture/host"
	"github.com/xhelix/xhelix/pkg/proctree"
	"github.com/xhelix/xhelix/pkg/protectedsvc"
	"github.com/xhelix/xhelix/pkg/protectsvcapi"
	"github.com/xhelix/xhelix/pkg/recorder"
	"github.com/xhelix/xhelix/pkg/recordwindow"
	"github.com/xhelix/xhelix/pkg/redzones"
	"github.com/xhelix/xhelix/pkg/remediate"
	"github.com/xhelix/xhelix/pkg/requestscope"
	"github.com/xhelix/xhelix/pkg/response"
	"github.com/xhelix/xhelix/pkg/rulecat"
	"github.com/xhelix/xhelix/pkg/rules"
	"github.com/xhelix/xhelix/pkg/runtimeallow"
	"github.com/xhelix/xhelix/pkg/runtimecontext"
	"github.com/xhelix/xhelix/pkg/safetynet"
	"github.com/xhelix/xhelix/pkg/sbom"
	"github.com/xhelix/xhelix/pkg/secrettaint"
	"github.com/xhelix/xhelix/pkg/selfprotect"
	"github.com/xhelix/xhelix/pkg/selfseccomp"
	"github.com/xhelix/xhelix/pkg/servicerole"
	"github.com/xhelix/xhelix/pkg/session"
	"github.com/xhelix/xhelix/pkg/sessionchain"
	"github.com/xhelix/xhelix/pkg/shmguard"
	"github.com/xhelix/xhelix/pkg/snicheck"
	"github.com/xhelix/xhelix/pkg/source"
	"github.com/xhelix/xhelix/pkg/sshbrute"
	"github.com/xhelix/xhelix/pkg/store"
	storehistory "github.com/xhelix/xhelix/pkg/store/history"
	"github.com/xhelix/xhelix/pkg/suppression"
	"github.com/xhelix/xhelix/pkg/systemdroot"
	"github.com/xhelix/xhelix/pkg/tamperguard"
	"github.com/xhelix/xhelix/pkg/telemetryhealth"
	"github.com/xhelix/xhelix/pkg/threatintel"
	"github.com/xhelix/xhelix/pkg/tlsledger"
	"github.com/xhelix/xhelix/pkg/tracepolicy"
	"github.com/xhelix/xhelix/pkg/trustzone"
	"github.com/xhelix/xhelix/pkg/vendorcatalog"
	"github.com/xhelix/xhelix/pkg/verdictcount"
	"github.com/xhelix/xhelix/pkg/verify"
	"github.com/xhelix/xhelix/pkg/version"
	"github.com/xhelix/xhelix/pkg/vhostcorr"
	"github.com/xhelix/xhelix/pkg/vhostdiscovery"
	"github.com/xhelix/xhelix/pkg/webroot"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"github.com/xhelix/xhelix/pkg/yara"
	"github.com/xhelix/xhelix/sensors"
	"github.com/xhelix/xhelix/sensors/decoy"
	"github.com/xhelix/xhelix/sensors/dnsresolver"
	dpisensor "github.com/xhelix/xhelix/sensors/dpi"
	ebpfsensor "github.com/xhelix/xhelix/sensors/ebpf"
	fimsensor "github.com/xhelix/xhelix/sensors/fim"
	"github.com/xhelix/xhelix/sensors/heartbeat"
	"github.com/xhelix/xhelix/sensors/identity"
	"github.com/xhelix/xhelix/sensors/lsmaudit"
	memdiffsensor "github.com/xhelix/xhelix/sensors/memdiff"
	"github.com/xhelix/xhelix/sensors/memory"
	netidssensor "github.com/xhelix/xhelix/sensors/netids"
	procmemsensor "github.com/xhelix/xhelix/sensors/procmem"
	procscrapesensor "github.com/xhelix/xhelix/sensors/procscrape"
	"github.com/xhelix/xhelix/sensors/runtimeadapter"
	"github.com/xhelix/xhelix/ui/web"
)

func newRunCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Start the xhelix daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDaemon(cmd.Context(), configPath)
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "/etc/xhelix/xhelix.yaml",
		"path to configuration file")
	return cmd
}

// predeclaredAuditKeys are config knobs the daemon knows about up front,
// so the startup audit reports them as "unwitnessed" (a missing consumer)
// rather than "unknown" (a typo'd / orphaned field). Kept as a package var
// so cmd/xhelix's config-audit test can assert the historically-dangerous
// knobs (the ERRORS.md FileSink/hot.db trio) stay covered.
var predeclaredAuditKeys = []string{
	"agent.state_dir", "agent.heartbeat_url", "agent.heartbeat_interval",
	"agent.strict_config_audit",
	"storage.hot.path", "storage.hot.retention_hours", "storage.hot.max_size_mb",
	"storage.warm.enabled", "storage.cold.enabled",
	"ruleset.bundled", "ruleset.custom_dir", "ruleset.reload_on_change",
	"alerts.severity_threshold",
	"response.enabled", "response.soak_days",
	"netban.enabled", "netban.use_nftables",
	"remediate.enabled", "remediate.backup_dir",
	"intel.enabled",
	"chain.enabled", "chain.dir", "chain.key_path", "chain.max_batches",
	"chain.mirror.url", "chain.mirror.host_id", "chain.mirror.client_cert", "chain.mirror.client_key",
	"chain.mirror.ca_bundle", "chain.mirror.timeout", "chain.mirror.max_queue", "chain.mirror.max_in_flight",
	"logging.level", "logging.format",
	// P-RF.9b takeover knobs
	"takeover.active", "takeover.tick_interval", "takeover.min_score",
	"takeover.bastion_available", "takeover.off_host_mirror",
	// P-RF.9d protected-services loader
	"protected_services.enabled", "protected_services.services",
	// P-RF.9e forensic ingest
	"forensic_ingest.enabled", "forensic_ingest.dir",
	"forensic_ingest.scan_interval", "forensic_ingest.poll_interval",
	"xgenstack_incident_bridge.enabled", "xgenstack_incident_bridge.socket_path", "xgenstack_incident_bridge.peer_uid",
}

// strictAuditFails reports whether a strict-mode startup should abort:
// strict enabled AND at least one non-default config knob lacked a
// registered consumer. Extracted as a pure predicate so the policy is
// unit-testable without booting the daemon.
func strictAuditFails(strict bool, findings []configaudit.Finding) bool {
	return strict && len(findings) > 0
}

// eventChannelCap is the consumer channel shared by every sensor.
const eventChannelCap = 16384

func runDaemon(parent context.Context, cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	nativePolicy, err := loadConfiguredNativeRelease(cfg)
	if err != nil {
		return err
	}

	log := newLogger(cfg.Logging)
	var apiSrv *localapi.Server
	var xgenStackIncidentSrv *localapi.Server
	var webServer *web.Server
	var enterpriseSrv *http.Server
	ctx, cancel := signal.NotifyContext(parent,
		syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	background := lifecycle.NewGroup(ctx)
	type serviceStop struct {
		name string
		stop func(context.Context) error
	}
	var serviceStops []serviceStop
	stopBackground := func() {
		cancel()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		if enterpriseSrv != nil {
			if err := enterpriseSrv.Shutdown(stopCtx); err != nil {
				_ = enterpriseSrv.Shutdown(context.Background())
			}
		}
		if webServer != nil {
			if err := webServer.Stop(stopCtx); err != nil {
				_ = webServer.Stop(context.Background())
			}
		}
		if apiSrv != nil {
			if err := apiSrv.Shutdown(stopCtx); err != nil {
				log.Warn("LocalAPI shutdown incomplete", "err", err)
				_ = apiSrv.Shutdown(context.Background())
			}
		}
		if xgenStackIncidentSrv != nil {
			if err := xgenStackIncidentSrv.Shutdown(stopCtx); err != nil {
				log.Warn("XGenStack incident bridge shutdown incomplete", "err", err)
				_ = xgenStackIncidentSrv.Shutdown(context.Background())
			}
		}
		for i := len(serviceStops) - 1; i >= 0; i-- {
			if err := serviceStops[i].stop(stopCtx); err != nil {
				log.Warn("service shutdown incomplete", "service", serviceStops[i].name, "err", err)
				_ = serviceStops[i].stop(context.Background())
			}
		}
		if err := background.Stop(stopCtx); err != nil {
			log.Warn("background cleanup incomplete", "err", err)
			// Do not close stores underneath a worker that exceeded the
			// diagnostic deadline. Dependencies stay live until it exits.
			_ = background.Stop(context.Background())
		}
	}
	defer stopBackground()

	// Optional pprof debug endpoint for live memory/CPU profiling. Off unless
	// XHELIX_PPROF is set (e.g. "127.0.0.1:6060"); bind localhost only. Lets an
	// operator diagnose RSS growth / leaks with `go tool pprof` without a
	// rebuild. net/http/pprof registers its handlers on http.DefaultServeMux.
	if addr := os.Getenv("XHELIX_PPROF"); addr != "" {
		background.Go("pprof", func(ctx context.Context) {
			srv := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second}
			stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
			defer stop()
			log.Warn("pprof debug endpoint enabled (localhost only)", "addr", addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warn("pprof endpoint stopped", "err", err)
			}
		})
	}

	// Config-audit witness — every consumer of a config field calls
	// cfgAudit.Witness() so we can detect declared-but-not-consumed
	// knobs at startup. Fixes the recurring class of bug logged in
	// ERRORS.md (FileSink rotation, hot.db retention, etc.).
	cfgAudit := configaudit.New()
	// Pre-declare known keys so they only show up as "unwitnessed"
	// when no consumer registers, not "unknown". The list is a package
	// var (predeclaredAuditKeys) so the config-audit CI test can assert
	// the historically-dangerous knobs stay covered.
	for _, k := range predeclaredAuditKeys {
		cfgAudit.Declare(k)
	}
	for _, key := range []string{"native_release.enabled", "native_release.policy_path"} {
		cfgAudit.Witness(key, "native-release-bootstrap")
	}
	// Singleton check — refuse to start if another xhelix is already
	// running, identified by the PID file. Added P-PS.25 after the
	// mixed-traffic drill found three daemons racing on hot.db.
	// PID-file write happens here so subsequent xhelix's see us.
	if pidPath := cfg.Agent.PIDFile; pidPath != "" {
		if data, err := os.ReadFile(pidPath); err == nil {
			pidStr := strings.TrimSpace(string(data))
			if pidStr != "" {
				if existing, err := strconv.Atoi(pidStr); err == nil && existing > 0 {
					if commData, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", existing)); err == nil {
						if strings.TrimSpace(string(commData)) == "xhelix" {
							return fmt.Errorf("xhelix already running (pid %d via %s); refuse to start second instance", existing, pidPath)
						}
					}
				}
			}
		}
		if err := os.MkdirAll(filepath.Dir(pidPath), 0o750); err == nil {
			if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
				log.Warn("could not write pidfile", "path", pidPath, "err", err)
			} else {
				defer os.Remove(pidPath)
			}
		}
		cfgAudit.Witness("agent.pid_file", "singleton-check")
	}

	log.Info("xhelix starting",
		"preset", cfg.Preset,
		"config", cfgPath,
		"version", version.Version,
		"commit", version.Commit,
	)

	// Phase G.1 unconditional process hardening — runs even when
	// selfprotect.Enabled=false because the prctls have no
	// operational cost and their absence is a security regression.
	selfprotect.ApplyProcessHardening(log)

	// Phase G.2 self-seccomp filter. Default mode = "off"; operator
	// promotes via hardening.seccomp.mode in xhelix.yaml. Filter is
	// applied AFTER prctl(NO_NEW_PRIVS) above and BEFORE any sensors
	// start — keeps the kernel's seccomp_data.arch check meaningful
	// and avoids racing the eBPF sensor's startup syscalls.
	{
		mode, merr := selfseccomp.ParseModeStrict(cfg.Hardening.Seccomp.Mode)
		if merr != nil {
			return fmt.Errorf("hardening.seccomp.mode: %w", merr) // a typo must not silently disable the filter
		}
		if mode != selfseccomp.ModeOff {
			a := selfseccomp.BaselineAllowList()
			a.Mode = mode
			if err := selfseccomp.Apply(a, log); err != nil {
				if cfg.Hardening.FailClosed {
					return fmt.Errorf("hardening.fail_closed: selfseccomp (%s) did not install: %w", mode.String(), err)
				}
				log.Error("selfseccomp: install failed; continuing without filter",
					"mode", mode.String(), "err", err)
			}
		} else {
			log.Info("selfseccomp: mode=off (default); no filter installed",
				"hint", "set hardening.seccomp.mode: audit in /etc/xhelix/xhelix.yaml to start soak")
		}
	}

	// Phase G.3 Linux Landlock filesystem ACL. Default mode = "off";
	// operator promotes via hardening.landlock.mode in xhelix.yaml.
	// Applied AFTER seccomp (which itself runs after G.1 prctls).
	// Landlock is irreversible per-process in enforce mode — same
	// self-DoS risk as G.2 seccomp enforce. Use dry-run first to
	// preview the allowlist.
	{
		mode, merr := landlock.ParseModeStrict(cfg.Hardening.Landlock.Mode)
		if merr != nil {
			return fmt.Errorf("hardening.landlock.mode: %w", merr)
		}
		if mode != landlock.ModeOff {
			p := landlock.DefaultPolicy()
			p.ReadOnly = append(p.ReadOnly, cfg.Hardening.Landlock.ExtraReadOnly...)
			p.ReadWrite = append(p.ReadWrite, cfg.Hardening.Landlock.ExtraReadWrite...)
			if err := landlock.Apply(p, mode, log); err != nil {
				if cfg.Hardening.FailClosed {
					return fmt.Errorf("hardening.fail_closed: landlock (%s) did not install: %w", mode.String(), err)
				}
				log.Error("landlock: install failed; continuing without restriction",
					"mode", mode.String(), "err", err)
			}
		} else {
			log.Info("landlock: mode=off (default); no filesystem restriction",
				"hint", "set hardening.landlock.mode: dry-run in /etc/xhelix/xhelix.yaml to preview allowlist; then enforce after review")
		}
	}

	// Phase G.5 host posture snapshot. Read-only; logs score + any
	// FAIL rows so operators see the hardening gap on every restart.
	{
		rep := posturehost.Inspect()
		pass, warn, fail, unk := rep.Counts()
		log.Info("host-posture: snapshot",
			"score", rep.Score(),
			"pass", pass, "warn", warn, "fail", fail, "unknown", unk)
		for _, c := range rep.Checks {
			if c.Status == posturehost.StatusFail {
				log.Warn("host-posture: FAIL",
					"check", c.Name, "value", c.Value,
					"expected", c.Expected, "hint", c.Hint)
			}
		}
	}

	// Phase G.4 Go-runtime memory hardening. No-op if config zero-valued.
	memhardening.Apply(memhardening.Config{
		MemoryLimitMB: cfg.Hardening.MemHardening.MemoryLimitMB,
		GCPercent:     cfg.Hardening.MemHardening.GCPercent,
	}, log)

	// Phase I BPF-LSM synchronous deny. Default mode = "off".
	// HARD prerequisite: kernel cmdline `lsm=...,bpf`. Probe() refuses
	// to load if absent and returns an operator-actionable error.
	// Fail-open: on any load/attach error, log + continue without
	// BPF-LSM (daemon doesn't crash).
	var bpflsmLoader *bpflsm.Loader
	var bpflsmLoadError string
	{
		mode := bpflsm.ParseMode(cfg.Hardening.BPFLSM.Mode)
		cfgAudit.Witness("hardening.bpflsm.mode", "bpflsm.Apply")
		cfgAudit.Witness("hardening.bpflsm.object_path", "bpflsm.Apply")
		cfgAudit.Witness("hardening.bpflsm.deny_paths", "bpflsm.seed")
		if mode != bpflsm.ModeOff {
			progPath := cfg.Hardening.BPFLSM.ObjectPath
			if progPath == "" {
				progPath = "/usr/lib/xhelix/xhelix-lsm.o"
			}
			loader, err := bpflsm.Apply(progPath, mode, log)
			if err != nil {
				bpflsmLoadError = err.Error()
				log.Error("bpflsm: install failed; continuing without BPF-LSM",
					"mode", mode.String(), "err", err)
			} else if loader != nil {
				// Seed the deny map with operator-supplied exact paths.
				for _, p := range cfg.Hardening.BPFLSM.DenyPaths {
					if err := loader.DenyPath(p); err != nil {
						log.Warn("bpflsm: seed deny path failed", "path", p, "err", err)
					} else {
						log.Info("bpflsm: deny path seeded", "path", p)
					}
				}
				// Seed the LPM trie with operator-supplied path prefixes
				// (deny a whole directory subtree with one entry).
				for _, p := range cfg.Hardening.BPFLSM.DenyPrefixes {
					if err := loader.DenyPrefix(p); err != nil {
						log.Warn("bpflsm: seed deny prefix failed", "prefix", p, "err", err)
					} else {
						log.Info("bpflsm: deny prefix seeded", "prefix", p)
					}
				}
				// Seed the socket-connect deny map (inline egress prevention).
				for _, ip := range cfg.Hardening.BPFLSM.DenyIPs {
					if err := loader.DenyIP(ip); err != nil {
						log.Warn("bpflsm: seed deny ip failed", "ip", ip, "err", err)
					} else {
						log.Info("bpflsm: deny ip seeded", "ip", ip)
					}
				}
				cfgAudit.Witness("hardening.bpflsm.deny_prefixes", "bpflsm.seed")
				cfgAudit.Witness("hardening.bpflsm.deny_ips", "bpflsm.seed")
				// Keep the loader for the daemon lifetime AND expose its
				// DenyPath to the response engine so runtime verdicts (e.g.
				// the dropper chain) can add offending binaries to the
				// in-kernel deny map — inline prevention, not just detection.
				bpflsmLoader = loader
			}
		} else {
			active, _ := bpflsm.Probe()
			log.Info("bpflsm: mode=off (default); no synchronous deny",
				"kernel_bpf_lsm_active", active,
				"hint", "set hardening.bpflsm.mode: load in /etc/xhelix/xhelix.yaml to preview (requires kernel lsm=...,bpf)")
		}
	}
	// Retain the loader for the whole daemon lifetime. cilium/ebpf sets GC
	// finalizers that close the collection (unloading the LSM program + deny
	// map from the kernel) once it becomes unreachable. In observe mode the
	// response engine's BlockExec closure — the only other reference — is never
	// created, so without this defer the collection was GC'd seconds after load
	// while the daemon still logged "ENFORCE mode active" (verified dead in
	// bpftool on vps-4, 2026-07-02). The defer both pins it and closes it
	// cleanly on shutdown.
	if bpflsmLoader != nil {
		defer func() { stopBackground(); _ = bpflsmLoader.Close() }()
	}

	// Self-protection
	var protector *selfprotect.Protector
	if cfg.SelfProtect.Enabled {
		protector = selfprotect.NewProtector(cfg.Agent.StateDir, log)
		protector.Harden()
		if cfg.SelfProtect.Immutable {
			if err := protector.SetImmutable(); err != nil {
				log.Warn("selfprotect: immutable failed", "err", err)
			}
		}
		if !selfprotect.IsRunningUnderSystemd() {
			log.Warn("selfprotect: not running under systemd; recommend service unit for restart protection")
		}
	}

	// Hot store
	hotPath := cfg.Storage.Hot.Path
	if hotPath == "" {
		hotPath = ":memory:"
	}
	hot, err := store.OpenHot(hotPath)
	if err != nil {
		log.Warn("hot store unavailable; falling back to in-memory", "err", err)
		hot, err = store.OpenHot(":memory:")
		if err != nil {
			return fmt.Errorf("open in-memory store: %w", err)
		}
	}
	defer func() { stopBackground(); _ = hot.Close() }()
	// Enable the async write-behind path so per-event persistence never blocks
	// the pipeline dispatch goroutine on a SQLite stall (which would back-
	// pressure sensors into event drops). Close (deferred above) drains the
	// queue on shutdown.
	hot.StartWriter(context.WithoutCancel(ctx), 0)
	cfgAudit.Witness("storage.hot.path", "OpenHot")

	// Durable acceptance is separate from best-effort fanout sinks.
	var durableAlerts *alert.DurableJournal
	if nativePolicy != nil || cfg.RuntimeAdapter.Enabled && cfg.Baseline.Enabled && cfg.Baseline.Scoring.Enabled {
		durableAlerts, err = alert.OpenDurableJournal(alert.DurableConfig{Path: filepath.Join(cfg.Agent.StateDir, "alerts-durable.sqlite")})
		if err != nil {
			return fmt.Errorf("durable alert journal: %w", err)
		}
		serviceStops = append(serviceStops, serviceStop{"durable-alerts", func(context.Context) error { return durableAlerts.Close() }})
	}
	// Alert sinks
	engineResources := budget.NewInventory(64)
	sinks := buildSinks(cfg.Alerts.Sinks, log)
	// Always-on ring buffer for the TUI Alerts view. Independent of
	// operator-configured sinks; holds last 1024 alerts in memory.
	alertRing, err := alert.NewRingSinkWithInventory(1024, engineResources)
	if err != nil {
		return fmt.Errorf("alert ring inventory initialization: %w", err)
	}
	sinks = append(sinks, alertRing)
	// Soak tracker — single instance shared between the bus sink
	// (advances Track on every alert), the web UI, and the
	// LocalAPI handler that xhelixctl queries. Persisted to disk
	// every minute so per-rule clean-day counters survive restart.
	soakDays := uint(30)
	if cfg.Response.SoakDays > 0 {
		soakDays = cfg.Response.SoakDays
	}
	soak := enforce.NewSoak(soakDays)
	soakPath := filepath.Join(cfg.Agent.StateDir, "soak.json")
	if err := soak.LoadFrom(soakPath); err != nil {
		log.Warn("soak load failed (starting fresh)", "err", err, "path", soakPath)
	}
	ss := newSoakSink(soak, soakPath)
	sinks = append(sinks, ss)
	bus, err := alert.NewBusWithInventory(sinks, 4096, log, engineResources)
	if err != nil {
		return fmt.Errorf("alert bus inventory initialization: %w", err)
	}
	defer bus.Close()

	background.Go("soak-flusher", func(ctx context.Context) { ss.runFlusher(ctx, time.Minute) })

	// Root all daemon-owned state under the configured state dir so a
	// sandbox/validation instance is fully isolated from production.
	if cfg.Agent.StateDir != "" {
		daemonStateDir = cfg.Agent.StateDir
	}
	if cfg.Agent.PIDFile != "" {
		daemonRunDir = filepath.Dir(cfg.Agent.PIDFile)
	}

	// Phase-1 evidence-truth primitives: EAC + lineage + canonical self.
	// Constructed early so they're available to every subsystem.
	coldArchiveLimits.MaxBytes = int64(cfg.Storage.Archive.MaxSizeMB) << 20
	coldArchiveLimits.MinFreeBytes = int64(cfg.Storage.Archive.MinFreeMB) << 20
	coldArchiveLimits.RetentionDays = int(cfg.Storage.Archive.RetentionDays)
	if cfg.Sensors.EBPF.Scope == "workloads" {
		coldArchiveLimits.Owner = coldArchiveOwner // per-workload archive budget share
	}
	cfgAudit.Witness("storage.novelty_filter", "pipeline.StoreFilter")
	cfgAudit.Witness("storage.archive.max_size_mb", "coldstore.New")
	cfgAudit.Witness("storage.archive.retention_days", "coldstore.New")
	cfgAudit.Witness("storage.archive.min_free_mb", "coldstore.New")
	foundation, err := newFoundationContext(ctx, cfg.Agent.StateDir, engineResources)
	if err != nil {
		return fmt.Errorf("foundation: %w", err)
	}
	defer func() {
		stopBackground()
		bus.Close()
		bus.Wait() // routing callbacks still own foundation stores after a timeout
		foundation.Stop()
	}()
	log.Info("foundation primitives started",
		"self_pid", foundation.SelfProcKey.PID,
		"self_start_ticks", foundation.SelfProcKey.StartTicks)

	// Phase C.3: apply operator-configured egressguard mode. Foundation
	// constructed the guard in OBSERVE mode by default; the config can
	// promote to SHADOW or ENFORCE. Re-construction is needed because
	// Mode() is locked at NewGuard time (build-spec discipline — mode
	// changes force operator awareness).
	if foundation.EgressGuard != nil && cfg.Hardening.Egressguard.Mode != "" {
		mode := parseEgressguardMode(cfg.Hardening.Egressguard.Mode)
		if mode != egressguard.ModeObserve {
			backend, name := egressguard.SelectBackendWithDedicatedRoot(mode, cfg.Hardening.Egressguard.DedicatedCgroupRoot)
			profiles := egressguard.NewBRPProfileLookup(foundation.BRPMatcher)
			foundation.EgressGuard = egressguard.NewGuard(backend, profiles, mode)
			log.Info("egressguard mode promoted from config",
				"mode", mode.String(), "backend", name)
			if mode == egressguard.ModeEnforce && name == "observe" {
				log.Warn("egressguard enforcement unavailable",
					"mode", mode.String(), "backend", name,
					"reason", "no scoped enforcement backend is available; nftables host-wide fallback is disabled")
			}
		}
	}
	if foundation.EgressGuard != nil {
		defer func() {
			if err := foundation.EgressGuard.Close(); err != nil {
				log.Warn("close egressguard backend", "err", err)
			}
		}()
		if foundation.EgressGuard.Mode() == egressguard.ModeEnforce && foundation.EgressGuard.BackendName() != "observe" {
			reconciler, ok := foundation.EgressGuard.(interface{ Reconcile() error })
			if !ok {
				return fmt.Errorf("configured enforcing egress backend cannot reconcile persisted kernel custody")
			}
			if err := reconciler.Reconcile(); err != nil {
				return fmt.Errorf("reconcile configured egress enforcement before daemon readiness: %w", err)
			}
			log.Info("configured egress enforcement custody reconciled", "backend", foundation.EgressGuard.BackendName())
		}
	}

	// Bus pump
	// Delivery outlives producer cancellation so accepted alerts can drain.
	// Explicit Shutdown below owns its final lifetime.
	bus.Start(context.WithoutCancel(ctx))

	// Phase H.2.1 — long-window threshold poller wired to the bus.
	// Foundation owns the SQLite store + sweeper; here we start the
	// per-minute evaluator with an Emit closure that publishes
	// model.Alert into the bus so the full alert pipeline (chain
	// log, response engine, sinks) sees threshold breaches.
	if foundation != nil && foundation.LongWindow != nil {
		background.Go("long-window-poller", func(ctx context.Context) {
			p := &longwindow.Poller{
				Store: foundation.LongWindow,
				Rules: LongWindowRules(),
				Tick:  time.Minute,
				Log:   log,
				Emit: func(h longwindow.Hit) {
					bus.Send(model.Alert{
						RuleID: h.Rule.ID,
						Reason: h.Rule.Desc,
						Mode:   model.ModeDetect,
						Event: model.Event{
							Time:     h.At,
							Sensor:   "longwindow",
							Severity: model.SeverityHigh,
							Image:    h.Group,
							Tags: map[string]string{
								"kind":   "long_window_threshold",
								"image":  h.Group,
								"count":  strconv.Itoa(h.Count),
								"window": h.Rule.Window.String(),
							},
						},
					})
				},
			}
			stop := make(chan struct{})
			stopWatch := context.AfterFunc(ctx, func() { close(stop) })
			defer stopWatch()
			p.Run(stop)
		})
	}

	// Enforcement plane
	quarantine := enforce.NewSystemQuarantine()
	// soak constructed earlier alongside the bus sinks.
	_ = soak
	panicSwitch := enforce.NewPanicSwitch("")

	// Session tracker — "who is doing what" timeline.
	var sessionTracker *session.Tracker
	if cfg.Session.Enabled {
		max := cfg.Session.MaxEventsPerSession
		if max == 0 {
			max = 1024
		}
		sessionTracker = session.New(max)
		log.Info("session tracker enabled", "max_events", max)
	}

	// Network ban — XDP drop set + nftables. The XDP map handle is
	// attached after the eBPF backend starts (see below).
	var banner *netban.Banner
	if cfg.Netban.Enabled {
		banner = netban.NewBanner(nil, cfg.Netban.UseNFTables)
		if cfg.Netban.UseNFTables {
			if err := banner.EnsureNFT(ctx); err != nil {
				log.Warn("netban: nft setup failed (continuing without nft)", "err", err)
			}
		}
		log.Info("netban enabled", "nft", cfg.Netban.UseNFTables)
	}

	// SafetyNet — global never-block list + block-with-observe list.
	// Veto bridge into netban happens via SetSafetyNet below. SSH source
	// IP auto-allow-listed for operator safety.
	var sn *safetynet.SafetyNet
	if cfg.SafetyNet.Enabled {
		var snErr error
		sn, snErr = safetynet.New(cfg.SafetyNet.AlwaysAllow, cfg.SafetyNet.BlockObserve, cfg.SafetyNet.AttemptHistory)
		if snErr != nil {
			log.Warn("safety net init", "err", snErr)
			sn = nil
		}
		if sn != nil && cfg.SafetyNet.AutoAddSSHSource {
			if ssh := os.Getenv("SSH_CLIENT"); ssh != "" {
				parts := strings.Fields(ssh)
				if len(parts) > 0 {
					if err := sn.AddAllow(parts[0] + "/32"); err == nil {
						log.Info("safety net auto-added SSH source", "ip", parts[0])
					}
				}
			}
		}
		if sn != nil {
			nft := safetynet.NewNFTables()
			if err := nft.EnsureChain(ctx); err != nil {
				log.Warn("safety net nftables ensure", "err", err)
			} else {
				for _, c := range cfg.SafetyNet.BlockObserve {
					_ = nft.AddCIDR(ctx, c)
				}
				stopReader := safetynet.StartLogReader(ctx, sn, log)
				_ = stopReader
			}
			log.Info("safety net enabled",
				"allow_count", len(sn.AllowList()),
				"block_count", len(sn.BlockList()))
			if banner != nil {
				banner.SetSafetyNet(sn)
			}
		}
	}

	// File remediator — restore tampered files from a backup vault.
	var remediator *remediate.Remediator
	if cfg.Remediate.Enabled {
		bdir := cfg.Remediate.BackupDir
		if bdir == "" {
			bdir = filepath.Join(cfg.Agent.StateDir, "remediate", "backup")
		}
		qdir := cfg.Remediate.QuarantineDir
		if qdir == "" {
			qdir = filepath.Join(cfg.Agent.StateDir, "remediate", "quarantine")
		}
		var rerr error
		remediator, rerr = remediate.New(bdir, qdir)
		if rerr != nil {
			log.Warn("remediator init failed", "err", rerr)
			remediator = nil
		} else {
			for _, p := range cfg.Remediate.BackupPaths {
				if err := remediator.Backup(p); err != nil {
					log.Warn("remediator backup failed", "path", p, "err", err)
				} else {
					log.Info("remediator backup ok", "path", p)
				}
			}
		}
	}

	// Webhook for the response engine.
	var webhookSink *alert.WebhookSink
	if cfg.Webhook.Enabled && cfg.Webhook.URL != "" {
		webhookSink = alert.NewWebhookSink(cfg.Webhook.URL, hostnameOrEmpty())
		log.Info("webhook enabled", "url", cfg.Webhook.URL)
	}

	// Forensic snapshotter — captures /proc/<pid>/* before kill so the
	// IR team has evidence after the offending process is gone.
	var snapshotter *forensic.Snapshotter
	if cfg.ForensicIngest.Enabled {
		dir := cfg.Forensic.EvidenceDir
		if dir == "" {
			dir = filepath.Join(cfg.Agent.StateDir, "evidence")
		}
		s, ferr := forensic.New(dir)
		if ferr != nil {
			log.Warn("forensic snapshotter init failed", "err", ferr)
		} else {
			snapshotter = s
			log.Info("forensic snapshotter enabled", "dir", dir)
		}
	}

	// Memscan patterns — used by ActionMemScan to look for shellcode
	// signatures in suspect process memory before kill.
	var memPatterns []memscan.Pattern
	if cfg.MemScan.Enabled {
		memPatterns = memscan.DefaultPatterns()
		log.Info("memscan enabled", "patterns", len(memPatterns))
	}

	// Account lockout function — disables a local user when an alert
	// names them in tags.user/username.
	var lockUserFn response.LockUserFn
	if cfg.Lockout.Enabled {
		lockUserFn = func(user string) error {
			r := lockout.Lockout(user)
			if len(r.Errors) > 0 {
				return fmt.Errorf("lockout partial: %v", r.Errors)
			}
			return nil
		}
		log.Info("account lockout enabled")
	}

	// Active response engine — turns alerts into actions.
	var respEngine *response.Engine
	if cfg.Response.Enabled {
		respEngine = response.New(response.Config{
			BaselineEligibleRules: cfg.BaselineGate.EligibleRules,
			NetBanner:             bannerOrNil(banner),
			HostBanner:            hostBannerOrNil(banner),
			HostAllowIPs:          cfg.HostQuarantine.AllowIPs,
			Remediator:            remediatorOrNil(remediator),
			Snapshotter:           snapshotterOrNil(snapshotter),
			MemPatterns:           memPatterns,
			LockUser:              lockUserFn,
			// Inline in-kernel prevention: when BPF-LSM is loaded, verdicts
			// carrying ActionBlockExec add the offending binary path to the
			// deny map. nil when BPF-LSM is off → ActionBlockExec no-ops.
			BlockExec: func() response.BlockExecFn {
				if bpflsmLoader == nil {
					return nil
				}
				return bpflsmLoader.DenyPath
			}(),
			// Inline egress prevention: outbound_to_known_bad (threat-intel
			// match) adds the dest IP to the socket-connect deny map.
			BlockConnect: func() response.BlockConnectFn {
				if bpflsmLoader == nil {
					return nil
				}
				return bpflsmLoader.DenyIP
			}(),
			Quarantine:  quarantine,
			PanicSwitch: panicSwitch,
			Webhook: func(c context.Context, a model.Alert) error {
				if webhookSink == nil {
					return nil
				}
				return webhookSink.Send(c, a)
			},
			Logger:       log,
			MonitorMode:  cfg.Response.MonitorMode,
			EnforceRules: cfg.Response.EnforceRules,
		})
		_ = respEngine.Start(ctx)
		serviceStops = append(serviceStops, serviceStop{"response", respEngine.Stop})
		log.Info("response engine enabled",
			"monitor_mode", cfg.Response.MonitorMode)
	}

	// P-RF.9b daemon wiring: planner pipeline runs in shadow mode
	// alongside the legacy response engine. The planner observes
	// every alert as a takeover.Signal, computes ActionPlans, and
	// (in shadow mode) logs what the Executor would have done. The
	// legacy respEngine remains authoritative for actions. Operator
	// flips to active mode via takeover.active=true once they're
	// satisfied that the plans match policy on their own traffic.
	var plannerWiring *wire.PlannerWiring
	if respEngine != nil {
		plannerWiring = wire.New(wire.Config{
			Log:                    log,
			Active:                 cfg.Takeover.Active,
			TickInterval:           cfg.Takeover.TickInterval,
			MinScoreToPlan:         cfg.Takeover.MinScore,
			BastionAvailable:       cfg.Takeover.BastionAvailable,
			OffHostMirrorAvailable: cfg.Takeover.OffHostMirror,
		}, respEngine)
		background.Go("takeover-planner", plannerWiring.Tick)
		cfgAudit.Witness("takeover.active", "PlannerWiring")
		cfgAudit.Witness("takeover.tick_interval", "PlannerWiring")
		cfgAudit.Witness("takeover.min_score", "PlannerWiring")
		cfgAudit.Witness("takeover.bastion_available", "PlannerWiring")
		cfgAudit.Witness("takeover.off_host_mirror", "PlannerWiring")
		log.Info("planner wiring enabled",
			"active", cfg.Takeover.Active,
			"tick", cfg.Takeover.TickInterval)
	}

	// Exec-deny guard — fanotify FAN_OPEN_EXEC_PERM to prevent execve
	// of deny-listed binaries before they ever run. Independent of the
	// alert pipeline; runs continuously.
	//
	// Integrity verifier vars declared at this scope so the LocalAPI
	// handlers registered later in runDaemon can capture them.
	var integrityVerifier *integrity.Verifier
	var integrityBaseline *integrity.Baseline
	var execGuard *execguard.Guard
	if cfg.ExecGuard.Enabled {
		execGuard = execguard.New(func(path string, pid int, d execguard.Decision, reason string) {
			if d == execguard.Deny {
				log.Warn("execguard: DENIED", "path", path, "pid", pid, "reason", reason)
				// Record into the per-app deny ledger (P4). Resolve the
				// blocked PID's cgroup → declared app so the health view
				// can attribute the block. Unattributed denies land in
				// the "_unknown" bucket.
				if foundation.DenyLedger != nil {
					cgroup := readProcCgroup(int32(pid))
					app := ""
					if foundation.AppRegistry != nil && cgroup != "" {
						app = foundation.AppRegistry.AppForCgroup(cgroup)
					}
					foundation.DenyLedger.Record(app, path, execDenyRuleID(reason), cgroup, reason, time.Now())
					// Feed the deny-storm breaker for compiled-policy denies
					// only (a locked app's contract being too tight). Red-zone
					// floor denies are the floor doing its job and are excluded.
					if foundation.Breaker != nil && app != "" &&
						strings.HasPrefix(reason, "compiled-policy:") {
						foundation.Breaker.RecordDeny(app, time.Now())
					}
				}
			}
		})
		rules := buildExecGuardRules(cfg.ExecGuard.DenyPaths)
		if len(rules) == 0 {
			// No operator override — use defaults (tmp-dir blocks) plus
			// the unconditional web-worker red zone exec denials.
			rules = append(execguard.DefaultRules(), redzones.Default().WebWorkerExecRules()...)
		}
		execGuard.SetRules(rules)
		// Wire maintenance chain bypass: before a red-zone deny is sent
		// to the kernel, check whether a signed grant covers this exec.
		if foundation.MaintenanceChains != nil {
			mc := foundation.MaintenanceChains
			execGuard.SetAllowOverride(func(binaryPath string, pid int32) bool {
				cgroup := readProcCgroup(pid)
				if cgroup == "" {
					return false
				}
				return mc.CoversExec(cgroup, binaryPath)
			})
		}
		// Wire the exec PolicyHook (tighten-only — never weakens the global
		// red-zone floor above; maintenance grants still lift it):
		//   1. compiled per-app exec-allowlist (P5a) — for apps in
		//      locked/sealed mode, denies exec of any binary not in the
		//      app's declared set, scoped to its cgroup.
		//   2. service-role floor (SP-1a.1) — scoped red-zone exec deny for
		//      protected daemons (mysql/postgres/redis/nginx/apache),
		//      applied to the service's own cgroup independent of any app
		//      declaration.
		var cm *contractcompiler.Manager
		if foundation != nil {
			cm = foundation.Compiler
		}
		execGuard.SetPolicyHook(func(binaryPath string, pid int32) (bool, string) {
			cgroup := readProcCgroup(pid)
			if cgroup == "" {
				if cm != nil && cm.HasEnforcingContracts() {
					return true, "compiled-policy: process cgroup identity unavailable"
				}
				return false, ""
			}
			if cm != nil {
				if d, reason := cm.ExecDecisionFor(binaryPath, cgroup); d == contractcompiler.DecisionDeny {
					return true, reason
				}
			}
			return servicerole.DenyExec(cgroup, binaryPath)
		})
		mounts := cfg.ExecGuard.MountPoints
		if len(mounts) == 0 {
			mounts = []string{"/"}
		}
		if err := execGuard.Start(ctx, mounts); err != nil {
			log.Warn("execguard start failed (continuing without exec-deny)", "err", err)
			execGuard = nil
		} else {
			log.Info("execguard enabled", "rules", len(rules), "mounts", mounts)
			serviceStops = append(serviceStops, serviceStop{"exec-guard", func(context.Context) error { return execGuard.Stop() }})
		}
	}

	// B1+B2+B3 — integrity baseline + verifier. Independent of
	// execguard: the baseline + Verifier exists whenever
	// cfg.Integrity.Enabled, even with execguard off. The execve
	// hook (B3) only activates when execguard is ALSO on.
	if cfg.Integrity.Enabled {
		dbPath := cfg.Integrity.BaselineDB
		if dbPath == "" {
			dbPath = filepath.Join(cfg.Agent.StateDir, "integrity-baseline.db")
		}
		b, err := integrity.Open(dbPath)
		if err != nil {
			log.Warn("integrity baseline open failed (B3 disabled)", "err", err)
		} else {
			integrityBaseline = b
			defer func() { stopBackground(); _ = b.Close() }()
			tester := integrity.NewTester()
			v := integrity.NewVerifier(b, tester, log)
			if !cfg.Integrity.AcceptTOFU {
				v.AcceptTOFU = false
			}
			integrityVerifier = v
			mode := execguard.IntegrityDetect
			switch cfg.Integrity.Mode {
			case "enforce":
				mode = execguard.IntegrityEnforce
			case "off":
				mode = execguard.IntegrityOff
			}
			if execGuard != nil {
				execGuard.SetIntegrity(v, mode)
			}
			cfgAudit.Witness("integrity.enabled", "IntegrityVerifier")
			cfgAudit.Witness("integrity.mode", "IntegrityVerifier")
			cfgAudit.Witness("integrity.baseline_db", "IntegrityVerifier")
			cfgAudit.Witness("integrity.accept_tofu", "IntegrityVerifier")
			log.Info("integrity verifier enabled (B1+B2+B3 substrate)",
				"mode", cfg.Integrity.Mode, "db", dbPath,
				"accept_tofu", v.AcceptTOFU,
				"execguard_hook", execGuard != nil)
			// Background: if baseline is empty, kick a build.
			background.Go("integrity-baseline", func(ctx context.Context) {
				n, _ := b.Count()
				if n > 0 {
					log.Info("integrity baseline non-empty, skipping initial walk", "rows", n)
					return
				}
				log.Info("integrity baseline empty — walking critical paths in background")
				pr, err := integrity.Build(ctx, b, integrity.WalkOptions{
					Paths: cfg.Integrity.Paths, Log: log,
				})
				if err != nil {
					log.Warn("integrity baseline build returned error", "err", err)
				}
				log.Info("integrity baseline build done",
					"files_hashed", pr.FilesHashed, "skipped", pr.FilesSkipped,
					"bytes_mb", pr.BytesHashed/(1024*1024))
			})
		}
	}
	_ = integrityVerifier
	_ = integrityBaseline

	// v0.0.9: elite-tier detectors. Each is a standalone goroutine
	// that emits synthetic Alerts back through `emit` when its model
	// trips. We declare the detector handles here so the closure
	// below sees them; we wire emit-back via a small helper after
	// emit is defined.
	var beaconDet *beacon.Detector
	if cfg.Beacon.Enabled {
		bcfg := beacon.Config{
			MinSamples:  cfg.Beacon.MinSamples,
			MaxJitterCV: cfg.Beacon.MaxJitterCV,
		}
		if cfg.Beacon.MinSpanSeconds > 0 {
			bcfg.MinSpan = time.Duration(cfg.Beacon.MinSpanSeconds) * time.Second
		}
		if len(cfg.Beacon.AllowList) > 0 {
			bcfg.AllowList = map[string]bool{}
			for _, ip := range cfg.Beacon.AllowList {
				bcfg.AllowList[ip] = true
			}
		}
		beaconDet, err = beacon.NewWithInventory(bcfg, foundation.EngineResources)
		if err != nil {
			return fmt.Errorf("beacon detector inventory initialization: %w", err)
		}
		log.Info("beacon detector enabled")
	}
	var dnsexfilDet *dnsexfil.Detector
	if cfg.DNSExfil.Enabled {
		dcfg := dnsexfil.Config{
			MinQueriesPerWindow: cfg.DNSExfil.MinQueriesPerWindow,
			MaxLabelLen:         cfg.DNSExfil.MaxLabelLen,
			MaxEntropy:          cfg.DNSExfil.MaxEntropy,
			MaxTxtFraction:      cfg.DNSExfil.MaxTxtFraction,
		}
		if cfg.DNSExfil.WindowSeconds > 0 {
			dcfg.Window = time.Duration(cfg.DNSExfil.WindowSeconds) * time.Second
		}
		dnsexfilDet, err = dnsexfil.NewWithInventory(dcfg, foundation.EngineResources)
		if err != nil {
			return fmt.Errorf("DNS exfil detector inventory initialization: %w", err)
		}
		log.Info("dns-exfil detector enabled")
	}

	// Per-binary baseline aggregator + JSONL store. Phase 1: just
	// record. Phase 2 will add scoring; phase 3 will ship aggregates
	// to a fleet hub for cross-host learning.
	for _, key := range []string{"workload_identity.enabled", "workload_identity.trust_policy_path", "workload_identity.store_path"} {
		cfgAudit.Witness(key, "workload-identity")
	}
	workloadRegistry, identityErr := initWorkloadRegistry(cfg)
	if identityErr != nil {
		return fmt.Errorf("workload identity initialization: %w", identityErr)
	}
	if workloadRegistry != nil {
		defer func() { stopBackground(); _ = workloadRegistry.Close() }()
	}

	var baselineAgg *baseline.Aggregator
	var baselineStore *baseline.Store
	var unitLearner *unitLearning // Phase L1; nil when disabled
	unitLearningDisabled := "baseline.enabled is false"
	for _, k := range unitLearningAuditKeys {
		cfgAudit.Witness(k, "unit-learning")
	}
	var baselineScorer *baseline.Scorer
	var learningControl *baseline.Scorer
	var nativeRelease *nativeReleaseRuntime
	var nativeAuthority atomic.Pointer[nativecontrol.Store]
	freezeLearning := func(ev model.Event) (string, error) {
		return restrictRuntimeAndNative(learningControl, nativeAuthority.Load(), ev)
	}
	cfgAudit.Witness("baseline.required_intelligence", "baseline-intelligence")
	intelligenceGate, err := newBaselineIntelligenceGate(cfg.Baseline.RequiredIntelligence)
	if err != nil {
		return fmt.Errorf("baseline intelligence policy: %w", err)
	}
	learningGate := func(ev model.Event) error {
		if err := model.AssessAttribution(ev).CheckLearning(); err != nil {
			return err
		}
		if _, err := intelligenceGate.ForEvent(ev); err != nil {
			return err
		}
		if learningControl == nil {
			if ev.Execution != nil && ev.Execution.Authenticated {
				return fmt.Errorf("runtime learning requires persistent incident admission")
			}
			return nil
		}
		return learningControl.EventLearningAllowed(ev)
	}
	log.Info("behavior learning requires authenticated workload attribution", "identity_enabled", cfg.WorkloadIdentity.Enabled)
	var baselineRate *baseline.RateDetector
	var databaseVolume *baseline.DatabaseVolumeDetector
	var baselineUploader *baseline.Uploader
	// emit is the unified alert publisher. Declared as a var here so
	// goroutines created before its definition (e.g. the baseline
	// scoring loop, which is started during baseline init) capture
	// the variable; the closure assignment happens later in runDaemon
	// once netban / response / threat-intel are wired.
	var emit func(model.Alert)

	// Phase H.3 per-rule fire-rate cap. Wrapped into the emit closure
	// below. DefaultPolicy (30/min) applies to any rule without a
	// custom budget. Suppression count is exposed via
	// `xhelixctl firerate stats`.
	// Built-in baseline policy + operator overrides from cfg.Firerate.
	firerateMap := map[string]firerate.Policy{
		// Long-window threshold rules already self-suppress via their
		// own cooldown; cap further at 6/hour to keep the chain log
		// readable if the cooldown is short.
		"h2.slow_egress_fanout_24h": {MaxFires: 6, Window: time.Hour, Cooldown: 10 * time.Minute},
	}
	for ruleID, pol := range cfg.Firerate {
		firerateMap[ruleID] = firerate.Policy{
			MaxFires: pol.MaxFires,
			Window:   pol.Window,
			Cooldown: pol.Cooldown,
		}
	}
	fireLimiter := firerate.NewLimiter(firerateMap)
	if len(cfg.Firerate) > 0 {
		log.Info("firerate operator overrides loaded", "count", len(cfg.Firerate))
	}
	_ = fireLimiter // stats surface (xhelixctl firerate) lands in H.3.1

	// Phase L1 — baseline-aware alert gate. Consults the
	// `baseline_known` tag stamped by pipeline.Handle to suppress
	// or downgrade alerts the autobaseline has already accepted as
	// normal for this host. Rules on AlwaysFire bypass.
	bgatePolicy := baselinegate.Policy{
		SuppressKnown:  cfg.BaselineGate.SuppressKnown,
		DowngradeKnown: cfg.BaselineGate.DowngradeKnown,
	}
	bgatePolicy.EligibleRules = map[string]struct{}{}
	for _, rule := range cfg.BaselineGate.EligibleRules {
		bgatePolicy.EligibleRules[rule] = struct{}{}
	}
	if len(cfg.BaselineGate.AlwaysFire) > 0 {
		bgatePolicy.AlwaysFire = map[string]struct{}{}
		for _, r := range cfg.BaselineGate.AlwaysFire {
			bgatePolicy.AlwaysFire[r] = struct{}{}
		}
	}
	bgate := baselinegate.New(bgatePolicy)
	log.Info("baseline gate ready",
		"suppress_known", cfg.BaselineGate.SuppressKnown,
		"downgrade_known", cfg.BaselineGate.DowngradeKnown,
		"always_fire_size", func() int {
			if len(cfg.BaselineGate.AlwaysFire) > 0 {
				return len(cfg.BaselineGate.AlwaysFire)
			}
			return len(baselinegate.DefaultAlwaysFire())
		}())
	// Declared early so emit's closure (assigned later) can capture
	// them; their actual instances are created further down.
	var dedupe *alertdedupe.Engine
	var liveHub *liveHubT
	// Tally verdict-engine outcomes by tier; the verdict router (installed
	// below) records each, and the hub uploader drains it per upload into
	// Upload.VerdictSummary so the hub trust ranker can gate critical hosts.
	// Declared here so both the uploader (inside cfg.Baseline.Enabled) and
	// the router (further down) share the one counter.
	verdictCounter := verdictcount.New()
	if cfg.Baseline.Enabled {
		unitLearningDisabled = "baseline store unavailable"
		ignore := map[string]bool{}
		for _, b := range cfg.Baseline.IgnoreBinaries {
			ignore[b] = true
		}
		// Always ignore xhelix's own activity to keep baselines clean.
		ignore["/usr/local/bin/xhelix"] = true
		ignore["xhelix"] = true
		// Heartbeat is dense noise and carries no real signal — at
		// 1 Hz × 24h × 30 days that's millions of empty windows. It
		// can be re-enabled by an operator who explicitly wants
		// "agent uptime as a feature".
		ignore["heartbeat"] = true
		baselineAgg = baseline.NewAggregator(baseline.Config{
			RequireAuthenticatedAttribution: true,
			RequiredEvidencePolicy:          intelligenceGate.PolicyHash(),
			Evidence:                        intelligenceGate.ForEvent,
			LearningGate: func(ev model.Event) error {
				if learningControl == nil {
					return fmt.Errorf("incident admission unavailable without persistent behavior control")
				}
				return learningGate(ev)
			},
			KeepHours:        cfg.Baseline.KeepHours,
			MaxKeysPerWindow: cfg.Baseline.MaxKeysPerWindow,
			IgnoreBinaries:   ignore,
		})
		storeDir := cfg.Baseline.StoreDir
		if storeDir == "" {
			storeDir = filepath.Join(cfg.Agent.StateDir, "baseline")
		}
		s, err := baseline.NewStore(storeDir, log)
		if err != nil {
			log.Warn("baseline store init failed (running without persistence)", "err", err)
		} else {
			baselineStore = s
			baselineStore.Start(ctx)
			serviceStops = append(serviceStops, serviceStop{"baseline-store", func(context.Context) error { baselineStore.Stop(); return nil }})
			log.Info("baseline aggregator enabled", "store_dir", storeDir,
				"keep_hours", cfg.Baseline.KeepHours)

			// Phase 2: scoring on top of the baseline. Optional —
			// without it the aggregator still records windows for
			// future training, but no real-time alerts fire.
			var negativeAdmission func(baseline.AdmissionIndicators) error
			var negativeRevision func() (uint64, error)
			if cfg.Intel.Enabled {
				negativeAdmission, negativeRevision = intelligenceGate.NegativeAdmission, intelligenceGate.NegativeRevision
			}
			workflowCatalogKeys := loadBRPTrustRoot("/etc/xhelix/behavior/catalog-keys.d")
			workflowCatalog, workflowCatalogErr := loadWorkflowCatalog("/etc/xhelix/behavior/workflow-catalog.json", workflowCatalogKeys, behaviorApprovalTarget())
			workflowCatalogError := ""
			if workflowCatalogErr != nil {
				workflowCatalogError = workflowCatalogErr.Error()
				log.Warn("required workflow catalog unavailable; behavior promotion will be blocked", "err", workflowCatalogErr)
			}
			learningControl = baseline.NewScorer(baseline.ScorerConfig{
				Inventory:         foundation.EngineResources,
				NegativeAdmission: negativeAdmission,
				NegativeRevision:  negativeRevision,
				ExternalHealth: func() error {
					if foundation.EngineResources == nil {
						return fmt.Errorf("shared resource inventory unavailable")
					}
					if foundation.EngineResources.Healthy() {
						return nil
					}
					health := foundation.EngineResources.Health()
					return fmt.Errorf("shared resource inventory degraded: rejected=%d accounting_faults=%d", health.Rejected, health.AccountingFault)
				},
				EvidenceStamp:                intelligenceGate.Stamp,
				RequiredEvidencePolicy:       intelligenceGate.PolicyHash(),
				RequireAuthenticatedIdentity: true,
				BaselineDir:                  storeDir,
				RequireSignedApprovals:       true,
				RequireRemoteApprovalAnchor:  true,
				ApprovalTarget:               behaviorApprovalTarget(),
				ApprovalKeys:                 loadBRPTrustRoot("/etc/xhelix/behavior/trusted-keys.d"),
				WorkflowCatalog:              workflowCatalog,
				WorkflowCatalogKeys:          workflowCatalogKeys,
				RequireWorkflowCatalog:       true,
				WorkflowCatalogError:         workflowCatalogError,
				LookbackDays:                 cfg.Baseline.Scoring.LookbackDays,
				WarmupHours:                  cfg.Baseline.Scoring.WarmupHours,
				HysteresisN:                  cfg.Baseline.Scoring.HysteresisN,
				MinFeatureClasses:            cfg.Baseline.Scoring.MinFeatureClasses,
				IgnoreBinaries:               ignore,
			})
			unitLearningDisabled = "baseline.unit_learning.enabled is false"
			if ul, err := newUnitLearning(cfg.Baseline.UnitLearning, storeDir, ignore, intelligenceGate, learningControl, log); err != nil {
				unitLearningDisabled = err.Error()
				log.Warn("unit learning disabled", "err", err)
			} else if ul != nil {
				unitLearner = ul
				unitLearner.store.Start(ctx)
				log.Info("unit learning enabled (lower-assurance: kernel cgroup unit + verified exe sha256)", "store_dir", ul.dir, "retention_days", ul.retention)
			}
			if cfg.Baseline.Scoring.Enabled {
				baselineScorer = learningControl
				if cfg.Intel.Enabled {
					log.Info("baseline history load deferred until negative intelligence is initialized")
				} else if n, err := baselineScorer.LoadBaseline(time.Now().UTC()); err != nil {
					log.Warn("baseline scorer initial load failed", "err", err)
				} else {
					log.Info("baseline scorer enabled", "binaries_learned", n)
				}
				alpha := float64(cfg.Baseline.Scoring.RateAlphaPercent) / 100.0
				if alpha == 0 {
					alpha = 0.1
				}
				baselineRate, err = baseline.OpenRateDetector(baseline.RateConfig{
					Inventory:         foundation.EngineResources,
					Alpha:             alpha,
					SigmaThreshold:    float64(cfg.Baseline.Scoring.RateSigmaThreshold),
					MinHistory:        cfg.Baseline.Scoring.RateMinHistory,
					MinAbsoluteEvents: uint64(cfg.Baseline.Scoring.RateMinEvents),
					Path:              filepath.Join(storeDir, "rate-detector.json"),
				})
				if err != nil {
					return fmt.Errorf("rate detector checkpoint initialization: %w", err)
				}
				serviceStops = append(serviceStops, serviceStop{"rate-detector", func(context.Context) error { return baselineRate.Close() }})
				if cfg.RuntimeAdapter.Enabled {
					databaseVolume, err = baseline.OpenDatabaseVolumeDetector(baseline.DatabaseVolumeConfig{Path: filepath.Join(storeDir, "database-volume.json")})
					if err != nil {
						return fmt.Errorf("database volume initialization: %w", err)
					}
					serviceStops = append(serviceStops, serviceStop{"database-volume", func(context.Context) error { return databaseVolume.Close() }})
				}

			}

			// Phase 3: optional fleet hub uploader.
			if cfg.Baseline.Hub.URL != "" {
				queueDir := cfg.Baseline.Hub.QueueDir
				if queueDir == "" {
					queueDir = filepath.Join(cfg.Agent.StateDir, "hubqueue")
				}
				hostTag := cfg.Baseline.Hub.HostTag
				if hostTag == "" {
					hostTag, _ = os.Hostname()
				}
				upInterval := time.Duration(cfg.Baseline.Hub.UploadIntervalMin) * time.Minute
				if upInterval == 0 {
					upInterval = 5 * time.Minute
				}
				cohortSnapshot := baseline.CohortTags{
					HostRole:      cfg.FleetCohort.HostRole,
					AppRole:       cfg.FleetCohort.AppRole,
					OSFamily:      cfg.FleetCohort.OSFamily,
					PackageOrigin: cfg.FleetCohort.PackageOrigin,
					VersionFamily: cfg.FleetCohort.VersionFamily,
					Environment:   cfg.FleetCohort.Environment,
					ControlPanel:  cfg.FleetCohort.ControlPanel,
					NetworkZone:   cfg.FleetCohort.NetworkZone,
					Tenant:        cfg.FleetCohort.Tenant,
				}
				up, err := baseline.NewUploader(baseline.UploaderConfig{
					URL:                   cfg.Baseline.Hub.URL,
					HostTag:               hostTag,
					RoleTag:               cfg.Baseline.Hub.RoleTag,
					XhelixVer:             version.Version,
					AuthToken:             cfg.Baseline.Hub.AuthToken,
					UploadInterval:        upInterval,
					QueueDir:              queueDir,
					TLSInsecureSkipVerify: cfg.Baseline.Hub.TLSInsecureSkipVerify,
					Logger:                log,
					CohortFn:              func() baseline.CohortTags { return cohortSnapshot },
					VerdictFn: func() *baseline.VerdictSummary {
						cr, h, tot := verdictCounter.Drain()
						if tot == 0 {
							return nil // nothing to report → omit field
						}
						return &baseline.VerdictSummary{Critical: cr, High: h, Total: tot}
					},
				})
				if err != nil {
					log.Warn("baseline uploader init failed", "err", err)
				} else {
					baselineUploader = up
					baselineUploader.Start(ctx)
					serviceStops = append(serviceStops, serviceStop{"baseline-uploader", baselineUploader.Shutdown})
					log.Info("baseline hub uploader enabled",
						"url", cfg.Baseline.Hub.URL, "host_tag", hostTag,
						"interval", upInterval)
				}
			}

			retention := cfg.Baseline.RetentionDays
			rebuildEvery := time.Duration(cfg.Baseline.Scoring.RebuildHours) * time.Hour
			if rebuildEvery == 0 {
				rebuildEvery = 6 * time.Hour
			}
			background.Go("baseline-maintenance", func(ctx context.Context) {
				// Poll for ready-to-score windows every 2 min (was 10).
				// FlushReady only returns completed hour-windows aged past
				// keep_hours, so tighter polling just trims post-completion
				// latency before scoreOneWindow runs — it does not add load
				// (empty ticks are cheap) and does not change window size.
				flushT := time.NewTicker(2 * time.Minute)
				pruneT := time.NewTicker(time.Hour)
				rebuildT := time.NewTicker(rebuildEvery)
				defer flushT.Stop()
				defer pruneT.Stop()
				defer rebuildT.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-flushT.C:
						ready := baselineAgg.FlushReady(time.Now().UTC())
						// Score every flushed window. Verdicts emit
						// alerts back through the standard pipeline.
						if baselineScorer != nil || baselineRate != nil {
							for _, w := range ready {
								scoreOneWindowWithDelivery(log, baselineScorer, baselineRate, w, emit, func(d *baseline.DatabaseVolumeDetector, fresh []baseline.DatabaseVolumeVerdict) error {
									if durableAlerts == nil {
										return fmt.Errorf("durable alert inbox unavailable")
									}
									return deliverDatabaseAlerts(ctx, d, durableAlerts, emit, fresh, learningControl)
								}, databaseVolume)
							}
						}
						if len(ready) > 0 {
							baselineStore.Push(ready)
							// Mirror the same windows to the fleet hub
							// if configured. Uploader queues to disk;
							// failure of the hub doesn't slow the local
							// store.
							if baselineUploader != nil {
								_ = baselineUploader.Push(ready)
							}
						}
					case <-rebuildT.C:
						if baselineScorer != nil {
							if n, err := baselineScorer.LoadBaseline(time.Now().UTC()); err != nil {
								log.Warn("baseline rebuild failed", "err", err)
							} else {
								log.Info("baseline rebuilt", "binaries", n)
							}
						}
					case <-pruneT.C:
						if retention > 0 {
							cutoff := time.Now().UTC().AddDate(0, 0, -retention)
							n, _ := baselineStore.PruneOlderThan(cutoff)
							if n > 0 {
								log.Info("baseline pruned old files", "count", n)
							}
						}
					}
				}
			})
		}
	}

	var threatSet *threatintel.Set
	if cfg.ThreatFeed.Enabled {
		tcfg := threatintel.Config{
			AllowOffline: cfg.ThreatFeed.AllowOffline,
			Logger:       log,
		}
		if cfg.ThreatFeed.RefreshHours > 0 {
			tcfg.RefreshEvery = time.Duration(cfg.ThreatFeed.RefreshHours) * time.Hour
		}
		for _, s := range cfg.ThreatFeed.ExtraSources {
			tcfg.ExtraSources = append(tcfg.ExtraSources,
				threatintel.Source{Name: s.Name, URL: s.URL})
		}
		fetcher := threatintel.New(tcfg)
		serviceStops = append(serviceStops, serviceStop{"threat-intel", fetcher.Shutdown})
		if err := fetcher.Start(ctx); err != nil {
			log.Warn("threatintel start failed (running without intel)", "err", err)
		} else {
			threatSet = fetcher.Set()
			log.Info("threat intel feed enabled")
		}
	}

	// Hook the response engine + session tracker into the alert path.
	emit = func(a model.Alert) {
		if err := syncNativeLearningRestrictions(learningControl, nativeAuthority.Load()); err != nil {
			log.Error("native release detector restriction synchronization failed", "err", err)
		}
		// Phase H.3 fire-rate cap. Dropped alerts still surface in the
		// per-rule suppressed counter so operators see the noisy rule.
		if !fireLimiter.Allow(a.RuleID, time.Now()) {
			return
		}
		// Phase L1 baseline-aware gate. Decides per-alert based on
		// the `baseline_known` tag the pipeline already stamps.
		switch bgate.DecideAlert(a) {
		case baselinegate.ActionSuppress:
			bgate.RecordSuppress(a.RuleID)
			return
		case baselinegate.ActionDowngrade:
			bgate.RecordDowngrade(a.RuleID)
			if a.Event.Tags == nil {
				a.Event.Tags = map[string]string{}
			}
			a.Event.Tags["baseline_suppressed"] = "downgraded"
			if a.Event.Severity > model.SeverityInfo {
				a.Event.Severity = model.SeverityInfo
			}
		}
		// Evidence bucket aggregation — rolls up repeated alerts
		// per (rule_id, kind, exe_sha, target_class, cgroup,
		// origin_type, 1-min window). Done first so even alerts
		// dropped downstream contribute to the operator's rollup.
		if foundation != nil && foundation.Evidence != nil {
			foundation.Evidence.Observe(&a)
		}

		// Threat-intel enrichment — tag alerts whose src/dst IP is on
		// a public bad-list so the operator immediately sees "this
		// connection went to a known C2 source/destination".
		if threatSet != nil {
			for _, k := range []string{"src_ip", "src", "dst_ip", "dst"} {
				if v := a.Event.Tags[k]; v != "" {
					if ip := net.ParseIP(v); ip != nil {
						if t := threatSet.Lookup(ip); t.Source != "" {
							if a.Event.Tags == nil {
								a.Event.Tags = map[string]string{}
							}
							a.Event.Tags["intel_"+k] = t.Source
						}
					}
				}
			}
		}
		bus.Send(a)
		if webServer != nil {
			webServer.AddAlert(a)
		}
		if sessionTracker != nil {
			sessionTracker.IngestAlert(a)
		}
		if respEngine != nil {
			respEngine.OnAlert(a)
		}
		// P-RF.9b daemon wiring — planner observes every alert as a
		// takeover.Signal. Shadow mode by default: the planner runs
		// but Executor only LOGS what it would do. Operator flips
		// to active via takeover.active=true once they're confident
		// the plans match policy.
		if plannerWiring != nil {
			plannerWiring.OnAlert(a)
		}
		// Feed the dedupe engine so alerts.list returns clusters.
		dst := a.Event.Tags["dst_ip"]
		if dst == "" {
			dst = a.Event.Tags["dst"]
		}
		dport := uint16(0)
		if p := a.Event.Tags["dst_port"]; p != "" {
			var pp int
			_, _ = fmt.Sscanf(p, "%d", &pp)
			dport = uint16(pp)
		}
		if dedupe != nil {
			dedupe.Observe(alertdedupe.Alert{
				At:      time.Now(),
				RuleID:  a.RuleID,
				PID:     a.Event.PID,
				Exe:     a.Event.Image,
				ExeSHA:  a.Event.Tags["exe_sha256"],
				DstIP:   dst,
				DstPort: dport,
				Reason:  a.Reason,
				Tags:    a.Event.Tags,
			})
		}
		// Broadcast to live SSE subscribers.
		if liveHub != nil {
			liveHub.publish(map[string]any{
				"kind":     "alert",
				"ts":       time.Now().Format(time.RFC3339),
				"rule_id":  a.RuleID,
				"reason":   a.Reason,
				"pid":      a.Event.PID,
				"exe":      a.Event.Image,
				"comm":     a.Event.Comm,
				"dst_ip":   dst,
				"dst_port": dport,
				"severity": a.Event.Severity.String(),
			})
		}

		// Incident-graph alert fan-out (Phase D.1). Bridges the alert
		// into the incidentgraph engine where it's correlated with
		// prior events under the same source/lineage. Nil-safe.
		if foundation != nil && foundation.IncidentGraph != nil {
			incidentSink(foundation.IncidentGraph, a)
		}
	}

	// Tamper guard — emits an alert when something attacks the daemon
	// itself. We pass `emit` so its alerts flow through the same
	// pipeline as eBPF/FIM/decoy alerts.
	var tamperG *tamperguard.Guard
	if cfg.TamperGuard.Enabled {
		tcfg := tamperguard.Config{
			PidFile:     cfg.Agent.PIDFile,
			CheckAuditd: cfg.TamperGuard.CheckAuditd,
			Logger:      log,
			OnAnomaly: func(reason string, tags map[string]string) {
				ev := model.NewEvent("tamper", model.SeverityCritical)
				if tags != nil {
					for k, v := range tags {
						ev.Tags[k] = v
					}
				}
				ev.Tags["reason"] = reason
				emit(model.Alert{Event: ev, RuleID: tags["tamper_id"], Reason: reason})
			},
		}
		if cfg.TamperGuard.IntervalSeconds > 0 {
			tcfg.Interval = time.Duration(cfg.TamperGuard.IntervalSeconds) * time.Second
		}
		tamperG = tamperguard.New(tcfg)
		serviceStops = append(serviceStops, serviceStop{"tamper-guard", tamperG.Shutdown})
		if err := tamperG.Start(ctx); err != nil {
			log.Warn("tamperguard start failed", "err", err)
			tamperG = nil
		} else {
			log.Info("tamperguard enabled")
		}
	}

	// Kernel integrity checker — same emit pattern.
	var kintCheck *kintegrity.Checker
	if cfg.KIntegrity.Enabled {
		kcfg := kintegrity.Config{
			OnAlert: func(reason string, tags map[string]string) {
				ev := model.NewEvent("kintegrity", model.SeverityCritical)
				for k, v := range tags {
					ev.Tags[k] = v
				}
				ev.Tags["reason"] = reason
				emit(model.Alert{Event: ev, RuleID: tags["kintegrity_id"], Reason: reason})
			},
		}
		if cfg.KIntegrity.IntervalSeconds > 0 {
			kcfg.Interval = time.Duration(cfg.KIntegrity.IntervalSeconds) * time.Second
		}
		kintCheck = kintegrity.New(kcfg)
		serviceStops = append(serviceStops, serviceStop{"kernel-integrity", kintCheck.Shutdown})
		if err := kintCheck.Start(ctx); err != nil {
			log.Warn("kintegrity start failed", "err", err)
			kintCheck = nil
		} else {
			log.Info("kernel integrity checker enabled")
		}
	}
	// silence unused-vars when none of these features are in play
	_ = beaconDet
	_ = dnsexfilDet

	// Rules engine
	ruleEngine, err := rules.NewEngine(emit)
	if err != nil {
		return fmt.Errorf("init rules engine: %w", err)
	}
	ruleEngineState.Store(ruleEngine) // telemetry health: rule evaluation errors (rule_health.go)

	// Load bundled rules. Try the install path first (deb / rpm /
	// tarball), fall back to cwd-relative for `go run` / dev.
	bundledRulesDir := ""
	for _, p := range []string{"/usr/share/xhelix/ruleset/core", "ruleset/core"} {
		if _, err := os.Stat(p); err == nil {
			bundledRulesDir = p
			break
		}
	}
	bundledRules, err := rules.LoadDir(bundledRulesDir)
	if err != nil {
		log.Warn("failed to load bundled rules", "dir", bundledRulesDir, "err", err)
	} else if bundledRulesDir == "" {
		log.Warn("no bundled rules found (looked in /usr/share/xhelix and ./ruleset/core)")
	} else {
		// Apply class_map.yaml so every rule has a detection-class
		// for the per-class FP metric (P-AB.12). Missing file is
		// fine — every rule defaults to class 3 (alert-only).
		cm, cmErr := rules.LoadClassMap(bundledRulesDir)
		if cmErr != nil {
			log.Warn("class_map load failed (all rules default to class 3)", "err", cmErr)
		} else {
			cm.ApplyTo(bundledRules)
			// Re-stamp Class on every persisted soak record that
			// was written before class_map became authoritative.
			// Without this, records loaded from soak.json keep
			// Class=0 (legacy) and skew the per-class FP table.
			soak.Reclassify(cm.Lookup)
		}
		if err := ruleEngine.Load(bundledRules); err != nil {
			log.Warn("failed to compile bundled rules", "err", err)
		} else {
			var c1, c2, c3 int
			for _, r := range bundledRules {
				switch r.NormalizeClass() {
				case 1:
					c1++
				case 2:
					c2++
				default:
					c3++
				}
			}
			log.Info("rules loaded", "count", len(bundledRules),
				"class_1_hard_invariant", c1,
				"class_2_strong_signal", c2,
				"class_3_soft_drift", c3)
		}
	}

	// Load DLCF rule packs (canary, future budget/passport rules).
	// Lives alongside bundled rules but in a sibling directory; same
	// install-path-then-cwd fallback used by core rules.
	dlcfRulesDir := ""
	for _, p := range []string{"/usr/share/xhelix/ruleset/dlcf", "ruleset/dlcf"} {
		if _, err := os.Stat(p); err == nil {
			dlcfRulesDir = p
			break
		}
	}
	if dlcfRulesDir != "" {
		dlcfRules, err := rules.LoadDir(dlcfRulesDir)
		if err != nil {
			log.Warn("failed to load DLCF rules", "dir", dlcfRulesDir, "err", err)
		} else if len(dlcfRules) > 0 {
			combined := append(bundledRules, dlcfRules...)
			if err := ruleEngine.Load(combined); err != nil {
				log.Warn("failed to compile DLCF rules", "err", err)
			} else {
				bundledRules = combined
				log.Info("dlcf rules loaded", "count", len(dlcfRules), "dir", dlcfRulesDir)
			}
		}
	}

	// Load custom rules
	if cfg.Ruleset.CustomDir != "" {
		customRules, err := rules.LoadDir(cfg.Ruleset.CustomDir)
		if err == nil && len(customRules) > 0 {
			_ = ruleEngine.Load(append(bundledRules, customRules...))
			log.Info("custom rules loaded", "count", len(customRules))
		}
	}

	// Verdict-foundation: build the category resolver used by the alert-bus
	// router. The router itself is installed below, after procTree exists
	// (the lineage-root lookup needs it). Covers BOTH YAML-rule alerts and
	// runtime-emitted alerts (cap.gained, brp.hard_deny, ...) because the
	// router lives at the bus, the single alert chokepoint.
	catResolver := rulecat.NewResolver()
	catResolver.AddRules(bundledRules) // includes dlcf rules (merged above)
	// runtime_categories.yaml lives one level up from core/.
	runtimeCatPath := filepath.Join(bundledRulesDir, "..", "runtime_categories.yaml")
	if err := catResolver.AddRuntimeFile(runtimeCatPath); err != nil {
		log.Warn("rulecat: runtime categories load failed", "path", runtimeCatPath, "err", err)
	}

	// Correlator — uses the same emit so correlation incidents go
	// through the response chain too.
	corrEngine, err := correlator.New(emit)
	if err != nil {
		return fmt.Errorf("init correlator: %w", err)
	}
	// Load correlator chain rules from disk (Phase J.2). Each *.yaml
	// under /usr/share/xhelix/correlator.d/ contains one or more rule
	// documents. Missing dir is fine — the correlator just runs empty.
	{
		corrDir := "/usr/share/xhelix/correlator.d"
		corrRules, loadErr := correlator.LoadFromDir(corrDir)
		if loadErr != nil {
			log.Warn("correlator: some rules failed to load", "dir", corrDir, "err", loadErr)
		}
		if len(corrRules) > 0 {
			if err := corrEngine.Load(corrRules); err != nil {
				log.Warn("correlator: Load failed; running with no rules", "err", err)
			} else {
				ids := make([]string, 0, len(corrRules))
				for _, r := range corrRules {
					ids = append(ids, r.ID)
				}
				log.Info("correlator: rules loaded", "count", len(corrRules), "ids", ids)
			}
		} else {
			log.Info("correlator: no rules loaded", "dir", corrDir)
		}
	}

	// ProcTree
	procTree, procTreeErr := proctree.NewWithInventory(0, foundation.EngineResources)
	if procTreeErr != nil {
		return fmt.Errorf("initialize process tree resource accounting: %w", procTreeErr)
	}
	// Bootstrap from /proc so pre-existing PIDs (nginx, sshd, systemd…)
	// are visible to ancestor lookups from the first event. Without this,
	// any process started before xhelix is invisible until it spawns a
	// child.
	if n := procTree.BootstrapFromProc(); n > 0 {
		log.Info("proctree bootstrapped from /proc", "pids", n)
	}
	ruleEngine.SetTreeFn(procTree.Ancestors)

	// Verdict-engine v1: incident/weak_signal alerts feed a per-lineage
	// score engine; the raw alert is suppressed and a synthesized
	// verdict.incident is emitted only when a lineage crosses threshold.
	// hard_deny always emits; fact always suppressed. detection mode
	// bypasses everything (emit all). The router lives at the bus so it
	// covers every emit site, not just the dispatch loop.
	lineageEng := lineagescore.New(lineagescore.Opts{
		Threshold: 80,
		Window:    time.Hour,
		// Clock-skew guard: a sensor timestamp outside [now-window, now+5m] is
		// clamped (and counted in signals_clamped), so a future timestamp cannot
		// expire every live state. nil would disable it (replay/tests only).
		Now: time.Now,
		// Legacy fallback only (a signal with no chainkey Key); P2b-H scoring
		// buckets by chainkey.Of in incidentScorer.signalFor.
		LineageOf: func(pid uint32) uint32 {
			if id, _ := procTree.SourceOf(pid); id != 0 {
				return uint32(id) ^ uint32(id>>32)
			}
			anc := procTree.Ancestors(pid, 16)
			if len(anc) == 0 {
				return pid
			}
			return anc[len(anc)-1].PID
		},
	})
	incScorer := &incidentScorer{eng: lineageEng, ancestors: procTree.Ancestors}
	var fleetClient fleetrarity.Provider
	if cfg.Detection.FleetRarity && cfg.Baseline.Hub.URL != "" {
		fleetClient = fleetrarity.NewClient(fleetrarity.Config{
			HubURL:    cfg.Baseline.Hub.URL,
			AuthToken: cfg.Baseline.Hub.AuthToken,
			MinCohort: cfg.Detection.FleetMinCohort,
			Insecure:  cfg.Baseline.Hub.TLSInsecureSkipVerify,
		})
		log.Info("fleet rarity enabled", "hub", cfg.Baseline.Hub.URL, "min_cohort", cfg.Detection.FleetMinCohort)
	}
	mode := cfg.Detection.AlertMode
	bus.SetRouter(func(a model.Alert) (bool, *model.Alert) {
		if isTelemetryHealthAlert(a) || isCageDenyAlert(a) {
			return true, nil
		}
		if mode == "detection" {
			return true, nil
		}
		if isSynthVerdict(a.RuleID) {
			return true, nil // synthesized verdicts are never re-scored, whatever the registry says
		}
		switch catResolver.Category(a.RuleID) {
		case model.CategoryHardDeny:
			return true, nil
		case model.CategoryFact:
			return false, nil
		default: // incident, weak_signal
			w := lineagescore.SensitivityBoost(catResolver.Weight(a.RuleID), a.Event.Tags)
			if fleetClient != nil {
				if ep := baseline.EndpointKey(a.Event.Tags["dst_ip"], a.Event.Tags["dst_port"]); ep != "" {
					w = fleetrarity.FleetWeightAdjust(w, fleetClient.Lookup(binaryOfEvent(a.Event), ep))
				}
			}
			chainAlert, campAlert := incScorer.score(a, w)
			if campAlert != nil {
				// The router returns ONE synthesized alert, so the campaign alert
				// is enqueued directly here, synchronously, through the bus's
				// non-blocking direct enqueue (bus.Send releases its acceptance
				// lock before calling the router, so this is not a re-entrancy
				// hazard; the direct enqueue never re-routes). If it is refused
				// (queue full / bus sealed) the campaign is RE-ARMED so it is not
				// lost for the whole campaign window.
				emitCampaign(bus.EmitDirect, lineageEng, campAlert)
			}
			if chainAlert == nil {
				return false, nil // not enough evidence yet
			}
			verdictCounter.Record(chainAlert.Event.Tags["verdict_tier"])
			return false, chainAlert
		}
	})
	log.Info("verdict-engine v1 router installed", "mode", mode, "threshold", 80, "classified_rules", catResolver.Len())

	// Per-process connection visibility (NETVISIBILITY F1–F4 wiring).
	// cgroupClassifier resolves /proc/<pid>/cgroup → user/system/
	// container/kernel class once per pid (cached). connTable is the
	// live flow table fed from ebpf.net events in the dispatch loop.
	// A periodic sweeper drops terminated flows. See pkg/connstate
	// and pkg/cgroupclass.
	cgroupClassifier := cgroupclass.New(0)
	if cfg.Sensors.EBPF.Scope == "workloads" {
		installWorkloadKeyer(cgroupClassifier, log) // workload of an event: fair admission, archive owner, novelty filter
	}
	connTable := connstate.New(0)

	background.Go("verdict-sweep", func(ctx context.Context) {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				connTable.Sweep(now, 2*time.Minute, 30*time.Minute)
				if beaconDet != nil {
					beaconDet.Sweep(now)
				}
				if dnsexfilDet != nil {
					dnsexfilDet.Sweep(now)
				}
			}
		}
	})

	// DNS observation collector — NETVISIBILITY F5/F6. Today's
	// upstream source is the existing netids (Suricata) DNS event
	// stream; a built-in DoH/DoT shim lands in a follow-up (T0.7b).
	// The Sink feeds connstate.RecordDNS so the next outbound
	// connect by the same pid to a resolved IP picks up the qname.
	dnsCollector, err := dnsresolver.NewCollectorWithInventory(
		nil, // PIDResolver — netids events already carry pid; resolver runs only when needed
		func(obs dnsresolver.Observation) {
			if obs.PID != 0 && obs.QName != "" && len(obs.IPs) > 0 {
				connTable.RecordDNS(obs.PID, obs.QName, obs.IPs)
			}
		},
		foundation.EngineResources,
	)
	if err != nil {
		return fmt.Errorf("DNS collector inventory initialization: %w", err)
	}
	background.Go("connection-sweep", func(ctx context.Context) {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				dnsCollector.Sweep(now)
			}
		}
	})

	// History store — narrative journal persistence target.
	histPath := filepath.Join(cfg.Agent.StateDir, "history.db")
	histStore, err := storehistory.Open(histPath)
	if err != nil {
		log.Warn("history store open failed; journal disabled", "err", err)
	} else {
		log.Info("history store ready", "path", histPath)
	}

	// Activity clusterer — turns raw flows into narrative
	// activities. Periodic flush goroutine persists to history.
	activityClusterer := activity.New(30 * time.Second)
	if histStore != nil {
		defer func() { stopBackground(); _ = histStore.Close() }()
		background.Go("activity-persister", func(ctx context.Context) { runActivityPersister(ctx, log, activityClusterer, connTable, histStore) })
		background.Go("history-pruner", func(ctx context.Context) { runHistoryPruner(ctx, log, histStore) })
	}

	// Hot store pruner (fix for the 14GB hot.db bug — see ERRORS.md).
	// retention_hours + max_size_mb in xhelix.yaml were declared but
	// not enforced. This goroutine consumes them properly.
	if hot != nil {
		retention := time.Duration(cfg.Storage.Hot.RetentionHours) * time.Hour
		if retention <= 0 {
			retention = 24 * time.Hour
		}
		maxBytes := int64(cfg.Storage.Hot.MaxSizeMB) * 1024 * 1024
		background.Go("hot-store-pruner", func(ctx context.Context) { runHotStorePruner(ctx, log, hot, retention, maxBytes) })
		cfgAudit.Witness("storage.hot.retention_hours", "runHotStorePruner")
		cfgAudit.Witness("storage.hot.max_size_mb", "runHotStorePruner")
	}

	// Heartbeat writer — pairs with the Rust watchdog. Writes
	// <runDir>/xhelix.heartbeat every 15s. Must use daemonRunDir (the systemd
	// RuntimeDirectory, /run/xhelix — writable under ProtectSystem=strict), NOT
	// /run itself, which the unit's ProtectSystem=strict makes read-only. The
	// old hardcoded "/run" produced "/run/xhelix.heartbeat: read-only file
	// system" on every deploy with a hardened unit (vps-4, 2026-07-02).
	background.Go("heartbeat-writer", func(ctx context.Context) { runHeartbeatWriter(ctx, log, daemonRunDir) })

	// Operator suppression registry — analyst-feedback loop.
	suppressor := suppression.NewStore()

	// Alert dedupe + scoring — composes individual rule fires
	// into clusters before promotion.
	dedupe, err = alertdedupe.NewEngineWithInventory(foundation.EngineResources)
	if err != nil {
		return fmt.Errorf("alert dedupe inventory initialization: %w", err)
	}

	// Live event hub — emit() and the dispatch loop publish here;
	// stream.events subscribers receive their own bounded channel.
	liveHub = newLiveHub()

	// Verdict engine (Phase F2). Decides every observed connection
	// against policy → telemetry-corpus → known-good → (future
	// layers). Observe-only — verdicts are recorded, never enforced
	// here.
	vctx := newVerdictCtx()
	log.Info("verdict engine ready",
		"kg_hosts", func() int { h, _ := vctx.kg.Size(); return h }(),
		"kg_asns", func() int { _, a := vctx.kg.Size(); return a }(),
		"telemetry_entries", vctx.tlm.Size())

	// Hot-reloadable on-disk policy. Default location matches the
	// debian package layout; operator can override via XDG-ish
	// env vars in a future iteration.
	policyPath := "/etc/xhelix/policy.yaml"
	// Enforcement plane (Phase F6) — wired but disarmed by default.
	// Operator must explicitly arm via the UI. Disarmed = pure
	// observe-mode; verdicts are tagged but no packets are dropped.
	enfCtx := newEnforceCtx(log, vctx, connTable)
	defer enfCtx.Disarm()

	// Per-process bytes history sampler (5s tick, 10min retention).
	procHist := newProcHistory()
	background.Go("process-history", func(ctx context.Context) { procHist.Run(ctx, connTable) })

	if err := vctx.loadPolicyFile(policyPath, func() {
		log.Info("policy reloaded", "path", policyPath,
			"block_telemetry", vctx.blockTelemetry.Load())
	}); err != nil {
		log.Warn("policy file load failed (running with empty policy)", "err", err)
	} else {
		log.Info("policy loaded", "path", policyPath,
			"block_telemetry", vctx.blockTelemetry.Load())
	}

	// User-activity hint — feeds the "user idle + active egress"
	// composite alert.
	idleDet := idlehint.New(nil, 60*time.Second)
	background.Go("idle-poller", func(ctx context.Context) { runIdlePoller(ctx, log, idleDet) })

	// Brand-local phishing detector (typosquat/IDN/combosquat/bitsquat)
	brandDet := brandcheck.NewDetector(brandcheck.Config{}, nil)

	// tmpfs exec watcher — bootstrap with current mount snapshot.
	shmDet := shmguard.NewDetector(loadTmpfsMounts(log))
	background.Go("shm-refresher", func(ctx context.Context) { runShmRefresher(ctx, log, shmDet) })

	// LocalAPI — Unix socket for my-net-gate.
	// Socket lives inside /run/xhelix/ — the systemd unit grants
	// ReadWritePaths for that directory but not for /run itself.
	apiSock := filepath.Join(daemonRunDir, "xhelix.sock")
	// A socket file left by an earlier process that did not shut down
	// cleanly makes bind fail ("address already in use"): the daemon then
	// runs with NO local API, so xhelixctl and the workload start gate cannot
	// reach it (seen on vps1 after the disk-full incident, 2026-12-02).
	// Server.Start never unlinks, so remove a stale one here, once, only if
	// nothing is listening on it.
	if removed, err := localapi.RemoveStaleSocket(apiSock); err != nil {
		log.Warn("local API socket path is not usable", "path", apiSock, "err", err)
	} else if removed {
		log.Warn("removed a stale local API socket left by an earlier process", "path", apiSock)
	}
	apiSrv = localapi.NewServer(apiSock,
		localapi.OptionAllowUIDs(0), // root only by default
	)
	registerLocalAPIHandlers(apiSrv, histStore, suppressor, dedupe, connTable, liveHub, vctx, procHist, log)

	// ── BEGIN Phase L2 reputation wiring (pkg/domainrep) ──────────────
	// Offline feeds + filtering-resolver oracles + DGA scorer. Start is
	// fully asynchronous (cache load, feed fetches and oracle self-tests
	// run in background goroutines) so a host with no network still boots
	// immediately. A construction error leaves the service nil (every
	// method is nil-safe) and is reported via `xhelixctl reputation status`.
	// Event enrichment is attached by the pipeline owner through
	// reputationService (see cmd/xhelix/reputation_api.go).
	{
		for _, k := range reputationAuditKeys {
			cfgAudit.Witness(k, "domainrep")
		}
		var repSvc *domainrep.Service
		repErr := "reputation.enabled is false"
		if cfg.Reputation.Enabled {
			svc, err := domainrep.New(reputationConfigFrom(cfg, log))
			if err != nil {
				repErr = err.Error()
				log.Error("reputation service refused config (running without reputation)", "err", err)
			} else {
				repErr = ""
				svc.Start(ctx)
				serviceStops = append(serviceStops, serviceStop{"reputation", svc.Shutdown})
				reputationService.Store(svc)
				repSvc = svc
				log.Info("reputation service started", "oracles", cfg.Reputation.Oracles.Enabled,
					"privacy", "resolved domain names are sent to oracle vendors")
			}
		}
		registerReputationAPI(apiSrv, repSvc, repErr)
	}
	// ── END Phase L2 reputation wiring ─────────────────────────────────

	// P-RF.9c: register P-PS.13 operator-UX handlers.
	// P-RF.9d: load protected_services from config (Registry was
	// empty in P-RF.9c). The forensic store is still empty until
	// the JSON-lines ingest path lands in P-RF.9e.
	protectedRegistry := protectedsvc.NewRegistry()
	if cfg.ProtectedServices.Enabled && len(cfg.ProtectedServices.Services) > 0 {
		if err := protectedRegistry.Load(cfg.ProtectedServices.Services); err != nil {
			log.Error("protected_services config refused", "err", err)
		} else {
			cfgAudit.Witness("protected_services.enabled", "protectedRegistry")
			cfgAudit.Witness("protected_services.services", "protectedRegistry")
			log.Info("protected services loaded",
				"count", protectedRegistry.Count())
		}
	}
	(&protectsvcapi.API{Reg: protectedRegistry}).Register(apiSrv)
	forensicStore := forensic.NewStore()
	(&forensicapi.API{Store: forensicStore}).Register(apiSrv)
	log.Info("operator-UX APIs registered",
		"protected_services", protectedRegistry.Count(),
		"iocs", forensicStore.Len())

	// P2b-B: flow-origin / process-attribution counters (xhelixctl netflow stats).
	apiSrv.RegisterHandler("netflow.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return connTable.FlowStats(), nil
	})

	// P2b-A: parent-edge accuracy counters (attach ratio, repairs, rejections).
	apiSrv.RegisterHandler("proctree.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return procTree.Stats(), nil
	})

	// P2b-H: chain-keyed incident scoring counters + per-chain narrative.
	apiSrv.RegisterHandler("incident.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		var tk func() (int64, int64, bool)
		if plannerWiring != nil {
			tk = func() (int64, int64, bool) {
				st := plannerWiring.Stats()
				return st.KeyedByChain, st.KeyedByFallback, true
			}
		}
		var ig incidentgraph.Engine
		if foundation != nil {
			ig = foundation.IncidentGraph
		}
		loss := map[string]uint64{"alert_bus_dropped": bus.Dropped(), "alert_bus_suppressed": bus.Suppressed()}
		return incidentStatsReport(lineageEng, ig, tk, loss), nil
	})
	apiSrv.RegisterHandler("incident.show", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var req lineagescore.ShowRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		var ig incidentgraph.Engine
		if foundation != nil {
			ig = foundation.IncidentGraph
		}
		return incidentShow(ctx, lineageEng, ig, hot, req), nil
	})

	// Phase H.1 / H.3 operator surfaces.
	apiSrv.RegisterHandler("firerate.stats", func(ctx context.Context, _ json.RawMessage) (any, error) {
		return fireLimiter.SuppressedStats(), nil
	})
	apiSrv.RegisterHandler("endpointscore.current", func(ctx context.Context, _ json.RawMessage) (any, error) {
		if foundation == nil || foundation.IncidentGraph == nil {
			return endpointscore.EndpointScore{At: time.Now()}, nil
		}
		tr := foundation.IncidentGraph.SourceScoreTracker()
		e := endpointscore.NewEngine(tr, nil)
		return e.Evaluate(time.Now()), nil
	})
	apiSrv.RegisterHandler("flowstats.top", func(ctx context.Context, req json.RawMessage) (any, error) {
		n := 20
		if len(req) > 0 {
			var p struct{ N int }
			if err := json.Unmarshal(req, &p); err == nil && p.N > 0 {
				n = p.N
			}
		}
		if foundation == nil || foundation.FlowStats == nil {
			return []flowstats.ImageBytes{}, nil
		}
		return foundation.FlowStats.TopOut(n, time.Now()), nil
	})

	// P-RF.9e: spawn the forensic JSON-lines ingestor when the
	// operator opts in. The deception binaries (honey-sh /
	// sinkhole / dnspoison) write *.jsonl files into the
	// configured dir; this goroutine tails them and populates
	// forensicStore + fires co-occurrence rules.
	if cfg.ForensicIngest.Enabled && cfg.ForensicIngest.Dir != "" {
		co := forensic.NewCoEngine(forensic.DefaultCoRules())
		ingestor := forensicingest.New(forensicingest.Config{
			Dir:          cfg.ForensicIngest.Dir,
			ScanInterval: cfg.ForensicIngest.ScanInterval,
			PollInterval: cfg.ForensicIngest.PollInterval,
			Log:          log,
		}, forensicStore, co, func(h forensic.Hit) {
			log.Warn("forensic co-occurrence fired",
				"rule", h.RuleID, "source", h.Source,
				"severity", h.Severity, "contributors", h.Contributors)
		})
		background.Go("forensic-ingest", ingestor.Run)
		cfgAudit.Witness("forensic_ingest.enabled", "forensicIngestor")
		cfgAudit.Witness("forensic_ingest.dir", "forensicIngestor")
		cfgAudit.Witness("forensic_ingest.scan_interval", "forensicIngestor")
		cfgAudit.Witness("forensic_ingest.poll_interval", "forensicIngestor")
		log.Info("forensic ingestor enabled", "dir", cfg.ForensicIngest.Dir)
	}
	// Enforcement handlers (F6 v2) — wired after the main registration
	// since they need their own context closure for Arm.
	apiSrv.RegisterHandler("enforce.status", func(_ context.Context, _ json.RawMessage) (any, error) {
		return enforceStatus(enfCtx)
	})
	apiSrv.RegisterHandler("enforce.arm", func(c context.Context, raw json.RawMessage) (any, error) {
		return enforceArm(ctx, enfCtx, raw)
	})
	apiSrv.RegisterHandler("enforce.disarm", func(_ context.Context, _ json.RawMessage) (any, error) {
		return enforceDisarm(enfCtx)
	})
	// alerts.test_fire (P-AB.5): publish a synthetic Alert through the
	// real bus so file/stdout/webhook sinks AND the response engine
	// process it end-to-end. Operator's smoke-test for "is my Slack
	// webhook actually wired up?" without needing a real attack.
	apiSrv.RegisterHandler("alerts.test_fire", func(_ context.Context, raw json.RawMessage) (any, error) {
		return testFireAlert(bus, hostnameOrEmpty(), raw)
	})
	// rules.soak (P-AB.10): snapshot the per-rule clean-day counter
	// so xhelixctl can show "rule X has been clean for N days".
	apiSrv.RegisterHandler("rules.soak", func(_ context.Context, _ json.RawMessage) (any, error) {
		recs := soak.Snapshot()
		out := make([]map[string]any, 0, len(recs))
		for _, r := range recs {
			out = append(out, map[string]any{
				"rule_id":                r.RuleID,
				"class":                  r.Class,
				"entered_detect_at":      r.EnteredDetectAt,
				"fire_count":             r.FireCount,
				"fp_count":               r.FPCount,
				"last_fp":                r.LastFP,
				"zero_fp_since":          r.ZeroFPSince,
				"consecutive_clean_days": r.ConsecutiveCleanDays,
			})
		}
		return map[string]any{
			"min_clean_days": soakDays,
			"records":        out,
		}, nil
	})
	// rules.fp_class (P-AB.12): the per-class FP-rate breakout
	// required by LOW_FALSE_POSITIVE_ARCHITECTURE_2026-05-21.md §12.
	// Used by `xhelixctl rules fp` to confirm Class 1+2 are within
	// architectural targets before any rule is promoted to a
	// destructive action mask.
	apiSrv.RegisterHandler("rules.fp_class", func(_ context.Context, _ json.RawMessage) (any, error) {
		stats := soak.ClassBreakdown()
		out := make([]map[string]any, 0, len(stats))
		for _, c := range stats {
			out = append(out, map[string]any{
				"class":         c.Class,
				"rules":         c.Rules,
				"total_fires":   c.TotalFires,
				"total_fps":     c.TotalFPs,
				"fp_rate":       c.FPRate,
				"target":        c.Target,
				"within_target": c.WithinTarget,
			})
		}
		return map[string]any{"classes": out}, nil
	})
	// credbroker (P-USG.1b). Daemon-resident broker handles
	// audit-log queries and (USG.2+) policy-gated unseals over
	// LocalAPI. The seal/unseal/migration path stays on
	// xhelixctl-side for operator workflows.
	// P-EGRESS.M1 — egress observer (Mode 1, default-off opt-in).
	// Construct early so the LocalAPI handler closure below can
	// capture it. Pipeline picks it up later via Pipeline.EgressObserver.
	// Pure data layer: classifies every outbound connect; no enforcement.
	var egressObs *egressmon.Observer
	var ipTS *egressmon.IPTimeSeries
	if cfg.Egress.Observe {
		sampleTTL := cfg.Egress.SampleTTL
		if sampleTTL == 0 {
			sampleTTL = 10 * time.Minute
		}
		minFleet := cfg.Egress.MinFleetSeen
		if minFleet == 0 {
			minFleet = 3
		}
		_ = minFleet // fleet baseline provider lands in P-EGRESS.M1.b
		// intel provider is attached later, after intelMgr is built,
		// via egressObs.WithIntel-equivalent — but the observer's
		// classifier is fixed at construction. For now build without
		// intel; P-EGRESS.M1.b will reorder construction.
		classifier := destclass.New()
		egressObs, err = egressmon.NewWithInventory(classifier, sampleTTL, foundation.EngineResources)
		if err != nil {
			return fmt.Errorf("initialize egress observer: %w", err)
		}
		background.Go("egress-observer-sweep", func(ctx context.Context) {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					egressObs.SweepAt(now)
				}
			}
		})
		cfgAudit.Witness("egress.observe", "EgressObserver")
		cfgAudit.Witness("egress.sample_ttl", "EgressObserver")
		cfgAudit.Witness("egress.min_fleet_seen", "EgressObserver")
		log.Info("egress observer enabled (Mode 1 — observe + classify, no enforcement)",
			"sample_ttl", sampleTTL, "min_fleet_seen", minFleet)
		if cfg.Egress.CIDRFeedSync {
			cfgAudit.Witness("egress.cidr_feed_sync", "DestclassFeedSync")
			background.Go("destination-feed-sync", func(ctx context.Context) {
				destclass.SyncLoop(ctx, classifier, destclass.DefaultFeeds(), nil, 24*time.Hour, func(err error) {
					log.Warn("destclass feed sync error", "err", err)
				})
			})
			log.Info("destclass CIDR feed sync enabled (24h cadence, AWS + Cloudflare)")
		}
		// Per-IP time-series store (graphs + retention). Independent
		// of the per-lineage observer; persists every IP we see bytes
		// for, bucketed by 5 minutes, retained 30 days.
		tsDB := filepath.Join(cfg.Agent.StateDir, "ip-timeseries.db")
		if ts, err := egressmon.NewIPTimeSeries(egressmon.IPTimeSeriesConfig{
			DBPath: tsDB, BucketSize: 5 * time.Minute, RetentionDays: 30,
		}); err == nil {
			ipTS = ts
			defer func() { stopBackground(); _ = ts.Close() }()
			ts.StartFlushLoop(ctx)
			log.Info("egress ip-timeseries enabled",
				"db", tsDB, "bucket", "5m", "retention_days", 30)
		} else {
			log.Warn("egress ip-timeseries init failed (continuing without graphs)", "err", err)
		}

		// Daily rollup writer — periodic snapshot to
		// /var/lib/xhelix/egress-analytics/YYYY-MM-DD.jsonl.
		rollupHost, _ := os.Hostname()
		rollupDir := filepath.Join(cfg.Agent.StateDir, "egress-analytics")
		rollup := egressmon.NewRollup(egressObs, rollupDir, 60*time.Second, rollupHost)
		serviceStops = append(serviceStops, serviceStop{"egress-rollup", func(context.Context) error { rollup.Stop(); return nil }})
		if err := rollup.Start(ctx); err != nil {
			log.Warn("egress rollup start failed (continuing without daily file)", "err", err)
		} else {
			log.Info("egress rollup writer started", "dir", rollupDir, "period", "60s")
		}
	}

	// App identification — load operator declarations from
	// /etc/xhelix/apps.d/*.yaml + heuristics. Always constructed
	// (cheap, nil-safe, no enforcement). Pipeline uses it to tag
	// every event with app_id for analytics + grouping.
	// Two-tier load: vendor decls ship under /usr/share/xhelix/apps.d/
	// (WordPress, Drupal, Laravel, Rails recognizers); operator overlays
	// live under /etc/xhelix/apps.d/. Later entries win (operator overrides
	// vendor) — appident.New takes the merged slice in declaration order.
	vendorDecls, vendorErrs := appident.LoadDecls("/usr/share/xhelix/apps.d")
	for _, e := range vendorErrs {
		log.Warn("appident vendor decl error", "err", e)
	}
	opDecls, opDeclErrs := appident.LoadDecls("/etc/xhelix/apps.d")
	for _, e := range opDeclErrs {
		log.Warn("appident operator decl error", "err", e)
	}
	appDecls := append(vendorDecls, opDecls...)
	appIdentifier := appident.New(appDecls)
	log.Info("appident declarations loaded",
		"vendor", len(vendorDecls), "operator", len(opDecls), "total", len(appDecls))

	// Vhost correlator — per-worker-pid pending vhost slot, TTL 2s.
	// Always constructed; cheap, nil-safe. Pipeline notes inbound
	// HTTP Host header → outbound connects within TTL get tagged
	// with inbound_vhost.
	vhostCorrelator := vhostcorr.New(2 * time.Second)
	// Periodic sweep (cheap; lookups also lazy-prune).
	background.Go("vhost-sweep", func(ctx context.Context) {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				vhostCorrelator.Sweep()
			}
		}
	})

	// Disk warden — bounded retention. Default 4 GiB cap, 30d retention.
	// Always-on; cheap. Addresses the JSONL rollup unbounded-growth
	// risk from the perf review.
	dw := diskwarden.New(diskwarden.Config{
		StateDir: cfg.Agent.StateDir, LogDir: cfg.Agent.LogDir, Log: log,
	})
	dw.Start(ctx)
	serviceStops = append(serviceStops, serviceStop{"disk-warden", func(context.Context) error { dw.Stop(); return nil }})
	log.Info("diskwarden enabled", "cap_bytes", 4<<30, "retention_days", 30)

	// GeoIP — best-effort country lookup. Loads operator CSV at
	// /var/lib/xhelix/geoip/country.csv plus the built-in seed
	// (RFC-1918, cloud-metadata, well-known anycast). Missing CSV =
	// only seed entries, Lookup returns ZZ/false for unmapped IPs.
	geoDB := geoip.NewInMemory()
	geoCSV := filepath.Join(cfg.Agent.StateDir, "geoip", "country.csv")
	entries := geoip.SeedEntries()
	if csvEntries, err := geoip.LoadCSVFile(geoCSV); err != nil {
		log.Warn("geoip CSV load failed", "path", geoCSV, "err", err)
	} else {
		entries = append(entries, csvEntries...)
		if len(csvEntries) > 0 {
			log.Info("geoip loaded", "csv_path", geoCSV, "csv_entries", len(csvEntries))
		}
	}
	geoDB.Load(entries)

	credBroker := loadCredBroker(log)
	// Bridge the daemon's emit closure into the fangate so cred-broker
	// denies / honey-touches land in the alert bus AND the takeover
	// planner (via plannerWiring.OnAlert which is wrapped inside emit).
	startFanGate(ctx, log, credBroker, cfg.Credbroker.Plaintext, func(a interface{}) {
		if ma, ok := a.(model.Alert); ok && emit != nil {
			emit(ma)
		}
	})
	apiSrv.RegisterHandler("credbroker.history", func(_ context.Context, _ json.RawMessage) (any, error) {
		hist := credBroker.History()
		out := make([]map[string]any, 0, len(hist))
		for _, r := range hist {
			out = append(out, map[string]any{
				"time":        r.Time,
				"sealed_path": r.SealedPath,
				"class":       r.Class,
				"outcome":     r.Outcome,
				"pid":         r.PID,
				"comm":        r.Comm,
				"image":       r.Image,
				"uid":         r.UID,
				"reason":      r.Reason,
			})
		}
		return map[string]any{"records": out}, nil
	})
	apiSrv.RegisterHandler("integrity.status", func(_ context.Context, _ json.RawMessage) (any, error) {
		if integrityVerifier == nil {
			return map[string]any{"enabled": false}, nil
		}
		total, _ := integrityBaseline.Count()
		per, _ := integrityBaseline.PerSource()
		perOut := map[string]int{}
		for k, v := range per {
			perOut[string(k)] = v
		}
		s := integrityVerifier.Stats()
		dbPath := cfg.Integrity.BaselineDB
		if dbPath == "" {
			dbPath = filepath.Join(cfg.Agent.StateDir, "integrity-baseline.db")
		}
		return map[string]any{
			"enabled":     true,
			"mode":        cfg.Integrity.Mode,
			"baseline_db": dbPath,
			"total_rows":  total,
			"per_source":  perOut,
			"verifier": map[string]uint64{
				"baseline_matched": s.BaselineMatched,
				"hash_mismatched":  s.HashMismatched,
				"tofu_accepted":    s.TOFUAccepted,
				"upgrade_recovers": s.UpgradeRecovers,
				"errors":           s.Errors,
			},
		}, nil
	})
	apiSrv.RegisterHandler("integrity.verify", func(_ context.Context, raw json.RawMessage) (any, error) {
		if integrityBaseline == nil {
			return nil, fmt.Errorf("integrity verifier not enabled")
		}
		var req struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		row, found, err := integrityBaseline.Lookup(req.Path)
		if err != nil {
			return nil, err
		}
		hash, _, _, hErr := integrity.HashFile(req.Path, integrity.DefaultMaxFileSize)
		if hErr != nil {
			return nil, hErr
		}
		out := map[string]any{
			"match":           found && row.SHA256 == hash,
			"baseline_sha256": row.SHA256,
			"current_sha256":  hash,
			"source":          string(row.Source),
			"package":         row.Package,
		}
		if !found {
			out["match"] = false
			out["reason"] = "not in baseline"
		} else if row.SHA256 != hash {
			out["reason"] = "SHA-256 mismatch"
		}
		return out, nil
	})
	apiSrv.RegisterHandler("integrity.refresh_recent", func(_ context.Context, _ json.RawMessage) (any, error) {
		if integrityVerifier == nil {
			return map[string]any{"refreshed": 0}, nil
		}
		integrityVerifier.InvalidateCache()
		// Touch the critical paths — the Verify path will re-hash anything
		// modified. We don't bulk-rehash; lazy refresh is correct.
		return map[string]any{"refreshed": 0, "note": "cache invalidated; next execve re-hashes per path"}, nil
	})
	apiSrv.RegisterHandler("integrity.rebuild", func(_ context.Context, _ json.RawMessage) (any, error) {
		if integrityBaseline == nil {
			return nil, fmt.Errorf("integrity verifier not enabled")
		}
		pr, err := integrity.Build(ctx, integrityBaseline, integrity.WalkOptions{
			Paths: cfg.Integrity.Paths, Log: log,
		})
		if err != nil {
			return nil, err
		}
		if integrityVerifier != nil {
			integrityVerifier.InvalidateCache()
		}
		return map[string]any{
			"files_hashed": pr.FilesHashed,
			"bytes_hashed": pr.BytesHashed,
		}, nil
	})
	apiSrv.RegisterHandler("tui.alerts_recent", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Limit       int    `json:"limit"`
			MinSeverity string `json:"min_severity"`
			RuleFilter  string `json:"rule_filter"`
		}
		_ = json.Unmarshal(raw, &req)
		if req.Limit <= 0 {
			req.Limit = 100
		}
		snap := alertRing.Snapshot()
		// Newest first.
		out := make([]map[string]any, 0, len(snap))
		for i := len(snap) - 1; i >= 0 && len(out) < req.Limit; i-- {
			a := snap[i]
			if req.RuleFilter != "" && !strings.Contains(a.RuleID, req.RuleFilter) {
				continue
			}
			out = append(out, map[string]any{
				"time":     a.Event.Time.Unix(),
				"severity": a.Event.Severity.String(),
				"rule_id":  a.RuleID,
				"reason":   a.Reason,
				"sensor":   a.Event.Sensor,
				"pid":      a.Event.PID,
				"comm":     a.Event.Comm,
				"image":    a.Event.Image,
				"tags":     compactTags(a.Event.Tags),
				"class":    a.Class,
				"action":   a.Action,
			})
		}
		return map[string]any{"alerts": out, "total": len(snap)}, nil
	})
	apiSrv.RegisterHandler("tui.alert_detail", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Index int `json:"index"` // index from snapshot (newest=0)
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		snap := alertRing.Snapshot()
		if len(snap) == 0 {
			return nil, fmt.Errorf("ring empty")
		}
		idx := len(snap) - 1 - req.Index
		if idx < 0 || idx >= len(snap) {
			return nil, fmt.Errorf("index out of range")
		}
		a := snap[idx]
		// Causal chain from ProcTree.
		chain := make([]map[string]any, 0, len(a.Event.ProcTree))
		for _, n := range a.Event.ProcTree {
			chain = append(chain, map[string]any{
				"pid":   n.PID,
				"uid":   n.UID,
				"comm":  n.Comm,
				"image": n.Image,
				"argv":  n.Argv,
			})
		}
		return map[string]any{
			"time":     a.Event.Time.Unix(),
			"severity": a.Event.Severity.String(),
			"rule_id":  a.RuleID,
			"reason":   a.Reason,
			"sensor":   a.Event.Sensor,
			"pid":      a.Event.PID,
			"comm":     a.Event.Comm,
			"image":    a.Event.Image,
			"all_tags": a.Event.Tags,
			"chain":    chain,
			"action":   a.Action,
			"class":    a.Class,
		}, nil
	})
	apiSrv.RegisterHandler("tui.lineage_detail", func(_ context.Context, raw json.RawMessage) (any, error) {
		if egressObs == nil {
			return map[string]any{"enabled": false}, nil
		}
		var req struct {
			Lineage uint64 `json:"lineage"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		snaps := egressObs.Snapshot(egressmon.LineageID(req.Lineage))
		if len(snaps) == 0 {
			return map[string]any{"enabled": true, "found": false}, nil
		}
		s := snaps[0]
		byClass := map[string]int{}
		for k, v := range s.ByClass {
			byClass[string(k)] = v
		}
		bytesByClass := map[string]uint64{}
		for k, v := range s.BytesOutByClass {
			bytesByClass[string(k)] = v
		}
		// Top destinations by bytes_out for this lineage.
		type kv struct {
			Key   string `json:"dest"`
			Bytes uint64 `json:"bytes_out"`
		}
		dests := make([]kv, 0, len(s.BytesOutByDest))
		for k, v := range s.BytesOutByDest {
			dests = append(dests, kv{Key: k, Bytes: v})
		}
		// Sort top-15.
		for i := 0; i < len(dests); i++ {
			for j := i + 1; j < len(dests); j++ {
				if dests[j].Bytes > dests[i].Bytes {
					dests[i], dests[j] = dests[j], dests[i]
				}
			}
		}
		if len(dests) > 15 {
			dests = dests[:15]
		}
		sample := make([]map[string]any, 0, len(s.RecentSample))
		for _, o := range s.RecentSample {
			sample = append(sample, map[string]any{
				"at":    o.At.Unix(),
				"ip":    o.IP.String(),
				"sni":   o.SNI,
				"port":  o.Port,
				"class": string(o.Class),
			})
		}
		return map[string]any{
			"enabled":            true,
			"found":              true,
			"lineage":            req.Lineage,
			"app_id":             s.AppID,
			"app_kind":           s.AppKind,
			"total_connects":     s.TotalConnects,
			"total_bytes_out":    s.TotalBytesOut,
			"by_class":           byClass,
			"bytes_out_by_class": bytesByClass,
			"top_dests":          dests,
			"unique_dests":       s.UniqueDests,
			"unique_unknown":     s.UniqueUnknown,
			"first_unknown_at":   s.FirstUnknownAt.Unix(),
			"first_intel_bad":    s.FirstIntelBadAt.Unix(),
			"last_connect":       s.LastConnect.Unix(),
			"recent_sample":      sample,
		}, nil
	})
	apiSrv.RegisterHandler("tui.dest_detail", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			IP    string `json:"ip"`
			Hours int    `json:"hours"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if req.Hours <= 0 {
			req.Hours = 24
		}
		ip := net.ParseIP(req.IP)
		if ip == nil {
			return nil, fmt.Errorf("invalid ip")
		}
		out := map[string]any{"ip": req.IP}
		// Timeseries (in/out) — from ipTS.
		if ipTS != nil {
			until := time.Now()
			since := until.Add(-time.Duration(req.Hours) * time.Hour)
			points, _ := ipTS.Series(ip, since, until)
			pts := make([]map[string]any, 0, len(points))
			for _, p := range points {
				pts = append(pts, map[string]any{
					"bucket_ts": p.BucketTs.Unix(),
					"bytes_out": p.BytesOut,
					"bytes_in":  p.BytesIn,
				})
			}
			out["points"] = pts
		}
		// Talkers — which lineages have this IP in their stats.
		var talkers []map[string]any
		if egressObs != nil {
			for _, s := range egressObs.Snapshot(0) {
				if b, ok := s.BytesOutByDest[req.IP]; ok {
					talkers = append(talkers, map[string]any{
						"lineage":   uint64(s.LineageID),
						"app_id":    s.AppID,
						"bytes_out": b,
					})
				}
			}
		}
		out["talkers"] = talkers
		// Intel verdict pending — intel manager lives inside dispatch.
		// Re-wired in next iteration; for now omit.
		out["intel_bad"] = false
		// GeoIP country lookup (best-effort, "" if no entry).
		if res, ok := geoDB.Lookup(req.IP); ok {
			out["country"] = res.Country
			if res.ASNOrg != "" {
				out["asn_org"] = res.ASNOrg
			}
		}
		return out, nil
	})
	apiSrv.RegisterHandler("tui.api_recent", func(_ context.Context, raw json.RawMessage) (any, error) {
		// Per-API breakdown: scans HotStore SSL_read events that have
		// http_request_line + http_host tags, aggregates by
		// (host, method, path). Returns top-N rows by count.
		var req struct {
			Limit int    `json:"limit"`
			Host  string `json:"host"` // optional filter
		}
		_ = json.Unmarshal(raw, &req)
		if req.Limit <= 0 {
			req.Limit = 200
		}
		// We scan recent events from any of the eBPF SSL sensors.
		evs, err := hot.RecentBySensor(context.Background(), "ebpf", 5000)
		if err != nil {
			return nil, err
		}
		type key struct {
			Host, Method, Path string
		}
		type val struct {
			Count  int
			LastTs int64
			PIDs   map[uint32]struct{}
		}
		agg := map[key]*val{}
		for _, e := range evs {
			line := e.Tags["http_request_line"]
			host := e.Tags["http_host"]
			if line == "" {
				continue
			}
			// Parse "METHOD path HTTP/1.x"
			fs := strings.Fields(line)
			if len(fs) < 2 {
				continue
			}
			method := fs[0]
			path := fs[1]
			// Truncate paths so query strings don't explode the cardinality.
			if i := strings.IndexByte(path, '?'); i >= 0 {
				path = path[:i] + "?…"
			}
			if len(path) > 80 {
				path = path[:80] + "…"
			}
			if req.Host != "" && host != req.Host {
				continue
			}
			k := key{Host: host, Method: method, Path: path}
			v := agg[k]
			if v == nil {
				v = &val{PIDs: map[uint32]struct{}{}}
				agg[k] = v
			}
			v.Count++
			if t := e.Time.Unix(); t > v.LastTs {
				v.LastTs = t
			}
			v.PIDs[e.PID] = struct{}{}
		}
		// Materialise + sort by count desc.
		type row struct {
			Host   string `json:"host"`
			Method string `json:"method"`
			Path   string `json:"path"`
			Count  int    `json:"count"`
			Pids   int    `json:"pids"`
			LastTs int64  `json:"last_ts"`
		}
		rows := make([]row, 0, len(agg))
		for k, v := range agg {
			rows = append(rows, row{
				Host: k.Host, Method: k.Method, Path: k.Path,
				Count: v.Count, Pids: len(v.PIDs), LastTs: v.LastTs,
			})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].Count > rows[j].Count })
		if len(rows) > req.Limit {
			rows = rows[:req.Limit]
		}
		return map[string]any{"rows": rows, "total_keys": len(agg)}, nil
	})
	apiSrv.RegisterHandler("tui.dns_recent", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Limit int `json:"limit"`
		}
		_ = json.Unmarshal(raw, &req)
		if req.Limit <= 0 {
			req.Limit = 100
		}
		evs, err := hot.RecentBySensor(context.Background(), "dnsresolver", req.Limit)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(evs))
		for _, e := range evs {
			out = append(out, map[string]any{
				"time":    e.Time.Unix(),
				"pid":     e.PID,
				"comm":    e.Comm,
				"qname":   e.Tags["qname"],
				"qtype":   e.Tags["qtype"],
				"answers": e.Tags["dns_answers"],
			})
		}
		return map[string]any{"queries": out}, nil
	})
	apiSrv.RegisterHandler("tui.history_by_pid", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			PID   uint32 `json:"pid"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if req.Limit <= 0 {
			req.Limit = 200
		}
		evs, err := hot.RecentByPID(context.Background(), req.PID, req.Limit)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(evs))
		for _, e := range evs {
			tagsCompact := map[string]string{}
			for _, k := range []string{"dst_ip", "dst_port", "sni", "http_host", "argv", "kind", "outbound", "dir", "bytes", "qname", "dns_answers", "dest_class"} {
				if v := e.Tags[k]; v != "" {
					tagsCompact[k] = v
				}
			}
			out = append(out, map[string]any{
				"time":   e.Time.Unix(),
				"sensor": e.Sensor,
				"rule":   e.Rule,
				"comm":   e.Comm,
				"image":  e.Image,
				"tags":   tagsCompact,
			})
		}
		return map[string]any{"events": out}, nil
	})
	apiSrv.RegisterHandler("egress.ip_timeseries", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			IP    string `json:"ip"`
			Hours int    `json:"hours"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if ipTS == nil {
			return map[string]any{"enabled": false}, nil
		}
		if req.Hours <= 0 {
			req.Hours = 24
		}
		ip := net.ParseIP(req.IP)
		if ip == nil {
			return nil, fmt.Errorf("invalid ip %q", req.IP)
		}
		until := time.Now()
		since := until.Add(-time.Duration(req.Hours) * time.Hour)
		points, err := ipTS.Series(ip, since, until)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(points))
		for _, p := range points {
			out = append(out, map[string]any{
				"bucket_ts": p.BucketTs.Unix(),
				"bytes_out": p.BytesOut,
				"bytes_in":  p.BytesIn,
			})
		}
		return map[string]any{"enabled": true, "ip": req.IP, "points": out}, nil
	})
	apiSrv.RegisterHandler("egress.top_ips", func(_ context.Context, raw json.RawMessage) (any, error) {
		if ipTS == nil {
			return map[string]any{"enabled": false}, nil
		}
		var req struct {
			Hours int `json:"hours"`
			Top   int `json:"top"`
		}
		_ = json.Unmarshal(raw, &req)
		if req.Hours <= 0 {
			req.Hours = 24
		}
		until := time.Now()
		since := until.Add(-time.Duration(req.Hours) * time.Hour)
		top, err := ipTS.TopIPs(since, until, req.Top)
		if err != nil {
			return nil, err
		}
		rows := make([]map[string]any, 0, len(top))
		for _, s := range top {
			rows = append(rows, map[string]any{
				"ip": s.IP, "bytes_out": s.BytesOut, "bytes_in": s.BytesIn,
			})
		}
		return map[string]any{"enabled": true, "top": rows}, nil
	})
	apiSrv.RegisterHandler("egress.block", func(_ context.Context, raw json.RawMessage) (any, error) {
		if banner == nil {
			return map[string]any{"ok": false, "error": "netban disabled — set netban.enabled=true"}, nil
		}
		var req struct {
			Dest   string `json:"dest"`
			Reason string `json:"reason"`
			CIDR   bool   `json:"cidr"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if req.CIDR {
			return nil, fmt.Errorf("CIDR blocking via Banner not supported yet; v1 only single-IP")
		}
		ip := net.ParseIP(req.Dest)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP: %q", req.Dest)
		}
		if err := banner.Ban(ip, req.Reason, 0); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "banned": ip.String(), "reason": req.Reason}, nil
	})
	apiSrv.RegisterHandler("egress.deep_observe", func(_ context.Context, raw json.RawMessage) (any, error) {
		// v1: deep-observe is a marker the operator sets; sensor-side
		// elevation lands in P-EGRESS.M2. We record it in the daemon
		// state for visibility but don't change observer behaviour.
		var req struct {
			Dest   string `json:"dest"`
			Port   uint16 `json:"port"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		log.Info("egress.deep_observe marker recorded (sensor elevation in M2)",
			"dest", req.Dest, "port", req.Port, "reason", req.Reason)
		return map[string]any{"ok": true, "dest": req.Dest, "port": req.Port,
			"note": "marker recorded; sensor-side elevation lands in P-EGRESS.M2"}, nil
	})
	apiSrv.RegisterHandler("egress.observe", func(_ context.Context, raw json.RawMessage) (any, error) {
		if egressObs == nil {
			return map[string]any{"enabled": false}, nil
		}
		var req struct {
			Lineage uint64 `json:"lineage"`
		}
		_ = json.Unmarshal(raw, &req)
		snaps := egressObs.Snapshot(egressmon.LineageID(req.Lineage))
		out := make([]map[string]any, 0, len(snaps))
		for _, s := range snaps {
			byClass := map[string]int{}
			for k, v := range s.ByClass {
				byClass[string(k)] = v
			}
			sample := make([]map[string]any, 0, len(s.RecentSample))
			for _, o := range s.RecentSample {
				sample = append(sample, map[string]any{
					"at":    o.At,
					"ip":    o.IP.String(),
					"sni":   o.SNI,
					"port":  o.Port,
					"class": string(o.Class),
				})
			}
			out = append(out, map[string]any{
				"lineage":          uint64(s.LineageID),
				"app_id":           s.AppID,
				"app_kind":         s.AppKind,
				"total_connects":   s.TotalConnects,
				"total_bytes_out":  s.TotalBytesOut,
				"by_class":         byClass,
				"unique_dests":     s.UniqueDests,
				"unique_unknown":   s.UniqueUnknown,
				"last_connect":     s.LastConnect,
				"first_unknown_at": s.FirstUnknownAt,
				"first_intel_bad":  s.FirstIntelBadAt,
				"recent_sample":    sample,
			})
		}
		return map[string]any{"enabled": true, "lineages": out}, nil
	})
	apiSrv.RegisterHandler("credbroker.contracts", func(_ context.Context, _ json.RawMessage) (any, error) {
		set := credBroker.AppContracts()
		if set == nil {
			return map[string]any{"contracts": []any{}}, nil
		}
		out := make([]map[string]any, 0)
		for _, c := range set.Contracts() {
			out = append(out, map[string]any{
				"name":                c.Name,
				"binary":              c.Binary,
				"sha256_pin":          c.SHA256Pin,
				"parent_shape":        c.ParentShape,
				"allowed_credentials": c.AllowedCredentials,
				"purpose":             c.Purpose,
				"max_opens_per_min":   c.MaxOpensPerMin,
			})
		}
		return map[string]any{"contracts": out}, nil
	})
	apiSrv.RegisterHandler("credbroker.decide", func(_ context.Context, raw json.RawMessage) (any, error) {
		// LocalAPI entry-point used by USG.2 kernel hook OR by
		// xhelixctl when an operator-attested unseal is needed.
		// USG.1b: accepts (sealed_path, requesting PID, optional
		// lineage), returns Outcome + reason. Plaintext is NOT
		// returned over LocalAPI by design — callers wanting
		// plaintext use xhelixctl credbroker unseal --force on
		// the host where the master key lives. USG.2 changes
		// this: kernel hook will receive plaintext via a separate
		// trusted FD channel, not via LocalAPI JSON.
		var req struct {
			SealedPath string                   `json:"sealed_path"`
			PID        uint32                   `json:"pid"`
			Lineage    []credbroker.LineageNode `json:"lineage"`
			Reason     string                   `json:"reason"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		sf, err := credbroker.ReadSealed(req.SealedPath)
		if err != nil {
			return nil, err
		}
		res := credBroker.Decide(sf, credbroker.Request{
			SealedPath: req.SealedPath,
			PID:        req.PID,
			Lineage:    req.Lineage,
			Reason:     req.Reason,
		})
		// Return outcome + reason but never plaintext over the API.
		return map[string]any{
			"outcome": res.Outcome,
			"reason":  res.Reason,
			"audit":   res.Audit,
		}, nil
	})
	log.Info("credbroker LocalAPI handlers registered")
	registerFoundationHandlers(apiSrv, foundation)
	if err := apiSrv.Start(ctx); err != nil {
		log.Warn("LocalAPI failed to start", "err", err)
	} else {
		log.Info("LocalAPI listening", "socket", apiSock)
	}

	// Threat intel
	var intelMgr *intel.Manager
	if cfg.Intel.Enabled {
		intelMgr = intel.NewManager(intel.DefaultFeeds, filepath.Join(cfg.Agent.StateDir, "intel"), log)
		intelligenceGate.manager.Store(intelMgr)
		// Seed with baked-in static IOCs (Megalodon C2, TeamTNT
		// cryptominer infra, Outlaw, etc.) so outbound_to_known_bad
		// fires on day-1 without waiting for the Spamhaus feed to
		// refresh. Operator-overridable via /etc/xhelix/iocs.yaml.
		for _, source := range []struct{ name, path string }{
			{"static:operator", "/etc/xhelix/iocs.yaml"},
			{"static:packaged", "/usr/share/xhelix/ruleset/iocs/static.yaml"},
		} {
			indicators, err := intel.LoadStaticIndicators(source.path)
			if err != nil {
				intelMgr.RecordSourceFailure(source.name)
				log.Warn("ioc load failed", "path", source.path, "err", err)
				continue
			}
			added, hashes, err := intelMgr.ImportStaticIndicators(source.name, indicators)
			if err != nil {
				intelMgr.RecordSourceFailure(source.name)
				log.Warn("IOC policy unavailable", "path", source.path, "err", err)
				continue
			}
			if indicators.Present {
				log.Info("static iocs seeded", "path", source.path, "added", added, "hashes", hashes)
			}
		}
		intelMgr.Start(ctx)
		if baselineScorer != nil {
			if n, err := baselineScorer.LoadBaseline(time.Now().UTC()); err != nil {
				log.Warn("baseline scorer intelligence-qualified load failed", "err", err)
			} else {
				log.Info("baseline scorer intelligence-qualified history loaded", "binaries_learned", n)
			}
		}
		serviceStops = append(serviceStops, serviceStop{"intel-manager", intelMgr.Shutdown})
		log.Info("threat intel started")
	}

	// Required intelligence is initialized before the native health fence.
	if nativePolicy != nil {
		if learningControl == nil {
			return fmt.Errorf("native release requires initialized persistent behavior incident control")
		}
		nativeRelease, err = openNativeReleaseRuntime(ctx, nativePolicy, nativeReleaseDeps{
			Emit:    emit,
			Journal: durableAlerts, Workloads: workloadRegistry,
			Sources: nativeBehaviorHealthSources(learningControl, intelligenceGate.Check),
			BeforeListen: func(authority *nativecontrol.Store) error {
				nativeAuthority.Store(authority)
				return syncNativeLearningRestrictions(learningControl, authority)
			},
			WithBehaviorAdmission:        nativeBehaviorAdmission(learningControl, nativeAuthority.Load),
			WithReplicaBehaviorAdmission: nativeReplicaBehaviorAdmission(learningControl, nativeAuthority.Load),
		})
		if nativeRelease != nil {
			serviceStops = append(serviceStops, serviceStop{"native-release", nativeRelease.Close})
			stateDir := cfg.Agent.StateDir
			if stateDir == "" {
				stateDir = "/var/lib/xhelix"
			}
			bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				return fmt.Errorf("native egress receipt boot identity: %w", err)
			}
			if err := nativeRelease.openEgressAdmissionLedger(filepath.Join(stateDir, "native-egress-admissions.json"), strings.TrimSpace(string(bootID))); err != nil {
				return fmt.Errorf("native egress receipt ledger: %w", err)
			}
		}
		if err != nil {
			return fmt.Errorf("native release initialization: %w", err)
		}
		log.Info("native release initialized with protected authority and confinement; permission requires a current signed ownership lease")
	}

	// YARA scanner
	var yaraScanner *yara.Scanner
	if cfg.YARA.Enabled {
		yaraScanner = yara.NewScanner(cfg.YARA.RulesDir, log)
		log.Info("yara scanner configured", "enabled", yaraScanner.Enabled())
	}

	// SBOM baseline
	var sbomBaseline *sbom.Baseline
	if cfg.SBOM.Enabled {
		path := cfg.SBOM.BaselinePath
		if path == "" {
			path = filepath.Join(cfg.Agent.StateDir, "sbom.json")
		}
		var err error
		sbomBaseline, err = sbom.NewBaseline(path)
		if err != nil {
			log.Warn("sbom baseline load failed", "err", err)
		} else {
			if err := sbomBaseline.Scan(); err != nil {
				log.Warn("sbom initial scan failed", "err", err)
			} else {
				log.Info("sbom baseline scanned")
			}
		}
	}

	// ML anomaly detector
	var mlDetector *ml.AnomalyDetector
	if cfg.ML.Enabled {
		mlDetector = ml.NewDetector(cfg.ML.Window, cfg.ML.Threshold)
		log.Info("ml anomaly detector configured")
	}

	// Image cache
	var imgCache *imagecache.Cache
	if cfg.Sensors.EBPF.Enabled {
		var cacheErr error
		imgCache, cacheErr = imagecache.OpenWithInventory(filepath.Join(cfg.Agent.StateDir, "images.db"), foundation.EngineResources)
		if cacheErr != nil {
			log.Error("image cache unavailable; executable attribution will fail closed", "err", cacheErr)
		}
		if imgCache != nil {
			defer func() { stopBackground(); _ = imgCache.Close() }()
		}
	}

	// Forensics chain
	witnessChainConfig(cfgAudit)
	var forensicsChain *chain.Chain
	var chainMirrorPusher *chainmirror.Pusher
	chainMirrorClosed := false
	approvalMirrorReady := false
	mirrorHost, _ := os.Hostname()
	mirrorAlert := func(reason string, gap uint64) {
		if len(reason) > 1024 {
			reason = reason[:1024]
		}
		log.Error("off-host forensics mirror degraded", "reason", reason, "queued_or_dropped", gap)
		bus.Send(model.Alert{
			RuleID: "selfcheck.chain_mirror_unavailable",
			Reason: reason,
			Mode:   model.ModeDetect,
			Event: model.Event{
				Time: time.Now().UTC(), Host: mirrorHost, Sensor: "selfcheck.chain_mirror", Severity: model.SeverityHigh,
				Tags: map[string]string{"check": "off_host_chain_mirror", "queue_or_drop_count": strconv.FormatUint(gap, 10)},
			},
		})
	}
	closeChainMirror := func() {
		if chainMirrorPusher == nil || chainMirrorClosed {
			return
		}
		chainMirrorClosed = true
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer closeCancel()
		if err := chainMirrorPusher.Close(closeCtx); err != nil {
			mirrorAlert("mirror shutdown could not confirm all admitted manifests: "+err.Error(), uint64(chainMirrorPusher.Stats().QueueLen))
		}
	}
	if cfg.Chain.Enabled {
		chainDir := cfg.Chain.Dir
		if chainDir == "" {
			chainDir = filepath.Join(cfg.Agent.StateDir, "chain")
		}
		keyPath := cfg.Chain.KeyPath
		if keyPath == "" {
			keyPath = filepath.Join(cfg.Agent.StateDir, "chain.key")
		}
		privKey, err := loadOrGenerateEd25519Key(keyPath)
		if err != nil {
			log.Warn("chain key load failed", "err", err)
		} else {
			forensicsChain, err = chain.New(chainDir, privKey)
			if err != nil {
				log.Warn("chain init failed", "err", err)
			} else {
				// Cap chain growth. Operator can override via
				// cfg.Chain.MaxBatches; default 2000 covers ~6-12h
				// at typical event rate, prevents unbounded disk hog
				// (root cause of /var/lib/xhelix/chain 20GB on
				// 2026-05-24 incident).
				maxBatches := cfg.Chain.MaxBatches
				if maxBatches <= 0 {
					maxBatches = 2000
				}
				forensicsChain.MaxBatches = maxBatches
				// Byte cap (default 1 GiB): the batch-count cap alone is
				// several GB on a busy host.
				forensicsChain.MaxBytes = cfg.Chain.MaxBytes
				if cfg.Chain.AdoptUnanchoredPrefix {
					log.Warn("chain.adopt_unanchored_prefix is deprecated and ignored; use `xhelix-verify adopt` offline, once")
				}
				if every := cfg.Chain.AnchorEvery; every >= 0 {
					if every == 0 {
						every = 60
					}
					if anchor, aerr := chain.SyslogAnchor("xhelix-chain"); aerr != nil {
						log.Warn("chain head anchor (syslog) unavailable", "err", aerr)
					} else {
						forensicsChain.AnchorEvery, forensicsChain.Anchor = uint64(every), anchor
					}
				}
				if forensicsChain.MaxBytes <= 0 {
					forensicsChain.MaxBytes = 1 << 30
				}
				if mirrorCfg := cfg.Chain.Mirror; mirrorCfg.URL != "" {
					if strings.TrimSpace(mirrorCfg.HostID) == "" {
						mirrorAlert("off-host chain mirror is configured without an explicit host_id", 0)
					} else {
						chainMirrorPusher, err = chainmirror.New(chainmirror.Config{
							URL: mirrorCfg.URL, HostID: mirrorCfg.HostID, ClientCert: mirrorCfg.ClientCert,
							ClientKey: mirrorCfg.ClientKey, CABundle: mirrorCfg.CABundle, Timeout: mirrorCfg.Timeout,
							MaxQueue: mirrorCfg.MaxQueue, MaxInFlight: mirrorCfg.MaxInFlight,
						}, mirrorAlert)
						if err != nil {
							chainMirrorPusher = nil
							mirrorAlert("off-host chain mirror configuration failed: "+err.Error(), 0)
						} else {
							maxEntries := mirrorCfg.MaxOutboxEntries
							if maxEntries <= 0 {
								maxEntries = 4096
							}
							maxBytes := mirrorCfg.MaxOutboxBytes
							if maxBytes <= 0 {
								maxBytes = 64 << 20
							}
							stateRoot, stateErr := filepath.Abs(cfg.Agent.StateDir)
							chainRoot, chainErr := filepath.Abs(chainDir)
							var outbox *chainmirror.Outbox
							var outboxErr error
							if mirrorCfg.MaxOutboxEntries < 0 || mirrorCfg.MaxOutboxBytes < 0 {
								outboxErr = errors.New("chain mirror outbox limits cannot be negative")
							} else if strings.TrimSpace(cfg.Agent.StateDir) == "" {
								outboxErr = errors.New("chain mirror requires an explicit trusted agent state directory")
							} else if stateErr != nil {
								outboxErr = stateErr
							} else if chainErr != nil {
								outboxErr = chainErr
							} else if rel, relErr := filepath.Rel(stateRoot, chainRoot); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
								outboxErr = errors.New("chain mirror outbox must reside under the configured private agent state directory")
							} else {
								outbox, outboxErr = chainmirror.OpenOutboxWithInventory(filepath.Join(chainRoot, "mirror-outbox"), privKey, maxEntries, maxBytes, foundation.EngineResources)
							}
							if outboxErr == nil {
								outboxErr = chainMirrorPusher.EnableOutbox(outbox)
							}
							if outboxErr != nil {
								mirrorAlert("off-host chain mirror durable outbox unavailable: "+outboxErr.Error(), 0)
								chainMirrorPusher = nil
							} else {
								retained, replayErr := forensicsChain.RetainedBatches()
								mirrorReplaySafe := replayErr == nil
								if replayErr != nil {
									chainMirrorPusher.NoteGap("retained local chain cannot be reconciled with mirror outbox: "+replayErr.Error(), 1)
								} else {
									checkpoint, checkpointHash := outbox.Checkpoint()
									if len(retained) == 0 && outbox.HasDurableHistory() {
										chainMirrorPusher.NoteGap("local chain files are empty while durable mirror history exists; refusing sequence reset", 1)
										mirrorReplaySafe = false
									}
									if len(retained) > 0 && retained[0].Header.BatchID+1 > checkpoint+1 {
										for seq := checkpoint + 1; seq < retained[0].Header.BatchID+1; seq++ {
											if !outbox.Covers(seq) {
												chainMirrorPusher.NoteGap("local chain rotation removed batches not covered by the durable mirror outbox or receipt checkpoint", 1)
											}
										}
									}
									if len(retained) > 0 && retained[0].Header.BatchID > 0 {
										prevSeq := retained[0].Header.BatchID
										expected, ok := outbox.HashAt(prevSeq)
										actual := hex.EncodeToString(retained[0].Header.PrevHash[:])
										if !ok {
											chainMirrorPusher.NoteGap("retained chain predecessor hash is unavailable from the durable mirror outbox/checkpoint", 1)
										} else if expected != actual {
											chainMirrorPusher.NoteGap("retained chain predecessor hash conflicts with the durable mirror record", 1)
											mirrorReplaySafe = false
										}
									}
									if len(retained) > 0 && checkpoint > retained[len(retained)-1].Header.BatchID+1 {
										chainMirrorPusher.NoteGap("durable mirror checkpoint is ahead of the local retained chain tail", checkpoint-(retained[len(retained)-1].Header.BatchID+1))
										mirrorReplaySafe = false
									}
									for _, batch := range retained {
										manifest, manifestErr := mirrorManifest(batch, mirrorCfg.HostID)
										if manifestErr != nil {
											chainMirrorPusher.NoteGap("retained chain batch could not be represented for mirror: "+manifestErr.Error(), 1)
											continue
										}
										if manifest.Sequence == checkpoint && manifest.HashHex != checkpointHash {
											chainMirrorPusher.NoteGap("local retained chain conflicts with the signed mirror receipt checkpoint", 1)
											mirrorReplaySafe = false
										}
										if outbox.IsCheckpointed(manifest.Sequence) || outbox.HasPending(manifest.Sequence) || outbox.HasAck(manifest.Sequence, manifest.HashHex) {
											continue
										}
										if err := outbox.Put(manifest); err != nil {
											chainMirrorPusher.NoteGap("retained chain batch could not enter durable mirror outbox: "+err.Error(), 1)
										}
									}
								}
								if mirrorReplaySafe {
									approvalMirrorReady = true
									forensicsChain.OnFinalized = func(batch chain.FinalizedBatch) {
										manifest, manifestErr := mirrorManifest(batch, mirrorCfg.HostID)
										if manifestErr != nil {
											mirrorAlert("finalized chain batch could not be represented for mirror: "+manifestErr.Error(), 0)
											return
										}
										chainMirrorPusher.Push(context.Background(), manifest)
									}
								} else {
									mirrorAlert("off-host mirror delivery for new local batches disabled because local sequence continuity is unverified", 1)
								}
								background.Go("forensics-chain-mirror-drain", func(ctx context.Context) {
									if err := chainMirrorPusher.Drain(ctx); err != nil && ctx.Err() == nil {
										mirrorAlert("startup off-host chain mirror replay failed: "+err.Error(), uint64(chainMirrorPusher.Stats().QueueLen))
									}
									ticker := time.NewTicker(30 * time.Second)
									defer ticker.Stop()
									for {
										select {
										case <-ctx.Done():
											return
										case <-ticker.C:
											if err := chainMirrorPusher.Drain(ctx); err != nil && ctx.Err() == nil {
												mirrorAlert("off-host chain mirror retry drain failed: "+err.Error(), uint64(chainMirrorPusher.Stats().QueueLen))
											}
										}
									}
								})
								log.Info("off-host chain mirror configured", "host_id", mirrorCfg.HostID)
							}
						}
					}
				}
				defer func() {
					stopBackground()
					if err := forensicsChain.Close(); err != nil {
						log.Error("final forensics chain flush failed", "err", err)
					}
					closeChainMirror()
				}()
				log.Info("forensics chain ready",
					"dir", chainDir, "max_batches", maxBatches)
			}
		}
	}

	// Self-check: the tamper-evident hash chain is a core integrity
	// guarantee, but it can be silently off — disabled in config (drift),
	// or enabled-but-failed-to-init (bad/missing key). It was dark for
	// ~3 weeks via config drift and nobody noticed (2026-06-19), because
	// a disabled chain logs nothing. Surface it loudly: a WARN AND a
	// hard_deny alert (classified in runtime_categories.yaml so the
	// verdict router can't suppress it) so "my own tamper-log is off"
	// reaches operators, not just an absent log line.
	if forensicsChain == nil {
		log.Warn("SELF-CHECK: tamper-evident chain is NOT active — events are not signed/hash-chained; offline tamper-verification is impossible",
			"chain_enabled", cfg.Chain.Enabled)
		bus.Send(model.Alert{
			RuleID: "selfcheck.chain_disabled",
			Reason: fmt.Sprintf("tamper-evident forensics chain is not running (chain.enabled=%v) — events are not signed/hash-chained, so offline tamper-evidence is unavailable", cfg.Chain.Enabled),
			Mode:   model.ModeDetect,
			Event: model.Event{
				Time:     time.Now().UTC(),
				Host:     func() string { h, _ := os.Hostname(); return h }(),
				Sensor:   "selfcheck",
				Severity: model.SeverityHigh,
				Tags: map[string]string{
					"check":         "tamper_chain",
					"chain_enabled": fmt.Sprintf("%v", cfg.Chain.Enabled),
				},
			},
		})
	}
	if cfg.Chain.Mirror.URL != "" && forensicsChain == nil {
		mirrorAlert("off-host mirror URL is configured but the local forensics chain did not start", 0)
	}

	// Event channel. Sized for bursts, not for sustained overload: vps1 shows
	// regular bursts of 500+ process creations a second (1500+ HIGH-priority
	// events a second) lasting several seconds, while the dispatch goroutine
	// keeps up on average (~70% of one core). At 4096 the LOW-priority
	// admission limit (75% of the channel) was reached within a couple of
	// seconds of such a burst and per-flow byte events were shed, which makes
	// the hour unusable for a shadow soak. The bound stays hard: at most this
	// many decoded events are held (worst case roughly 16 MB).
	events := make(chan model.Event, eventChannelCap)

	hostname, _ := os.Hostname()

	// SNI-required-for-TLS detector (P-SNI). Watches outbound
	// connects to TLS ports; flags any whose ClientHello carried no
	// SNI extension after EvalDelay. snicheck.Note() is called from
	// the pipeline on every net_connect event; evaluation runs in
	// a background ticker goroutine.
	var sniCheck *snicheck.Detector
	if cfg.SNICheck.Enabled {
		sniCheck = snicheck.New(connTable, events, snicheck.Config{
			Host:             hostname,
			EvalDelay:        cfg.SNICheck.EvalDelay,
			TLSPorts:         cfg.SNICheck.TLSPorts,
			AllowCIDRs:       cfg.SNICheck.AllowCIDRs,
			AllowReaderComms: cfg.SNICheck.AllowReaderComms,
		})
		sniCheck.Start(ctx)
		serviceStops = append(serviceStops, serviceStop{"sni-check", func(context.Context) error { sniCheck.Stop(); return nil }})
		log.Info("snicheck detector configured", "eval_delay", "800ms")
	}

	// Build sensor list
	var activeSensors []sensors.Sensor

	// Heartbeat sensor
	if cfg.Sensors.Heartbeat.Enabled {
		hb := heartbeat.New(cfg.Sensors.Heartbeat.Interval, hostname)
		activeSensors = append(activeSensors, hb)
		log.Info("heartbeat sensor configured")
	}

	// DPI sniffer (Phase F3) — out-of-band AF_PACKET listener that
	// parses TLS ClientHello and attaches the SNI directly to
	// connstate. Doesn't go through the event bus; lifecycle is
	// managed separately.
	// Scoped mode (sensors.ebpf.scope: workloads) replaces the host-wide reader
	// with sensors/dpiscoped, which captures only registered workloads (dpi_scoped.go).
	cfgAudit.Witness("sensors.dpi.enabled", "dpisensor.Start")
	cfgAudit.Witness("sensors.dpi.include_loopback", "dpisensor.New")
	scopedDPI, scopedDPIStop := startScopedDPI(ctx, cfg, log, connTable)
	if scopedDPIStop != nil {
		serviceStops = append(serviceStops, serviceStop{"dpi-scoped", scopedDPIStop})
	}
	if !scopedDPI {
		dpiSensor := dpisensor.New(dpisensor.Config{Logger: log, IncludeLoopback: cfg.Sensors.DPI.IncludeLoopback}, connTable)
		serviceStops = append(serviceStops, serviceStop{"dpi", dpiSensor.Shutdown})
		if !cfg.Sensors.DPI.Enabled {
			log.Info("dpi sniffer disabled by config (sensors.dpi.enabled=false)")
		} else if err := dpiSensor.Start(ctx); err != nil {
			log.Warn("dpi sensor disabled", "err", err)
		} else {
			unitSNICaptureSince.Store(time.Now().UnixNano())
			unitSNICaptureActive.Store(true) // Phase L3: empty SNI on a closed TLS flow is meaningful
			log.Info("dpi sniffer started (TLS ClientHello → SNI)")
			defer func() { _ = dpiSensor.Stop() }()
		}
	}

	// P2b-E: the FastCGI port set and the learn-request-chains switch reach
	// dispatch() through package state (set once, before any pipeline exists).
	requestFCGIConfig.ports = cfg.Sensors.FCGI.FCGIPorts()
	fcCfg := cfg.Sensors.FileChain
	fileChainConfig.Store(&fcCfg)
	requestFCGIConfig.learnChains = cfg.WorkflowChain.LearnRequestChains
	dedupeConnectOff.Store(!cfg.Pipeline.DedupeConnect)
	requestFCGIConfig.clientExes = cfg.Sensors.FCGI.FCGIClientExeList()
	requestFCGIConfig.pendingTTL = cfg.Sensors.FCGI.FCGIPendingTTL()

	// eBPF sensor
	if cfg.Sensors.EBPF.Enabled {
		badIPs := []string{}
		if intelMgr != nil {
			for _, ip := range intelMgr.BadIPs() {
				badIPs = append(badIPs, ip.String())
			}
		}
		scopeSlices, err := ebpfScopeSlices(cfg.Sensors.EBPF.Scope, log)
		if err != nil {
			return err
		}
		// Set before dispatch() builds the pipeline (same pattern as the FCGI
		// settings above): host events carry no actor when scoped.
		attributionBlind.Store(cfg.Sensors.EBPF.Scope == "workloads")
		cfgAudit.Witness("sensors.ebpf.scope", "ebpfsensor.New")
		ebpfCfg := ebpfsensor.Config{
			ScopeSlices:    scopeSlices,
			RingbufSizeMB:  cfg.Sensors.EBPF.RingbufSizeMB,
			WatchPaths:     cfg.Sensors.FIM.WatchPaths,
			BadIPs:         badIPs,
			SelfPID:        uint32(os.Getpid()),
			DeepCapture:    cfg.Sensors.EBPF.DeepCapture,
			DNSCapture:     cfg.Sensors.DNSCapture.Enabled,
			DNSRatePerCPU:  cfg.Sensors.DNSCapture.RatePerCPU,
			FCGIPorts:      cfg.Sensors.FCGI.FCGIPorts(),
			FCGIUnixPaths:  cfg.Sensors.FCGI.FCGIUnixPathList(),
			FCGIWorkerExes: cfg.Sensors.FCGI.FCGIWorkerExeList(),
			FileChain: ebpfsensor.FileChainConfig{Enabled: cfg.Sensors.FileChain.Enabled,
				MaxAge: cfg.Sensors.FileChain.FileChainMaxAge(), ClassDirs: cfg.Sensors.FileChain.FileChainClassList(),
				ReaderExeGlobs: filechain.ReaderGlobs(cfg.Sensors.FileChain.ReaderExes)},
		}
		ebpf := ebpfsensor.New(ebpfCfg)
		activeSensors = append(activeSensors, ebpf)
		// Phase L2.5 PID-attributed DNS capture (observe-only). The tracker
		// consumes ebpf.dns events in the pipeline; the monitor turns any
		// capture loss into a dns_attribution blank.
		if cfg.Sensors.DNSCapture.Enabled {
			tr := newDNSCaptureTracker(cfg.Sensors.DNSCapture)
			connTable.SetDNSHintQuota(cfg.Sensors.DNSCapture.MaxHintsPerProc)
			var sensor sensors.Sensor = ebpf
			dnsCaptureSensor.Store(&sensor)
			dnsCaptureTracker.Store(tr)
			background.Go("dns-capture-monitor", func(ctx context.Context) { runDNSCaptureMonitor(ctx, tr, connTable) })
			log.Info("dns capture configured", "rate_per_cpu", cfg.Sensors.DNSCapture.RatePerCPU, "horizon", tr.Config().Horizon, "loss_blank", tr.Config().LossBlank)
		}
		for _, key := range []string{"sensors.dns_capture.enabled", "sensors.dns_capture.rate_per_cpu", "sensors.dns_capture.max_pending",
			"sensors.dns_capture.max_processes", "sensors.dns_capture.attribution_horizon", "sensors.dns_capture.ttl_grace", "sensors.dns_capture.max_ttl",
			"sensors.dns_capture.max_pending_per_proc", "sensors.dns_capture.max_hints_per_proc"} {
			cfgAudit.Witness(key, "dnscapture")
		}
		fcgiEBPF := ebpf
		fcgiKernelHealth.Store(&fcgiEBPF)
		for _, key := range []string{"sensors.filechain.enabled", "sensors.filechain.max_age_hours", "sensors.filechain.classes"} {
			cfgAudit.Witness(key, "ebpfsensor.New")
		}
		for _, key := range []string{"sensors.filechain.benign_writer_exes", "sensors.filechain.reader_exes", "sensors.filechain.max_hops", "sensors.filechain.merge_on_read"} {
			cfgAudit.Witness(key, "filechain.New")
		}
		cfgAudit.Witness("sensors.fcgi.ports", "ebpfsensor.New")
		cfgAudit.Witness("sensors.fcgi.unix_paths", "ebpfsensor.New")
		cfgAudit.Witness("sensors.fcgi.worker_exes", "ebpfsensor.New")
		cfgAudit.Witness("sensors.fcgi.client_exes", "hopjoin.New")
		cfgAudit.Witness("sensors.fcgi.pending_ttl_seconds", "hopjoin.New")
		cfgAudit.Witness("sensors.ebpf.enabled", "ebpfsensor.New")
		cfgAudit.Witness("sensors.ebpf.ringbuf_size_mb", "ebpfsensor.New")
		cfgAudit.Witness("sensors.ebpf.deep_capture", "ebpfsensor.New")
		cfgAudit.Witness("sensors.fim.watch_paths", "ebpfsensor.New")
		log.Info("ebpf sensor configured")
	}

	// Identity sensor
	if cfg.Sensors.Identity.Enabled {
		ssh := identity.NewSSHTailer("", hostname)
		sshLoginDropped = ssh.AcceptedDropped
		activeSensors = append(activeSensors, ssh)
		pam := identity.NewPAMBridge("", hostname)
		activeSensors = append(activeSensors, pam)
		log.Info("identity sensor configured")
	}

	// Memory sensor
	if cfg.Sensors.Memory.Enabled {
		dmesg := memory.NewDmesgWatcher("", hostname)
		activeSensors = append(activeSensors, dmesg)
		log.Info("memory sensor configured")

		// procmem (P-AB.11) — periodic /proc walk for:
		//   - deleted-binary-still-running (curl|sh + rm self
		//     droppers, memfd replay patterns)
		//   - thread-outside-module (anonymous-exec shellcode,
		//     reflective loaders, Cobalt Strike / Sliver beacons)
		// JIT runtimes exempted via the same runtimeallow.Set
		// that the pipeline uses for jit_allowlisted tagging.
		procmemRA, _ := runtimeallow.LoadFile("/etc/xhelix/runtime-allowlist.yaml")
		pms := procmemsensor.NewSensor(hostname, 60*time.Second, procmemRA)
		activeSensors = append(activeSensors, pms)
		log.Info("procmem sensor configured", "interval", "60s")

		// memdiff (P-MEMDIFF) — per-PID /proc/*/maps diff for new
		// anonymous executable mappings. Catches RemotePE-class
		// reflective loaders that don't trip procmem's thread-RIP
		// check but DO appear as new RWX regions. Same JIT
		// allowlist as procmem. 60s tick = ~10-50ms wall time on a
		// 200-pid host, well below the noise floor.
		mds := memdiffsensor.NewSensor(hostname, 60*time.Second, procmemRA)
		activeSensors = append(activeSensors, mds)
		log.Info("memdiff sensor configured", "interval", "60s")
	}

	// Procscrape (P-PROCFS-A1) — userspace enrichment for the
	// XH_EV_PROC_SCRAPE events the eBPF backend emits on
	// /proc/<pid>/{environ,maps,mem,auxv} opens. The sensor is a
	// thin wrapper over an allowlist; the actual decision happens
	// in pkg/pipeline when ev.Tags["kind"] == "proc_scrape".
	var procScrapeSensor *procscrapesensor.Sensor
	if cfg.Sensors.ProcScrape.Enabled {
		allow := procscrapesensor.Default()
		if path := cfg.Sensors.ProcScrape.AllowlistFile; path != "" {
			if err := allow.LoadFile(path); err != nil {
				log.Warn("procscrape allowlist load",
					"path", path, "err", err,
					"fallback", "default allowlist only")
			}
		}
		procScrapeSensor = procscrapesensor.NewSensor(allow)
		activeSensors = append(activeSensors, procScrapeSensor)
		log.Info("procscrape sensor configured",
			"allowlist_size", allow.Size())
	}

	// Decoy sensors
	if cfg.Sensors.Decoys.Enabled {
		var honeyFiles []decoy.HoneyFile
		for _, f := range cfg.Sensors.Decoys.HoneyFiles {
			honeyFiles = append(honeyFiles, decoy.HoneyFile{
				Path:          f.Path,
				Persona:       f.Persona,
				AllowlistComm: f.AllowlistComm,
			})
		}
		if len(honeyFiles) > 0 {
			activeSensors = append(activeSensors, decoy.NewFilesSensor(honeyFiles, hostname))
			log.Info("decoy files sensor configured", "files", len(honeyFiles))
		}

		var honeySvcs []decoy.HoneyService
		for _, s := range cfg.Sensors.Decoys.HoneyServices {
			bind := s.Bind
			if bind == "" && s.Port != 0 {
				bind = fmt.Sprintf("127.0.0.1:%d", s.Port)
			}
			honeySvcs = append(honeySvcs, decoy.HoneyService{
				Persona: s.Persona,
				Bind:    bind,
			})
		}
		if len(honeySvcs) > 0 {
			activeSensors = append(activeSensors, decoy.NewServicesSensor(honeySvcs, hostname))
			log.Info("decoy services sensor configured", "services", len(honeySvcs))
		}

		if cfg.Sensors.Decoys.CanaryTokenURL != "" {
			activeSensors = append(activeSensors, decoy.NewCanaryReceiver(cfg.Sensors.Decoys.CanaryTokenURL, hostname, nil))
			log.Info("decoy canary receiver configured")
		}
	}

	// FIM sensor
	if cfg.Sensors.FIM.Enabled {
		fimDb := filepath.Join(cfg.Agent.StateDir, "fim.db")
		if cfg.Storage.Hot.Path != "" && cfg.Storage.Hot.Path != ":memory:" {
			fimDb = filepath.Join(filepath.Dir(cfg.Storage.Hot.Path), "fim.db")
		}
		watchPaths := cfg.Sensors.FIM.WatchPaths

		// P-AB.8: ask the running web servers what their document
		// roots and reverse-proxy upstreams are, then fold the
		// sentinel files (wp-config.php, .htaccess, .env, etc.)
		// from each discovered root into the FIM watch list. This
		// catches custom layouts (cPanel, DirectAdmin, raw nginx
		// pointing at /srv/whatever, FastCGI apps whose code lives
		// at the upstream's cwd) without operator-supplied paths.
		vhostResult := vhostdiscovery.DiscoverAll()
		vhostPaths := vhostdiscovery.FIMWatchPatterns(vhostResult)
		if len(vhostPaths) > 0 {
			watchPaths = append(watchPaths, vhostPaths...)
			var srcs []string
			for _, v := range vhostResult.Vhosts {
				srcs = append(srcs, v.Source+":"+v.Root)
			}
			log.Info("vhost discovery enriched fim",
				"vhosts", len(vhostResult.Vhosts),
				"sentinels", len(vhostPaths),
				"sources", srcs)
		}
		for _, e := range vhostResult.Errors {
			log.Warn("vhost discovery soft error", "err", e)
		}

		fimSensor := fimsensor.NewSensor(fimDb, watchPaths, hostname, 5*time.Minute)
		activeSensors = append(activeSensors, fimSensor)
		log.Info("fim sensor configured", "db", fimDb, "paths", len(watchPaths))
	}

	// NetIDS sensor
	if cfg.Sensors.NetIDS.Enabled {
		iface := ""
		if len(cfg.Sensors.NetIDS.Interfaces) > 0 {
			iface = cfg.Sensors.NetIDS.Interfaces[0]
		}
		netSensor := netidssensor.NewSensor("/var/log/suricata/eve.json", "suricata", iface, hostname)
		activeSensors = append(activeSensors, netSensor)
		log.Info("netids sensor configured", "iface", iface)
	}

	// LSM audit sensor
	if cfg.Sensors.LSMAudit.Enabled {
		lsm := lsmaudit.NewTailer("", hostname)
		activeSensors = append(activeSensors, lsm)
		log.Info("lsm audit sensor configured")
	}

	// The group owns sensor startup and reverse-order teardown, including
	// cleanup on any later startup failure.
	if cfg.RuntimeAdapter.Enabled {
		if workloadRegistry == nil {
			return fmt.Errorf("runtime adapters require workload_identity.enabled")
		}
		policyPath := cfg.RuntimeAdapter.TrustPolicyPath
		if policyPath == "" {
			policyPath = "/etc/xhelix/runtime/trust-policy.json"
		}
		policy, err := runtimecontext.LoadPolicy(policyPath)
		if err != nil {
			return fmt.Errorf("runtime adapter trust: %w", err)
		}
		socketPath := cfg.RuntimeAdapter.SocketPath
		if socketPath == "" {
			socketPath = "/run/xhelix-runtime/events.sock"
		}
		adapter, err := runtimeadapter.New(runtimeadapter.Config{Path: socketPath, Policy: policy, Inventory: foundation.EngineResources}, workloadRegistry)
		if err != nil {
			return err
		}
		activeSensors = append(activeSensors, adapter)
	}
	for _, key := range []string{"runtime_adapter.enabled", "runtime_adapter.socket_path", "runtime_adapter.trust_policy_path"} {
		cfgAudit.Witness(key, "runtime-adapter")
	}

	sensorGroup := lifecycle.NewSensorGroup(activeSensors)
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if err := sensorGroup.Stop(cleanupCtx); err != nil {
			log.Warn("sensor cleanup failed", "err", err)
			if err := sensorGroup.Stop(context.Background()); err != nil {
				log.Warn("sensor cleanup failed after retry", "err", err)
			}
		}
	}()
	if err := sensorGroup.Start(ctx, events); err != nil {
		log.Warn("sensor coverage degraded", "err", err)
	}
	activeSensors = sensorGroup.Sensors()
	// P2b-A: bounded /proc reconciler for the process tree. Runs at startup,
	// then shortly after any evidence-loss increase (ring buffer / consumer /
	// decode / kernel drops, fork rate guard) and on a slow periodic sweep.
	{
		lossSensors := append([]sensors.Sensor(nil), activeSensors...)
		// Only the eBPF spawn path's drops (kernel/ringbuf/consumer/decode and
		// the fork rate guard) can lose process records; they are tracked as
		// per-counter monotonic deltas that survive a sensor restart.
		var spawnLoss spawnLossTracker
		procTree.SetLossReporter(func() proctree.LossCounters { return spawnLossReport(lossSensors) })
		// P2b-B: the same sensor drop counters, printed beside the flow ratios.
		connTable.SetLossReporter(func() connstate.LossCounters {
			c := spawnLossReport(lossSensors)
			return connstate.LossCounters{RingbufDrops: c.RingbufDrops, ConsumerDrops: c.ConsumerDrops, DecodeDrops: c.DecodeDrops, KernelDrops: c.KernelDrops}
		})
		go procTree.RunReconciler(ctx, proctree.ReconcilerOptions{
			Loss: func() uint64 { return spawnLoss.Total(lossSensors) },
			OnPass: func(reason string, r proctree.ReconcileResult) {
				if r.Created+r.Repaired+r.Reaped+r.Rejected > 0 {
					log.Info("proctree reconcile", "reason", reason, "created", r.Created, "repaired", r.Repaired, "reaped", r.Reaped, "rejected", r.Rejected, "remaining", r.Remaining)
				}
			},
		})
	}
	unitSample := func(at time.Time) baseline.LossSample {
		var store *baseline.Store
		if unitLearner != nil {
			store = unitLearner.store
		}
		return unitLossSample(at, activeSensors, foundation, connTable, store)
	}
	if unitLearner != nil {
		background.Go("unit-learning", func(ctx context.Context) { unitLearner.run(ctx, unitSample, log) })
		registerShadowRuntime(background, activeSensors, unitLearner) // Phase P5: loss source + shadow ticker (observation only)
		// Phase L3 tier engine: evidence only. Alerts go to the bus
		// directly (never the response engine).
		tierEnv := newTierEnv(reputationService.Load)
		if tiers := newTierRunner(unitLearner, tierEnv, learningControl, func(a model.Alert) { bus.Send(a) }, log); tiers != nil {
			unitTierState.Store(&unitTiering{runner: tiers, env: tierEnv, dir: unitLearner.dir})
			background.Go("unit-tiering", func(ctx context.Context) { runTiers(ctx, tiers, log) })
		}
	}
	lossMonitor := telemetryhealth.New(telemetryhealth.Config{
		Interval: cfg.TelemetryHealth.Interval, MinLost: cfg.TelemetryHealth.MinLost, Cooldown: cfg.TelemetryHealth.Cooldown,
	})
	var metricsListenerState atomic.Value
	metricsListenerState.Store("disabled")
	for _, key := range []string{"telemetry_health.enabled", "telemetry_health.interval", "telemetry_health.min_lost", "telemetry_health.cooldown"} {
		cfgAudit.Witness(key, "telemetry-health")
	}
	apiSrv.RegisterHandler("telemetry.health", func(context.Context, json.RawMessage) (any, error) {
		sensorCoverage := make([]map[string]any, 0, len(activeSensors))
		for _, sensor := range activeSensors {
			h := sensor.Health()
			sensorCoverage = append(sensorCoverage, map[string]any{
				"name": sensor.Name(), "healthy": h.Healthy, "reason": h.Reason,
				"object_path": h.ObjectPath, "attached_programs": h.AttachedPrograms,
				"skipped_programs": h.SkippedPrograms, "programs": h.Programs, "kinds": h.Kinds,
				"scope_mode": h.ScopeMode, "scope_slices": h.ScopeSlices, "scoped_out": h.ScopedOut,
				"scope_in_scope": h.ScopeInScope, "scope_workloads": h.ScopeWorkloads,
			})
		}
		bpflsmStatus := currentBPFLSMStatus(bpflsmLoader, bpflsm.ParseMode(cfg.Hardening.BPFLSM.Mode), bpflsmLoadError, bpflsm.Probe)
		var dedupeHealth alertdedupe.Stats
		if dedupe != nil {
			dedupeHealth = dedupe.StateStats()
		}
		var resourceHealth budget.InventoryHealth
		var resources []budget.ResourceSnapshot
		if foundation.EngineResources != nil {
			resources, resourceHealth = foundation.EngineResources.SnapshotWithHealth()
		}
		var fileTaintHealth any
		if foundation.FileTaint != nil {
			fileTaintHealth = foundation.FileTaint.Stats()
		}
		var dnsExfilHealth any
		if dnsexfilDet != nil {
			dnsExfilHealth = dnsexfilDet.Stats()
		}
		var beaconHealth any
		if beaconDet != nil {
			beaconHealth = beaconDet.Stats()
		}
		var egressHealth any
		if egressObs != nil {
			egressHealth = egressObs.Stats()
		}
		out := map[string]any{"enabled": cfg.TelemetryHealth.Enabled, "metrics_listener": metricsListenerState.Load(), "sources": lossMonitor.Snapshot(), "sensor_coverage": sensorCoverage, "bpf_lsm": bpflsmStatus, "alerts": bus.Stats(), "alert_dedupe": dedupeHealth, "rate_detector": rateDetectorHealth(baselineRate), "baseline_scorer": scorerTelemetryHealth(baselineScorer), "process_tree": procTree.Stats(), "file_taint": fileTaintHealth, "beacon": beaconHealth, "egress_observer": egressHealth, "dns_collector": dnsCollector.Stats(), "dns_exfil": dnsExfilHealth, "resource_budget_health": resourceHealth, "resource_budgets": resources}
		addWorkloadAdmissionHealth(out, foundation.ColdStore)
		addCageDenialHealth(out)
		addDPIScopedHealth(out) // scoped TLS ClientHello capture counters + WARN (sensors/dpiscoped)
		addCagePivotHealth(out)
		addRuleEvalHealth(out)
		if baselineAgg != nil {
			if by := baselineAgg.Stats().DroppedByProfile; len(by) > 0 {
				out["baseline_dropped_by_profile"] = by // who lost the baseline:features loss
			}
		}
		return out, nil
	})
	for _, key := range []string{"telemetry_metrics.enabled", "telemetry_metrics.listen"} {
		cfgAudit.Witness(key, "telemetry-metrics")
	}
	var egressPolicyEng *egresspolicy.Engine
	var tracePolicyStore *tracepolicy.Store
	tracePolicyStoreError := ""
	{
		policyDir := "/etc/xhelix/policies"
		var promotionKey ed25519.PublicKey
		if raw, err := os.ReadFile(filepath.Join(policyDir, "operator.pub")); err == nil {
			if decoded := tryDecodeKey(raw); len(decoded) == ed25519.PublicKeySize {
				promotionKey = decoded
			}
		}
		openedStore, openErr := tracepolicy.OpenStore("/var/lib/xhelix/trace-policies.json", nil, promotionKey)
		tracePolicyStore = openedStore
		if openErr != nil {
			tracePolicyStoreError = openErr.Error()
			log.Warn("trace policy store unavailable", "err", openErr)
		}
	}
	if cfg.TelemetryMetrics.Enabled {
		listener, listenErr := telemetryMetricsListener(cfg.TelemetryMetrics.Listen)
		if listenErr != nil {
			metricsListenerState.Store("bind_failed: " + listenErr.Error())
			log.Warn("telemetry metrics endpoint unavailable; detection continues", "err", listenErr)
		} else {
			metricsListenerState.Store("listening")
			mux := http.NewServeMux()
			mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
				runtimeMetrics := telemetryhealth.Runtime{}
				for _, sensor := range activeSensors {
					for _, program := range sensor.Health().Programs {
						switch program.State {
						case "loaded":
							runtimeMetrics.KernelProgramsLoaded++
						case "attached":
							runtimeMetrics.KernelProgramsLoaded++
							runtimeMetrics.KernelProgramsAttached++
						case "skipped":
							runtimeMetrics.KernelProgramsSkipped++
						}
					}
				}
				lsm := currentBPFLSMStatus(bpflsmLoader, bpflsm.ParseMode(cfg.Hardening.BPFLSM.Mode), bpflsmLoadError, bpflsm.Probe)
				runtimeMetrics.BPFLSMExecAttached = lsm.Exec.Attached
				runtimeMetrics.BPFLSMSocketAttached = lsm.SocketConnect.Attached
				runtimeMetrics.BPFLSMCountersKnown = lsm.CountersKnown
				runtimeMetrics.BPFLSMExecAllowed = lsm.Counters.ExecAllowed
				runtimeMetrics.BPFLSMExecDenied = lsm.Counters.ExecDenied
				runtimeMetrics.BPFLSMSocketAllowed = lsm.Counters.SocketAllowed
				runtimeMetrics.BPFLSMSocketDenied = lsm.Counters.SocketDenied
				if egressPolicyEng != nil && egressPolicyEng.Store() != nil {
					policyStatus := egressPolicyEng.Store().Status()
					runtimeMetrics.VerifiedPolicies = policyStatus.Loaded
					runtimeMetrics.InvalidPolicies = len(policyStatus.Invalid)
					for _, policy := range policyStatus.Policies {
						if policy.Enforcing {
							runtimeMetrics.EnforcingPolicies++
						}
					}
				}
				if tracePolicyStore != nil {
					policyStatus := tracePolicyStore.Status()
					runtimeMetrics.VerifiedPolicies += policyStatus.Loaded
					runtimeMetrics.InvalidPolicies += len(policyStatus.Invalid)
					for _, policy := range policyStatus.Policies {
						if policy.Enforcing {
							runtimeMetrics.EnforcingPolicies++
						}
					}
				}
				if err := telemetryhealth.WritePrometheusRuntime(w, lossMonitor.Snapshot(), runtimeMetrics); err != nil {
					log.Warn("write telemetry metrics", "err", err)
				}
			})
			background.Go("telemetry-metrics", func(ctx context.Context) {
				srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
				stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
				defer stop()
				log.Info("telemetry metrics endpoint enabled", "addr", cfg.TelemetryMetrics.Listen)
				if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
					metricsListenerState.Store("stopped: " + err.Error())
					log.Warn("telemetry metrics endpoint stopped", "err", err)
				}
			})
		}
	}
	registerDurableAlertsAPI(apiSrv, durableAlerts)
	registerNativeReleaseAPI(apiSrv, nativeRelease)
	apiSrv.RegisterHandler("behavior.database-volume", func(context.Context, json.RawMessage) (any, error) {
		if databaseVolume == nil {
			return map[string]any{"enabled": false}, nil
		}
		return map[string]any{"enabled": true, "stats": databaseVolume.Stats()}, nil
	})
	registerWorkloadIdentityAPI(apiSrv, workloadRegistry, emit)
	apiSrv.RegisterHandler("behavior.intelligence", func(_ context.Context, _ json.RawMessage) (any, error) {
		return intelligenceGate.Evidence(), nil
	})
	unitLearningAgg.Store(unitLearner.aggregator())
	// Shadow-gate hostname judging (shadow_names.go): must precede the shadow
	// service (built inside registerUnitLearningAPI) and the cage refresher.
	configureShadowNames(cfg.Cage.DNSRefresh, daemonStateDir, log)
	registerUnitLearningAPI(apiSrv, unitLearner, learningControl, reputationService.Load, unitLearningDisabled)
	// Cage arming needs the policy store that registerUnitLearningAPI just
	// opened, and must finish (re-arming after a reboot) before the daemon
	// reports ready, because caged workloads are ordered After=xhelix.service.
	cageArmer := registerCageHandlers(apiSrv, func() egressguard.Guard { return foundation.EgressGuard }, log)
	// Hostname-aware cage egress (pkg/cagedns); cage.dns_refresh, default off.
	wireCageAllowUpdater(cageArmer)
	registerCageDNS(ctx, apiSrv, cfg.Cage.DNSRefresh, log)
	// Cage deny marker: kernel denial counters -> events, alerts, learning judge.
	startCageDeny(ctx, apiSrv, func() egressguard.Guard { return foundation.EgressGuard }, cageArmer, events, hostname, cfg.Cage, log)
	// Inherited / SCM_RIGHTS-donated sockets of armed workloads (pkg/cagepivot/fdscan.go).
	startCageFDScan(ctx, cageArmer, events, hostname, cfg.Cage.DNSRefresh, log)
	registerBehaviorBaselineAPI(apiSrv, baselineScorer, func() error {
		if err := intelligenceGate.Check(); err != nil {
			return err
		}
		if durableAlerts != nil {
			if err := durableAlerts.Check(context.Background()); err != nil {
				return err
			}
		}
		if len(activeSensors) == 0 || len(sensorGroup.Started()) != len(activeSensors) {
			return fmt.Errorf("sensor startup coverage incomplete")
		}
		if databaseVolume != nil {
			s := databaseVolume.Stats()
			if s.Blocked || s.Dropped > 0 || s.Pending > 0 || s.FastDegraded || s.FastRejected > 0 || s.FastDropped > 0 {
				return fmt.Errorf("database-volume evidence unavailable")
			}
		}
		if baselineAgg != nil {
			stats := baselineAgg.Stats()
			if stats.DroppedEvents > 0 || stats.DroppedFeatures > 0 || stats.RuntimeDropped > 0 {
				return fmt.Errorf("behavior aggregation lost evidence")
			}
		}
		kernelSource := false
		for _, sensor := range activeSensors {
			h := sensor.Health()
			if !h.Healthy {
				return fmt.Errorf("sensor %s unhealthy: %s", sensor.Name(), h.Reason)
			}
			if h.AttachedPrograms > 0 {
				kernelSource = true
				if h.SkippedPrograms > 0 || !h.KernelLossKnown {
					return fmt.Errorf("kernel coverage or loss accounting incomplete: %s", sensor.Name())
				}
			}
		}
		if !kernelSource {
			return fmt.Errorf("no attached kernel behavior source")
		}
		for _, counter := range runtimeLossCounters(activeSensors, bus, hot, foundation, baselineAgg) {
			if counter.Lost > 0 {
				return fmt.Errorf("recorded telemetry loss: %s", counter.Name)
			}
		}
		return nil
	}, emit, func(fn func() error) error {
		secretTaint := secrettaint.AsMemStore(foundation.SecretTaint)
		if secretTaint == nil {
			return errors.New("secret-taint admission barrier unavailable")
		}
		return secretTaint.WithAdmissionBarrier(fn)
	}, func(ctx context.Context, candidateHash, actor, reason, signature string) (baseline.RemoteApprovalAnchor, error) {
		return anchorBehaviorApproval(ctx, forensicsChain, chainMirrorPusher, approvalMirrorReady, cfg.Chain.Mirror.HostID, candidateHash, actor, reason, signature)
	}, learningControl)
	for _, key := range []string{"xgenstack_incident_bridge.enabled", "xgenstack_incident_bridge.socket_path", "xgenstack_incident_bridge.peer_uid"} {
		cfgAudit.Witness(key, "xgenstack-incident-bridge")
	}
	if cfg.XGenStackIncidents.Enabled {
		bridgeCfg := cfg.XGenStackIncidents
		if err := validateXGenStackIncidentSocketParent(bridgeCfg.SocketPath); err != nil {
			return err
		}
		if learningControl == nil {
			return fmt.Errorf("xgenstack incident bridge requires initialized durable incident state")
		}
		bridgeTarget := behaviorApprovalTarget()
		if bridgeTarget == "" {
			return fmt.Errorf("xgenstack incident bridge requires a stable machine identity")
		}
		xgenStackIncidentSrv = localapi.NewServer(bridgeCfg.SocketPath,
			localapi.OptionAllowUIDs(bridgeCfg.PeerUID),
			localapi.OptionSocketMode(0o666),
			localapi.OptionWorldConnectForAllowlistedPeers(),
			localapi.OptionMaxConnections(8),
			localapi.OptionIOTimeout(5*time.Second),
			localapi.OptionMaxFrameSize(maxXGenStackIncidentFrame),
		)
		registerXGenStackIncidentBridge(xgenStackIncidentSrv, learningControl, bridgeTarget)
		if err := xgenStackIncidentSrv.Start(ctx); err != nil {
			return fmt.Errorf("xgenstack incident bridge startup failed: %w", err)
		}
		log.Info("XGenStack incident bridge listening", "socket", bridgeCfg.SocketPath, "peer_uid", bridgeCfg.PeerUID)
	}
	startedSensors := sensorGroup.Started()
	for _, name := range startedSensors {
		log.Info("sensor started", "sensor", name)
	}
	// Publish the started-sensor list to a runtime state file so `xhelixctl
	// status` can report it. Under systemd the daemon logs to journald, not to
	// /var/log/xhelix/xhelix.out, so the old log-parse left the list blank.
	// Write even when empty so a previous run cannot leave stale coverage.
	if err := os.WriteFile(filepath.Join(daemonRunDir, "sensors"),
		[]byte(strings.Join(startedSensors, "\n")), 0o644); err != nil {
		log.Warn("could not publish started sensors", "err", err)
	}

	// Trust zones — Week 5. Operator-assigned per-subject labels at
	// /etc/xhelix/trustzones.yaml. Default zone "trusted" — no
	// behavior change until operator opts a subject into restricted.
	// Missing file is not an error (fresh deploys start empty).
	// Created here (before webServer) so it can be wired into both
	// the web UI and the pipeline.
	var trustMgr *trustzone.Manager
	{
		tzPath := "/etc/xhelix/trustzones.yaml"
		trustMgr = trustzone.New(tzPath, trustzone.LabelTrusted)
		n, terr := trustMgr.Reload()
		if terr != nil && !errors.Is(terr, os.ErrNotExist) {
			log.Warn("trust zones init", "err", terr)
		} else {
			log.Info("trust zones enabled", "path", tzPath, "assignments", n)
		}
		trustMgr.StartWatcher(ctx)
		serviceStops = append(serviceStops, serviceStop{"trust-zone", trustMgr.Shutdown})
	}

	// Web dashboard — protected enterprise UI when cfg.UI.Enabled.
	// Falls back to legacy unprotected mode if not enabled, to keep
	// upgrades from older configs working.
	webServer = web.NewServer(web.Config{
		Addr:            webBindAddr(cfg),
		Log:             log,
		Store:           hot,
		Bus:             bus,
		Sensors:         activeSensors,
		Rules:           ruleEngine,
		Quarantine:      quarantine,
		Soak:            soak,
		PanicSwitch:     panicSwitch,
		IncidentStore:   foundation.IncidentStore,
		SourceStore:     foundation.SourceStore,
		TelemetryHealth: lossMonitor.Snapshot,
	})
	// T11 + T12 — 9-step containment ladder. Default observe-only;
	// raises to enforce-tier only when the operator sets a higher
	// `containment.max_step` in /etc/xhelix/xhelix.yaml. Evaluator
	// runs every eval_interval (default 30s) pulling endpointscore
	// and routing through Ladder.Handle.
	if cfg.Containment.Enabled {
		policy := buildContainmentPolicy(cfg.Containment)
		acts := containment.Actions{
			Alert: func(v containment.Verdict) error {
				bus.Send(model.Alert{
					RuleID: "containment.endpoint_breach",
					Reason: fmt.Sprintf("endpoint score %d (chain=%s) breached alert threshold", v.Score, v.Chain),
					Mode:   model.ModeDetect,
					Event: model.Event{
						Time:     v.At,
						Sensor:   "containment",
						Severity: model.SeverityHigh,
						Image:    v.Image,
						PID:      v.PID,
						Tags: map[string]string{
							"kind":   "endpoint_score_breach",
							"chain":  v.Chain,
							"score":  strconv.Itoa(v.Score),
							"source": v.SourceID,
						},
					},
				})
				return nil
			},
			KillProc: func(v containment.Verdict) error {
				if v.PID == 0 {
					return fmt.Errorf("kill_proc with PID=0")
				}
				return quarantine.Kill(v.PID)
			},
			QuarantineFile: func(v containment.Verdict) error {
				if v.PID == 0 {
					return fmt.Errorf("quarantine_file with PID=0")
				}
				_, err := quarantine.Stop(v.PID, "", v.Image, "containment.endpoint_breach")
				return err
			},
			BlockNet: func(v containment.Verdict) error {
				if banner == nil {
					return fmt.Errorf("netban not wired")
				}
				for _, ip := range v.DstIPs {
					parsed := net.ParseIP(ip)
					if parsed == nil {
						continue
					}
					if err := banner.Ban(parsed, "containment.endpoint_breach", 15*time.Minute); err != nil {
						log.Warn("containment.block_net: ban failed", "ip", ip, "err", err)
					}
				}
				return nil
			},
			PanicSwitch: func(v containment.Verdict) error {
				return panicSwitch.Arm()
			},
		}
		ladder := containment.New(policy, acts, log)
		evalInterval := cfg.Containment.EvalInterval
		if evalInterval <= 0 {
			evalInterval = 30 * time.Second
		}
		log.Info("containment ladder ready",
			"enabled", true,
			"max_step", policy.MaxStep.String(),
			"eval_interval", evalInterval.String())
		background.Go("containment-evaluator", func(ctx context.Context) { runContainmentEvaluator(ctx, ladder, foundation, evalInterval, log) })
	} else {
		log.Info("containment ladder disabled (default); set containment.enabled=true to activate observe mode")
	}

	enterpriseSrv, err = startWebServer(ctx, log, cfg, webServer, sessionTracker, banner, ruleEngine, soak, &uiStats{
		hot: hot, bus: bus, sessionTracker: sessionTracker, banner: banner,
	}, foundation.IncidentGraph)
	if err != nil {
		return fmt.Errorf("start web dashboard: %w", err)
	}
	// Wire maintenance chain UI. The UI signing key is auto-generated at
	// /var/lib/xhelix/ui-signing.key; its public key is injected into the
	// store's trust root here so web-originated grants validate cleanly.
	if foundation.MaintenanceChains != nil {
		if uiPriv, _, err := loadDaemonSigningKey(); err == nil {
			foundation.MaintenanceChains.RegisterTrustKey("ui", uiPriv.Public().(ed25519.PublicKey))
		} else {
			log.Warn("maintenance UI: signing key unavailable; grants cannot be created via UI", "err", err)
		}
		webServer.SetMaintenance(&daemonMaintenanceProvider{store: foundation.MaintenanceChains})
	}
	// Register the UI signing key as a trusted contract signer "ui" (P7),
	// so an admin can self-sign a sealed contract version from the UI in
	// addition to external CI keys in trusted-keys.d.
	if foundation.ContractSign != nil {
		if uiPriv, _, err := loadDaemonSigningKey(); err == nil {
			foundation.ContractSign.RegisterTrustKey("ui", uiPriv.Public().(ed25519.PublicKey))
		}
	}

	// Wire app registry into the web UI (P-UI). The compiler is passed in
	// so registry mutations (create/mode-change/delete) trigger a recompile
	// of the affected app's contract (P5a).
	if foundation.AppRegistry != nil {
		webServer.SetAppRegistry(&daemonAppRegistryProvider{
			reg:      foundation.AppRegistry,
			compiler: foundation.Compiler,
		})
	}
	// Wire per-app deny health into the web UI (P4).
	if foundation.DenyLedger != nil {
		webServer.SetAppHealth(&daemonAppHealthProvider{ledger: foundation.DenyLedger})
	}
	// Wire the control-action audit trail (RBAC actor + hash chain).
	if foundation.ContractAudit != nil {
		webServer.SetAuditProvider(&daemonAuditProvider{store: foundation.ContractAudit, log: log})
	}
	// Wire the causal-chain engine over the live process graph (P6).
	if foundation.HotGraph != nil {
		webServer.SetCausal(&daemonCausalProvider{
			eng: causalengine.New(foundation.HotGraph, foundation.Origins, foundation.ProcCache),
		})
	}
	// Wire the CI deploy-proposal flow (P7).
	if foundation.ContractPropose != nil && foundation.AppRegistry != nil && foundation.Compiler != nil {
		webServer.SetProposalProvider(&daemonProposalProvider{
			reg:      foundation.AppRegistry,
			compiler: foundation.Compiler,
			store:    foundation.ContractPropose,
		})
	}
	// Wire compiled-contract view + arm lifecycle into the web UI (P5a/P5a.2).
	if foundation.Compiler != nil {
		webServer.SetCompiledPolicy(&daemonCompiledPolicyProvider{
			compiler: foundation.Compiler,
			reg:      foundation.AppRegistry,
			armorer:  foundation.Armorer,
			mc:       foundation.MaintenanceChains,
			breaker:  foundation.Breaker,
			sign:     foundation.ContractSign,
			resolver: egressresolve.Default(),
		})
	}

	// SP-1b.2b: egress re-resolver. Periodically recomputes each opted-in
	// service's FQDN allow-set with a grace window. SHADOW by default
	// (LogApplier — logs the would-be IPAddressAllow set, touches nothing);
	// promoted to ENFORCE (live 51- drop-in + daemon-reload) only when the
	// operator sets hardening.egress_refresh_enforce. Inert when no service
	// opts into EgressDefaultDeny + (FQDNs or EgressLive).
	if foundation.AppRegistry != nil {
		cfgAudit.Witness("hardening.egress_refresh_enforce", "egressRefresher")
		var egressApplier egressrefresh.Applier = egressrefresh.LogApplier{Log: log}
		if cfg.Hardening.EgressRefreshEnforce && foundation.Armorer != nil {
			egressStateDir := cfg.Baseline.StoreDir
			if egressStateDir == "" {
				egressStateDir = filepath.Join(cfg.Agent.StateDir, "baseline")
			}
			liveApplier := newLiveEgressApplier(foundation.Armorer, filepath.Join(egressStateDir, "egress-refresh-recovery.json"))
			egressApplier = liveApplier
			if err := liveApplier.Recover(); err != nil {
				log.Error("egress refresh recovery failed; live policy updates are blocked", "err", err)
				ev := model.NewEvent("egressrefresh", model.SeverityCritical)
				ev.Tags["recovery"] = "blocked"
				emit(model.Alert{Event: ev, RuleID: "egressrefresh.recovery_failed", Reason: err.Error(), Mode: model.ModeDetect, Action: "log", Class: 1})
			} else {
				log.Warn("egress refresh ENFORCE mode — live IPAddressAllow updates are enabled")
			}
		}
		refresher := egressrefresh.New(
			registryUnitSource{reg: foundation.AppRegistry},
			egressresolve.Default(),
			egressApplier,
			10*time.Minute, // grace window
		)
		background.Go("egress-refresher", func(ctx context.Context) { refresher.Start(ctx, 5*time.Minute) })
	}

	// Safety layer (contracthealth). The deny-storm breaker alerts but
	// never auto-disables enforcement; the reconciler converges on-disk
	// armed state with declared intent (auto-disarm orphans, alert drift).
	if foundation.Breaker != nil {
		foundation.Breaker.SetOnTrip(func(app string, count int) {
			log.Warn("contracthealth: deny-storm breaker tripped",
				"app", app, "denies_in_window", count,
				"action", "alert-only — operator must decide whether to downgrade")
			ev := model.NewEvent("contracthealth", model.SeverityHigh)
			ev.Tags["app"] = app
			ev.Tags["denies_in_window"] = fmt.Sprintf("%d", count)
			emit(model.Alert{
				Event:  ev,
				RuleID: "contracthealth.deny_storm",
				Reason: fmt.Sprintf("app %q produced %d compiled-policy denies in the breaker window — contract may be too tight (review before downgrading; deny volume is attacker-controllable)", app, count),
				Mode:   model.ModeDetect,
			})
		})
	}
	if foundation.Compiler != nil && foundation.AppRegistry != nil && foundation.Armorer != nil {
		reconciler := contracthealth.NewReconciler(
			func() []contracthealth.AppDesired {
				apps, err := foundation.AppRegistry.List()
				if err != nil {
					return nil
				}
				out := make([]contracthealth.AppDesired, 0, len(apps))
				for _, a := range apps {
					d := contracthealth.AppDesired{
						App:       a.Name,
						ShouldArm: a.Mode == appregistry.ModeLocked || a.Mode == appregistry.ModeSealed,
					}
					if cc := foundation.Compiler.Get(a.Name); cc != nil {
						for _, s := range cc.Services {
							d.Units = append(d.Units, s.Unit)
						}
					}
					out = append(out, d)
				}
				return out
			},
			foundation.Armorer.ScanArmed,
			foundation.Armorer.DisarmUnits,
			func(rep contracthealth.ReconcileReport) {
				log.Warn("contracthealth: reconcile drift",
					"orphans_disarmed", len(rep.OrphansDisarmed),
					"missing_arm", len(rep.MissingArm), "errors", rep.Errors)
				ev := model.NewEvent("contracthealth", model.SeverityWarn)
				ev.Tags["orphans_disarmed"] = fmt.Sprintf("%d", len(rep.OrphansDisarmed))
				ev.Tags["missing_arm"] = fmt.Sprintf("%d", len(rep.MissingArm))
				emit(model.Alert{
					Event:  ev,
					RuleID: "contracthealth.arm_drift",
					Reason: fmt.Sprintf("enforcement drift reconciled: %d orphan arms removed, %d expected arms missing", len(rep.OrphansDisarmed), len(rep.MissingArm)),
					Mode:   model.ModeDetect,
				})
			},
			log,
		)
		background.Go("contract-reconciler", func(ctx context.Context) { reconciler.Run(ctx, time.Minute) })
		log.Info("contracthealth reconciler started", "interval", "1m")
	}

	// SBOM periodic diff
	if cfg.SBOM.Enabled && sbomBaseline != nil {
		background.Go("sbom-diff", func(ctx context.Context) { runSBOMDiff(ctx, sbomBaseline, hostname, events, time.Hour, log) })
	}

	// Posture scans
	if cfg.Posture.Enabled {
		postureRunner := posture.NewRunner(cfg.Posture.Interval, hostname, cfg.Agent.StateDir, log)
		background.Go("posture-scanner", func(ctx context.Context) { postureRunner.Start(ctx, events) })
		log.Info("posture runner started")
	}

	// Chain periodic tick
	if forensicsChain != nil {
		background.Go("forensic-chain-tick", func(ctx context.Context) {
			ticker := time.NewTicker(forensicsChain.Interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_ = forensicsChain.Tick()
				}
			}
		})
	}

	// Self-protect integrity periodic verify
	if cfg.SelfProtect.Enabled && cfg.SelfProtect.Integrity && protector != nil {
		background.Go("self-integrity-check", func(ctx context.Context) {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					findings := protector.Verify()
					for _, f := range findings {
						log.Error("selfprotect integrity violation", "what", f.What, "reason", f.Reason)
						ev := model.NewEvent("selfprotect.integrity", model.SeverityCritical)
						ev.Host = hostname
						ev.Tags["what"] = f.What
						ev.Tags["path"] = f.Path
						ev.Tags["reason"] = f.Reason
						select {
						case events <- ev:
						case <-ctx.Done():
							return
						}
					}
				}
			}
		})
	}

	// Egress Option A — Week 1: 3-tier portmaster-style telemetry ledger.
	// In-memory hot ring + badger warm + parquet cold. Cold retention is
	// operator-configurable; default 14 days.
	var egressLedger *egressledger.Ledger
	if cfg.EgressLedger.Enabled {
		ledgerDir := filepath.Join(cfg.Agent.StateDir, "egressledger")
		retentionDays := cfg.EgressLedger.RetentionDays
		if retentionDays <= 0 {
			retentionDays = 14
		}
		el, err := egressledger.New(egressledger.Options{
			Dir:            ledgerDir,
			RetentionDays:  retentionDays,
			ExcludePrivate: cfg.EgressLedger.ExcludePrivate,
			RecentRingCap:  cfg.EgressLedger.RecentRingCap,
			OwnIPs:         discoverOwnIPs(log),
			Logger:         log,
		})
		if err != nil {
			log.Warn("egress ledger init failed", "err", err)
		} else {
			egressLedger = el
			log.Info("egress ledger enabled", "dir", ledgerDir, "retention_days", retentionDays)
			if webServer != nil {
				webServer.SetEgress(el)
				// GeoIP adapter for the dashboard. Uses a fresh InMemory
				// seeded from defaults + the operator's optional CSV at
				// /var/lib/xhelix/geoip/country.csv.
				localGeo := geoip.NewInMemory()
				geoEntries := geoip.SeedEntries()
				if csvEntries, gerr := geoip.LoadCSVFile(filepath.Join(cfg.Agent.StateDir, "geoip", "country.csv")); gerr == nil {
					geoEntries = append(geoEntries, csvEntries...)
				}
				localGeo.Load(geoEntries)
				webServer.SetGeoIP(geoipWebAdapter{p: localGeo})
				// destclass adapter — a fresh classifier is fine; the
				// builtin CIDR list covers cloud + CDN providers.
				webServer.SetDestClass(destclassWebAdapter{c: destclass.New()})
				if connTable != nil {
					ct := connTable
					webServer.SetConnstate(func() []web.ConnView {
						return connstateToConnView(ct.Snapshot())
					})
				}
				if procTree != nil {
					adapter := procTreeWebAdapter{g: procTree}
					webServer.SetProcTree(adapter)
					webServer.SetProcAncestry(adapter)
				}
				// Alert ring snapshot — feeds the country-drilldown's
				// "Related alerts" surface. Converts model.Alert →
				// web.AlertSummary at the boundary.
				if alertRing != nil {
					ar := alertRing
					webServer.SetAlertSnap(func() []web.AlertSummary {
						snap := ar.Snapshot()
						out := make([]web.AlertSummary, 0, len(snap))
						for _, a := range snap {
							out = append(out, web.AlertSummary{
								Time:   a.Event.Time,
								RuleID: a.RuleID,
								Reason: a.Reason,
								Action: a.Action,
								Class:  a.Class,
								DstIP:  a.Event.Tags["dst_ip"],
								SrcIP:  a.Event.Tags["src_ip"],
								PID:    a.Event.PID,
								Binary: func() string {
									if a.Event.Image != "" {
										return a.Event.Image
									}
									return a.Event.Comm
								}(),
							})
						}
						return out
					})
				}
				if sn != nil {
					webServer.SetSafetyNet(sn)
				}
				if trustMgr != nil {
					webServer.SetTrustZone(trustMgr)
				}
				// IP deep-analysis adapters. Reverse-DNS uses the system
				// resolver (2s timeout enforced in the handler). Threat
				// intel hooks the loaded feed if available; dnsobs has no
				// daemon-side provider yet — leave nil, the UI just won't
				// show "related domains".
				webServer.SetReverseDNS(newSystemReverseDNS())
				if threatSet != nil {
					webServer.SetThreatIntel(threatIntelAdapter{s: threatSet})
				}
			}
			background.Go("egress-ledger-tick", func(ctx context.Context) {
				t := time.NewTicker(time.Minute)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						if err := el.Tick(ctx); err != nil {
							log.Warn("egress ledger tick failed", "err", err)
						}
					}
				}
			})
			defer func() { stopBackground(); _ = el.Close() }()
		}
	}

	// On-demand packet capture (Week 4 country/process drilldown
	// helper). tcpdump-backed, operator-initiated, hard size + time
	// caps. If tcpdump isn't installed, NewManager returns an error;
	// log it and continue — the UI shows an "unavailable" placeholder.
	if webServer != nil {
		captureDir := filepath.Join(cfg.Agent.StateDir, "captures")
		if pcapMgr, perr := pcap.NewManager(captureDir); perr != nil {
			log.Warn("pcap manager unavailable", "err", perr)
		} else {
			log.Info("pcap manager enabled", "dir", captureDir)
			webServer.SetPCAP(pcapMgr)
			serviceStops = append(serviceStops, serviceStop{"packet-capture", pcapMgr.Shutdown})
			background.Go("pcap-expiry", func(ctx context.Context) {
				t := time.NewTicker(15 * time.Minute)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						pcapMgr.Tick()
					}
				}
			})
		}
	}

	// Egress policy engine — Week 3. Loads signed per-binary policies
	// from /etc/xhelix/policies/. Default mode: observe (record but no
	// behavior change) for binaries without a policy file. Without an
	// operator.pub at that directory the engine stays disabled — we
	// refuse to load policies we can't verify.
	{
		policyDir := "/etc/xhelix/policies"
		pubPath := filepath.Join(policyDir, "operator.pub")
		pubBytes, perr := os.ReadFile(pubPath)
		var pub ed25519.PublicKey
		if perr == nil {
			if decoded := tryDecodeKey(pubBytes); len(decoded) == ed25519.PublicKeySize {
				pub = decoded
			} else {
				log.Warn("egress policy operator.pub present but not a valid ed25519 key",
					"path", pubPath, "decoded_len", len(decoded))
			}
		}
		if pub != nil {
			pstore, serr := egresspolicy.NewStore(policyDir, pub)
			if serr != nil {
				log.Warn("egress policy store init", "err", serr)
			} else {
				n, rerr := pstore.Reload()
				if rerr != nil {
					log.Warn("egress policy initial reload had errors",
						"err", rerr, "loaded", n)
				}
				egressPolicyEng = egresspolicy.New(pstore, egresspolicy.ModeObserve)
				stopWatcher := pstore.StartWatcher(ctx)
				serviceStops = append(serviceStops, serviceStop{"egress-policy", func(context.Context) error { stopWatcher(); return nil }})
				log.Info("egress policy engine enabled",
					"dir", policyDir, "loaded", n, "default_mode", "observe")
				if webServer != nil {
					webServer.SetEgressPolicy(egressPolicyWebAdapter{e: egressPolicyEng, l: egressLedger})
				}
			}
		} else {
			log.Info("egress policy engine disabled — no operator.pub at " + pubPath)
		}
	}
	registerNativeEgressAdmissionAPI(apiSrv, nativeRelease, egressPolicyEng, foundation.EgressGuard)

	// Phase TLS-L2 — opt-in TLS plaintext capture. Default DISABLED.
	// Operator enables via cfg.TLSPlaintext.Enabled + per-binary
	// allow list. Every operator view audits to a file under LogDir.
	var tlsLedger *tlsledger.Ledger
	if cfg.TLSPlaintext.Enabled {
		auditPath := filepath.Join(cfg.Agent.LogDir, "tls-plaintext-access.log")
		af, ferr := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		var auditor tlsledger.AuditLogger
		if ferr != nil {
			log.Warn("tls plaintext audit log open failed — access will NOT be recorded",
				"path", auditPath, "err", ferr)
			auditor = tlsledger.DiscardAuditLogger{}
		} else {
			auditor = tlsledger.NewFileAuditLogger(af)
			defer func() { stopBackground(); _ = af.Close() }()
		}
		tlsLedger = tlsledger.New(tlsledger.Options{
			AllowedBinaries: cfg.TLSPlaintext.AllowedBinaries,
			MaxBodyKB:       cfg.TLSPlaintext.MaxBodyKB,
			RingSize:        cfg.TLSPlaintext.RingSize,
			AuditLogger:     auditor,
		})
		log.Warn("tls plaintext ledger ENABLED — review audit log for every operator view",
			"audit_log", auditPath,
			"allowed_binaries", cfg.TLSPlaintext.AllowedBinaries,
			"ring_size", cfg.TLSPlaintext.RingSize,
			"max_body_kb", cfg.TLSPlaintext.MaxBodyKB,
		)
		if webServer != nil {
			webServer.SetTLSPlaintext(tlsLedger)
		}
	}

	// SP-4 Recorder construction (Task 6). When enabled, build the store +
	// accumulator + recorder; otherwise rec stays nil and the pipeline hook no-ops.
	var rec *recorder.Recorder
	if cfg.Recorder.Enabled {
		cfgAudit.Witness("recorder.enabled", "SP4Recorder")
		cfgAudit.Witness("recorder.path", "SP4Recorder")
		cfgAudit.Witness("recorder.exemplars_per_shape", "SP4Recorder")
		cfgAudit.Witness("recorder.retention_days", "SP4Recorder")
		cfgAudit.Witness("recorder.idle_flush_seconds", "SP4Recorder")
		st, err := recorder.NewStore(recorder.Options{
			Path:              cfg.Recorder.Path,
			ExemplarsPerShape: cfg.Recorder.ExemplarsPerShape,
			RetentionDays:     cfg.Recorder.RetentionDays,
		})
		if err != nil {
			log.Error("recorder store open failed — recorder disabled", "err", err)
		} else {
			idleSec := cfg.Recorder.IdleFlushSeconds
			if idleSec <= 0 {
				idleSec = 60
			}
			acc := recorder.NewAccumulator(time.Duration(idleSec) * time.Second)
			rec = recorder.New(acc, st)
			defer func() {
				stopBackground()
				if err := rec.Close(); err != nil {
					log.Warn("recorder close", "err", err)
				}
			}()
		}
	}

	// Join dispatch before closing the stores and evidence it writes to.
	var databaseVolumeOperation func(context.Context, model.Event) (bool, error)
	if databaseVolume != nil && durableAlerts != nil {
		databaseVolumeOperation = func(opCtx context.Context, ev model.Event) (bool, error) {
			verdicts, err := databaseVolume.ObserveRuntimeOperation(ev, time.Now().UTC())
			if err != nil {
				return false, err
			}
			if len(verdicts) == 0 {
				return false, nil
			}
			if err := deliverDatabaseAlerts(opCtx, databaseVolume, durableAlerts, emit, verdicts, learningControl); err != nil {
				return true, err
			}
			return true, nil
		}
	}
	if generationStore, ok := foundation.SecretTaint.(secrettaint.GenerationStore); ok {
		if err := generationStore.SetStartupBoundary(); err != nil {
			return fmt.Errorf("set secret-taint observation boundary: %w", err)
		}
	}
	// Per-workload fair admission (scoped mode only): dispatch reads from a
	// per-workload round-robin queue instead of straight from the sensors'
	// channel. Nothing is dropped; an over-share workload is throttled and
	// counted (telemetry health: workload_admission).
	var dispatchEvents <-chan model.Event = events
	if cfg.Sensors.EBPF.Scope == "workloads" {
		in, runFair := startFairAdmission()
		dispatchEvents = in
		background.Go("fair-admission", func(fctx context.Context) { runFair(fctx, events) })
	}
	// Store-only novelty filter (config storage.novelty_filter, default off).
	if cfg.Storage.NoveltyFilter {
		if cfg.Sensors.EBPF.Scope != "workloads" {
			log.Warn("storage.novelty_filter is on but sensors.ebpf.scope is not workloads: no workload can be armed, so nothing is filtered")
		}
		nf := &pipeline.NoveltyFilter{
			Workload: currentWorkloadKey,
			Alerts: func() uint64 {
				st := bus.Stats()
				return st.Submitted + st.Suppressed
			},
		}
		noveltyState.Store(nf)
		pipelineStoreSkp = nf
		policies := cagePolicySource()
		background.Go("novelty-refresh", func(nctx context.Context) {
			noveltyRefresh(nctx, nf, cageArmer, policies, log)
		})
	}
	dispatchTask := lifecycle.StartTask(ctx, func(dispatchCtx context.Context) {
		dispatch(dispatchCtx, log, dispatchEvents, bus, apiSrv, hot, ruleEngine, corrEngine,
			yaraScanner, intelMgr, mlDetector,
			procTree, forensicsChain, imgCache, sessionTracker,
			beaconDet, dnsexfilDet, baselineAgg,
			cgroupClassifier, connTable, dnsCollector,
			shmDet, brandDet,
			emit,
			foundation.ColdStore,
			foundation.Catalog,
			egressObs,
			egressLedger,
			egressPolicyEng,
			tracePolicyStore,
			tracePolicyStoreError,
			trustMgr,
			sn,
			appIdentifier,
			vhostCorrelator,
			ipTS,
			procScrapeSensor,
			sniCheck,
			foundation.SourceMinter,
			foundation.FileTaint,
			foundation.SourceStore,
			foundation.BRPMatcher,
			foundation.BRPRuntime,
			foundation.BRPPhases,
			foundation.BRPWriterCache,
			foundation.IntegrityTester,
			foundation.VerifyEngine,
			foundation.BRPEdges,
			foundation.AssetResolver,
			foundation.SecretTaint,
			foundation.EgressGuard,
			foundation.IncidentGraph,
			foundation.SSHBrute,
			foundation.PkgMgr,
			foundation.PkgLifecycle,
			foundation.LongWindow,
			foundation.CDNDNS,
			foundation.FlowStats,
			tlsLedger,
			func() func(pid uint32) string {
				if foundation.AppRegistry == nil {
					return nil
				}
				ar := foundation.AppRegistry
				return func(pid uint32) string {
					cg := readProcCgroup(int32(pid))
					if cg == "" {
						return ""
					}
					return ar.AppForCgroup(cg)
				}
			}(),
			foundation.HotGraph,
			foundation.ProcCache,
			foundation.Origins,
			cfg.WorkflowChain.RecordWindow,
			rec, workloadRegistry, learningGate, freezeLearning, databaseVolumeOperation)
	})
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if err := dispatchTask.Stop(cleanupCtx); err != nil {
			log.Warn("dispatch cleanup incomplete", "err", err)
			_ = dispatchTask.Stop(context.Background())
		}
	}()

	// Run the config audit at startup completion. Logs warnings for
	// any non-default config knob that nothing has registered to
	// consume. This is the architectural lock against the
	// "FileSink rotation / hot.db retention" bug class — three
	// instances logged in ERRORS.md before this lock landed.
	cfgAudit.Witness("agent.strict_config_audit", "configAudit")
	if findings := cfgAudit.Audit(&cfg); len(findings) > 0 {
		for _, f := range findings {
			log.Warn("config knob declared but no consumer registered",
				"key", f.Key, "value", f.Value, "issue", f.Issue,
				"action", "either wire a Witness in code OR remove the field from xhelix.yaml")
		}
		if strictAuditFails(cfg.Agent.StrictConfigAudit, findings) {
			return fmt.Errorf("strict config audit: %d non-default knob(s) have no registered consumer (see warnings above); set agent.strict_config_audit=false to downgrade to warn-only", len(findings))
		}
	} else {
		log.Info("config audit clean — every non-default knob has a registered consumer",
			"stats", cfgAudit.Stats())
	}

	if databaseVolume != nil && durableAlerts != nil {
		background.Go("database-alert-outbox", func(ctx context.Context) {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			lastError := ""
			for {
				if err := deliverDatabaseAlerts(ctx, databaseVolume, durableAlerts, emit, nil, learningControl); err != nil {
					if err.Error() != lastError {
						log.Warn("database alert replay pending", "err", err)
						lastError = err.Error()
					}
				} else {
					lastError = ""
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
	}
	background.Go("sensor-flood-shed", func(ctx context.Context) {
		pollFloodShed(ctx, 5*time.Second, activeSensors, bus, func(ev model.Event) error {
			if forensicsChain == nil {
				return nil
			}
			return forensicsChain.Add(ev)
		}, log)
	})
	if cfg.TelemetryHealth.Enabled {
		background.Go("telemetry-health", func(ctx context.Context) {
			pollTelemetryHealth(ctx, cfg.TelemetryHealth.Interval, lossMonitor, func() []telemetryhealth.Counter {
				counters := runtimeLossCounters(activeSensors, bus, hot, foundation, baselineAgg)
				if tr := dnsCaptureTracker.Load(); tr != nil {
					counters = append(counters, dnsCaptureTelemetryCounter(tr, connTable))
				}
				if baselineRate != nil {
					counters = append(counters, rateDetectorLossCounter(baselineRate))
				}
				if egressObs != nil {
					s := egressObs.Stats()
					metadataLoss := s.MalformedMetadata + s.TruncatedSNI
					metadataTotal := s.LineageAdmissionAttempts + s.DestinationAdmissionAttempts + metadataLoss
					counters = append(counters,
						telemetryhealth.Counter{Name: "detector:egress-lineages", Total: s.LineageAdmissionAttempts, Lost: s.LineageAdmissionRejected},
						telemetryhealth.Counter{Name: "detector:egress-destinations", Total: s.DestinationAdmissionAttempts, Lost: s.DestinationAdmissionRejected},
						telemetryhealth.Counter{Name: "detector:egress-metadata", Total: metadataTotal, Lost: metadataLoss},
					)
				}
				if databaseVolume != nil {
					s := databaseVolume.Stats()
					lost := s.Dropped
					if ^uint64(0)-lost < s.FastRejected {
						lost = ^uint64(0)
					} else {
						lost += s.FastRejected
					}
					if ^uint64(0)-lost < s.FastDropped {
						lost = ^uint64(0)
					} else {
						lost += s.FastDropped
					}
					if s.Blocked && lost < ^uint64(0) {
						lost++
					}
					if s.FastDegraded && lost < ^uint64(0) {
						lost++
					}
					counters = append(counters, telemetryhealth.Counter{Name: "baseline:database-volume", Total: s.Revision, Lost: lost})
				}
				if dedupe != nil {
					s := dedupe.StateStats()
					counters = append(counters, telemetryhealth.Counter{Name: "alert-dedupe:clusters", Total: s.NewKeyObservations, Lost: s.OverflowedObservations})
				}
				if dnsexfilDet != nil {
					s := dnsexfilDet.Stats()
					counters = append(counters,
						telemetryhealth.Counter{Name: "detector:dns-exfil-domains", Total: s.DomainAdmissionAttempts, Lost: s.DomainAdmissionRejected},
						telemetryhealth.Counter{Name: "detector:dns-exfil-malformed", Total: s.Observed + s.MalformedDomains, Lost: s.MalformedDomains},
					)
				}
				if beaconDet != nil {
					s := beaconDet.Stats()
					counters = append(counters,
						telemetryhealth.Counter{Name: "detector:beacon-tracks", Total: s.TrackAdmissionAttempts, Lost: s.TrackAdmissionRejected},
						telemetryhealth.Counter{Name: "detector:beacon-destinations", Total: s.Observed + s.MalformedDestinations, Lost: s.MalformedDestinations},
					)
				}
				counters = append(counters, ruleEvalCounters()...)
				return counters
			}, bus, func(ev model.Event) error {
				if forensicsChain == nil {
					return nil
				}
				return forensicsChain.Add(ev)
			}, log)
		})
	}
	notifyReady()

	<-ctx.Done()
	log.Info("xhelix stopping")

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()
	stopBackground()

	if err := sensorGroup.Stop(stopCtx); err != nil {
		log.Warn("sensor stop error", "err", err)
		if err := sensorGroup.Stop(context.Background()); err != nil {
			log.Warn("sensor cleanup failed", "err", err)
		}
	}
	if err := dispatchTask.Stop(stopCtx); err != nil {
		log.Warn("dispatch stop incomplete", "err", err)
		_ = dispatchTask.Stop(context.Background())
	}

	if execGuard != nil {
		_ = execGuard.Stop()
	}
	if tamperG != nil {
		tamperG.Stop()
	}
	if kintCheck != nil {
		kintCheck.Stop()
	}
	unitLearner.shutdown(unitSample)
	if baselineStore != nil && baselineAgg != nil {
		// Drain in-memory windows so the last hour isn't lost on
		// shutdown. WriteSync (not Push) because by this point the
		// store's writer goroutine has likely already returned via
		// ctx.Done() — the channel has no consumer.
		final := baselineAgg.FlushAll()
		baselineStore.WriteSync(final)
		baselineStore.Stop()
		// Also enqueue for fleet upload if configured. Push() writes
		// to the on-disk queue synchronously; safe to call after the
		// uploader's retry goroutine has exited via ctx.Done — the
		// queued files persist across restart and the next daemon
		// instance will ship them on its first flush cycle.
		if baselineUploader != nil && len(final) > 0 {
			_ = baselineUploader.Push(final)
		}
	}
	if respEngine != nil {
		_ = respEngine.Stop(stopCtx)
	}

	_ = webServer.Stop(stopCtx)
	if enterpriseSrv != nil {
		// Drain the enterprise listener cleanly so connections in
		// flight finish and the bound port is released for reuse.
		// The legacy listener is owned by webServer.Stop above.
		_ = enterpriseSrv.Shutdown(stopCtx)
	}
	if forensicsChain != nil {
		if err := forensicsChain.Close(); err != nil {
			log.Error("final forensics chain flush failed", "err", err)
		}
	}
	closeChainMirror()
	if err := bus.Shutdown(stopCtx); err != nil {
		log.Warn("alert delivery shutdown incomplete", "err", err)
		bus.Wait()
	}
	log.Info("xhelix stopped")
	return nil
}

// dispatch is the thin event-loop wrapper. The per-event handler
// logic lives in pkg/pipeline.Pipeline.Handle — this function only
// owns the select on ctx.Done() and the events channel. Extracted
// in P-RF.7b; behaviour unchanged.
// dedupeConnectOff carries the pipeline.dedupe_connect kill switch to
// dispatch() (set once at startup; the zero value keeps the dedupe ON).
var dedupeConnectOff atomic.Bool

func dispatch(
	ctx context.Context,
	log *slog.Logger,
	events <-chan model.Event,
	bus *alert.Bus,
	apiSrv *localapi.Server,
	hot *store.HotStore,
	eng *rules.Engine,
	corr *correlator.Engine,
	yaraScanner *yara.Scanner,
	intelMgr *intel.Manager,
	mlDetector *ml.AnomalyDetector,
	procTree *proctree.Graph,
	forensicsChain *chain.Chain,
	imgCache *imagecache.Cache,
	sessionTracker *session.Tracker,
	beaconDet *beacon.Detector,
	dnsexfilDet *dnsexfil.Detector,
	baselineAgg *baseline.Aggregator,
	cgroupClassifier *cgroupclass.Classifier,
	connTable *connstate.Table,
	dnsCollector *dnsresolver.Collector,
	shmDet *shmguard.Detector,
	brandDet *brandcheck.Detector,
	emit func(model.Alert),
	coldStore *coldstore.Store,
	cat *catalog.Catalog,
	egressObs *egressmon.Observer,
	egressLedger *egressledger.Ledger,
	egressPolicyEng *egresspolicy.Engine,
	tracePolicyStore *tracepolicy.Store,
	tracePolicyStoreError string,
	trustMgr *trustzone.Manager,
	sn *safetynet.SafetyNet,
	appIdentifier *appident.Identifier,
	vhostCorrelator *vhostcorr.Correlator,
	ipTS *egressmon.IPTimeSeries,
	procScrapeSensor *procscrapesensor.Sensor,
	sniCheck *snicheck.Detector,
	srcMinter *source.Minter,
	fileTaint *source.FileTaint,
	srcStore *source.Store,
	brpMatcher *brp.Matcher,
	brpRuntime *brp.Runtime,
	brpPhases *brpphase.Tracker,
	brpWriterCache *writerattr.Cache,
	integrityTester *integrity.Tester,
	verifyEngine *verify.Engine,
	brpEdges *brp.EdgeSet,
	assetResolver assetclass.Resolver,
	secretTaint secrettaint.Store,
	egressGuard egressguard.Guard,
	incidentGraph incidentgraph.Engine,
	sshBrute *sshbrute.Detector,
	pkgMgrStore *pkgmgr.Store,
	pkgLifecycleTagger *pkglifecycle.Tagger,
	longWindow *longwindow.Store,
	cdnDNS *cdndetect.DNSCache,
	flowStats *flowstats.Counters,
	tlsPlaintext *tlsledger.Ledger,
	appLookup func(pid uint32) string,
	hotGraph *hotgraph.Graph,
	procKeys *canonical.ProcKeyCache,
	origins *lineage.Store,
	recordWindow bool,
	rec *recorder.Recorder,
	workloads *workloadidentity.Registry,
	learningGate func(model.Event) error,
	freezeLearning func(model.Event) (string, error),
	databaseVolumeOperation func(context.Context, model.Event) (bool, error),
) {
	dispatchWorkers := lifecycle.NewGroup(ctx)
	defer func() { _ = dispatchWorkers.Stop(context.Background()) }()
	// Runtime allowlist — overlays /etc/xhelix/runtime-allowlist.yaml
	// on a baked-in default set covering Node/V8, JVM, .NET, Python,
	// dpkg/apt/snap, runc/docker, sudo/systemd. Missing file is not
	// an error; the daemon falls back to defaults. P-PS.25.
	ra, raErr := runtimeallow.LoadFile("/etc/xhelix/runtime-allowlist.yaml")
	if raErr != nil {
		log.Warn("runtime-allowlist load",
			"path", "/etc/xhelix/runtime-allowlist.yaml",
			"err", raErr,
			"fallback", "default set in use")
	} else {
		log.Info("runtime-allowlist loaded",
			"path", "/etc/xhelix/runtime-allowlist.yaml")
	}

	// Vendor catalog (P-AB.1): auto-detect hosting/control-panel
	// stacks installed on the host. Each detected vendor contributes
	// its known binary globs to the runtime allowlist seed so
	// xhelix doesn't treat Plesk/cPanel/etc. as anomalous in the
	// observation window. Missing /usr/share/xhelix/vendors is fine
	// — Default() ships the baked-in catalog.
	vc, _ := vendorcatalog.LoadDir("/usr/share/xhelix/vendors")
	vendorBinaries := vendorcatalog.AllBinaries(vc.AutoDetect())
	if len(vendorBinaries) > 0 {
		ra.Extend(vendorBinaries)
		var names []string
		for _, d := range vc.AutoDetect() {
			names = append(names, d.Vendor)
		}
		log.Info("vendor catalog auto-detected", "vendors", names,
			"binaries_added", len(vendorBinaries))
	}

	// Legacy host-wide records are retained only for diagnostics. Application
	// familiarity and permission approval require authenticated scoped evidence.
	abPath := filepath.Join(daemonStateDir, "autobaseline.db")
	abMgr, abErr := autobaseline.New(autobaseline.Options{
		ObservationOnly: true,
		DBPath:          abPath,
		Observation:     24 * time.Hour,
		IOCCheck:        baselineIOCCheck(intelMgr),
		// PoisonAlert emits a synthetic high-severity alert when the
		// autobaseline rejects a behavior because of an IOC match or
		// because it saw the same image path under multiple SHAs during
		// the observe window (binary-swap poisoning attempt).
		PoisonAlert: func(image, sha256, reason string) {
			bus.Send(model.Alert{
				Class:  1,
				RuleID: "baseline.poison_attempt",
				Reason: reason,
				Mode:   model.ModeDetect,
				Event: model.Event{
					Time:     time.Now().UTC(),
					Sensor:   "autobaseline",
					Severity: model.SeverityHigh,
					Image:    image,
					Tags: map[string]string{
						"exe_sha256":  sha256,
						"poison_kind": reason,
					},
				},
			})
		},
	})
	if abErr != nil {
		log.Warn("autobaseline init failed (continuing without)",
			"path", abPath, "err", abErr)
		abMgr = nil
	} else {
		log.Info("autobaseline ready",
			"mode", string(abMgr.Mode()),
			"db", abPath)
		defer func() {
			_ = dispatchWorkers.Stop(context.Background())
			// Baseline review handlers also read this database. Join them
			// before closing it when daemon cancellation ends dispatch.
			if ctx.Err() != nil && apiSrv != nil {
				_ = apiSrv.Shutdown(context.Background())
			}
			if err := abMgr.Close(); err != nil {
				log.Warn("autobaseline close", "err", err)
			}
		}()
		// Periodic flush + auto-seal probe.
		dispatchWorkers.Go("autobaseline", func(ctx context.Context) {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := abMgr.Tick(ctx); err != nil {
						log.Warn("autobaseline tick", "err", err)
					}
				}
			}
		})
	}

	// Baseline review LocalAPI handler (Phase L1.1). Registered here
	// because abMgr is not yet declared at the earlier apiSrv
	// registration block.
	registerLearningAttributionAPI(apiSrv, baselineAgg, abMgr, workloads != nil)
	apiSrv.RegisterHandler("baseline.review", func(ctx context.Context, _ json.RawMessage) (any, error) {
		if abMgr == nil {
			return nil, fmt.Errorf("autobaseline: not initialised")
		}
		return abMgr.Review(ctx)
	})

	// Safety net localapi handlers (xhelixctl safety). All nil-safe.
	apiSrv.RegisterHandler("safety.list", func(_ context.Context, _ json.RawMessage) (any, error) {
		if sn == nil {
			return map[string][]string{"allow": {}, "block": {}}, nil
		}
		return map[string][]string{"allow": sn.AllowList(), "block": sn.BlockList()}, nil
	})
	apiSrv.RegisterHandler("safety.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		if sn == nil {
			return map[string]any{}, nil
		}
		return sn.Stats(), nil
	})
	apiSrv.RegisterHandler("safety.attempts", func(_ context.Context, params json.RawMessage) (any, error) {
		if sn == nil {
			return []any{}, nil
		}
		var req struct {
			N int `json:"n"`
		}
		req.N = 50
		if len(params) > 0 {
			_ = json.Unmarshal(params, &req)
		}
		if req.N <= 0 {
			req.N = 50
		}
		return sn.RecentAttempts(req.N), nil
	})
	mutateCIDR := func(fn func(string) error) func(context.Context, json.RawMessage) (any, error) {
		return func(_ context.Context, params json.RawMessage) (any, error) {
			if sn == nil {
				return nil, fmt.Errorf("safety net not enabled")
			}
			var req struct {
				CIDR string `json:"cidr"`
			}
			if err := json.Unmarshal(params, &req); err != nil {
				return nil, err
			}
			if err := fn(req.CIDR); err != nil {
				return nil, err
			}
			return map[string]bool{"ok": true}, nil
		}
	}
	apiSrv.RegisterHandler("safety.allow.add", mutateCIDR(func(c string) error { return sn.AddAllow(c) }))
	apiSrv.RegisterHandler("safety.allow.del", mutateCIDR(func(c string) error { return sn.RemoveAllow(c) }))
	apiSrv.RegisterHandler("safety.block.add", mutateCIDR(func(c string) error { return sn.AddBlock(c) }))
	apiSrv.RegisterHandler("safety.block.del", mutateCIDR(func(c string) error { return sn.RemoveBlock(c) }))

	// Egress ledger handlers (Option A — Week 1). Closures capture the
	// egressLedger built below; nil-safe — handlers return empty results
	// if the ledger isn't enabled.
	apiSrv.RegisterHandler("egress.live", func(_ context.Context, params json.RawMessage) (any, error) {
		var f egressledger.FlowFilter
		f.UID, f.CGroupID, f.DestPort = -1, -1, -1
		if len(params) > 0 {
			_ = json.Unmarshal(params, &f)
		}
		return egressLedger.QueryLive(f), nil
	})
	apiSrv.RegisterHandler("egress.timeline", func(_ context.Context, params json.RawMessage) (any, error) {
		var req struct {
			Start  time.Time               `json:"start"`
			End    time.Time               `json:"end"`
			Filter egressledger.FlowFilter `json:"filter"`
		}
		req.Filter.UID, req.Filter.CGroupID, req.Filter.DestPort = -1, -1, -1
		if len(params) > 0 {
			if err := json.Unmarshal(params, &req); err != nil {
				return nil, err
			}
		}
		if req.Start.IsZero() {
			req.Start = time.Now().Add(-1 * time.Hour)
		}
		if req.End.IsZero() {
			req.End = time.Now()
		}
		return egressLedger.QueryTimeline(req.Start, req.End, req.Filter), nil
	})
	apiSrv.RegisterHandler("egress.binary", func(_ context.Context, params json.RawMessage) (any, error) {
		var req struct {
			Binary string    `json:"binary"`
			Start  time.Time `json:"start"`
			End    time.Time `json:"end"`
		}
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		if req.End.IsZero() {
			req.End = time.Now()
		}
		if req.Start.IsZero() {
			req.Start = req.End.Add(-24 * time.Hour)
		}
		return egressLedger.QueryBinary(req.Binary, req.Start, req.End), nil
	})
	apiSrv.RegisterHandler("egress.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return egressLedger.Stats(), nil
	})

	// Egress policy workflow handlers (Week 4). These accept signed
	// SignedPolicy YAML/JSON, validate against operator.pub, and
	// persist to the store. Propose drives the observe→sign workflow
	// from the ledger; install/delete/reload are operator surface.
	apiSrv.RegisterHandler("egress.policy.propose", func(ctx context.Context, params json.RawMessage) (any, error) {
		if egressLedger == nil {
			return nil, fmt.Errorf("egress ledger not enabled")
		}
		var req struct {
			Binary string `json:"binary"`
			Days   int    `json:"days"`
		}
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		if req.Binary == "" {
			return nil, fmt.Errorf("binary is required")
		}
		if req.Days <= 0 {
			req.Days = 14
		}
		end := time.Now()
		start := end.Add(-time.Duration(req.Days) * 24 * time.Hour)
		adapter := ledgerWorkflowAdapter{l: egressLedger}
		props := egresspolicy.ProposeFromLedger(ctx, adapter, []string{req.Binary}, start, end)
		if len(props) == 0 {
			return nil, fmt.Errorf("no proposal generated for %q", req.Binary)
		}
		return props[0], nil
	})
	apiSrv.RegisterHandler("egress.policy.list", func(_ context.Context, _ json.RawMessage) (any, error) {
		if egressPolicyEng == nil || egressPolicyEng.Store() == nil {
			return []egresspolicy.SignedPolicy{}, nil
		}
		return egressPolicyEng.Store().All(), nil
	})
	apiSrv.RegisterHandler("egress.policy.status", func(_ context.Context, _ json.RawMessage) (any, error) {
		if egressPolicyEng == nil || egressPolicyEng.Store() == nil {
			return egresspolicy.RuntimeStatus{LastError: "egress policy engine unavailable"}, nil
		}
		return egressPolicyEng.Store().Status(), nil
	})
	apiSrv.RegisterHandler("egress.policy.install", func(_ context.Context, params json.RawMessage) (any, error) {
		if egressPolicyEng == nil || egressPolicyEng.Store() == nil {
			return nil, fmt.Errorf("egress policy engine not enabled (operator.pub missing?)")
		}
		var sp egresspolicy.SignedPolicy
		if err := json.Unmarshal(params, &sp); err != nil {
			return nil, fmt.Errorf("unmarshal SignedPolicy: %w", err)
		}
		if err := egressPolicyEng.Store().VerifyAndSave(sp); err != nil {
			return nil, fmt.Errorf("install: %w", err)
		}
		// Force a re-scan so the in-memory map reflects the write —
		// VerifyAndSave already updates it, but Reload also picks up
		// any other policies the operator dropped in the directory.
		n, _ := egressPolicyEng.Store().Reload()
		return map[string]any{"installed": sp.Policy.Binary, "loaded_total": n}, nil
	})
	apiSrv.RegisterHandler("egress.policy.delete", func(_ context.Context, params json.RawMessage) (any, error) {
		if egressPolicyEng == nil || egressPolicyEng.Store() == nil {
			return nil, fmt.Errorf("egress policy engine not enabled")
		}
		var req struct {
			Binary string `json:"binary"`
		}
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, err
		}
		if req.Binary == "" {
			return nil, fmt.Errorf("binary is required")
		}
		if err := egressPolicyEng.Store().Delete(req.Binary); err != nil {
			return nil, err
		}
		n, _ := egressPolicyEng.Store().Reload()
		return map[string]any{"deleted": req.Binary, "loaded_total": n}, nil
	})
	apiSrv.RegisterHandler("egress.policy.reload", func(_ context.Context, _ json.RawMessage) (any, error) {
		if egressPolicyEng == nil || egressPolicyEng.Store() == nil {
			return nil, fmt.Errorf("egress policy engine not enabled")
		}
		n, err := egressPolicyEng.Store().Reload()
		out := map[string]any{"loaded": n}
		if err != nil {
			out["error"] = err.Error()
		}
		return out, nil
	})
	registerTracePolicyAPI(apiSrv, tracePolicyStore, tracePolicyStoreError)

	// Burst detectors (P-AB.13). Wired with default thresholds:
	// 80 file-opens in 10s = "credential scan"; 20 spawns in 10s
	// = "process-recon loop". Both have 60s cooldown per PID so a
	// sustained burst from one attacker doesn't flood Slack.
	fileBurstT, spawnBurstT := burstdet.Defaults()
	fileBurst := burstdet.NewCounter(fileBurstT)
	spawnBurst := burstdet.NewCounter(spawnBurstT)
	// Sweep dead PIDs every 5 min so dropped exit events don't
	// leak memory.
	dispatchWorkers.Go("burst-sweep", func(ctx context.Context) {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				fileBurst.Sweep(time.Now(), 10*time.Minute)
				spawnBurst.Sweep(time.Now(), 10*time.Minute)
			}
		}
	})
	log.Info("burst detectors configured",
		"file_window", fileBurstT.Window, "file_count", fileBurstT.Count,
		"spawn_window", spawnBurstT.Window, "spawn_count", spawnBurstT.Count)

	// Learning-window switch: file-backed so an operator (or xhelixctl, or the
	// LocalAPI below) can open/close behavioral learning on a live daemon
	// without a restart. The config value (workflow_chain.record_window) seeds
	// the initial state; the control file is the runtime source of truth.
	recWindow := recordwindow.New(recordwindow.DefaultPath)
	if recordWindow {
		if err := recWindow.SetOpen(true); err != nil {
			log.Warn("record window: could not open from config", "err", err)
		}
	}
	log.Info("learning window", "open", recWindow.Open(), "control", recWindow.Path())
	// recorder.window — get (no body / {}) or set ({"open":true|false}).
	apiSrv.RegisterHandler("recorder.window", func(_ context.Context, raw json.RawMessage) (any, error) {
		var req struct {
			Open *bool `json:"open"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &req)
		}
		if req.Open != nil {
			if err := recWindow.SetOpen(*req.Open); err != nil {
				return nil, err
			}
			log.Info("learning window toggled via LocalAPI", "open", *req.Open)
		}
		result := map[string]any{"open": recWindow.Open(), "control": recWindow.Path()}
		if rec != nil {
			result["recorder"] = rec.Stats()
		}
		return result, nil
	})

	// Observed inter-app topology (Pillar 2). edge.observed returns the learned
	// (from_app → to_app) network edges for operator review / promotion.
	edgeObserver := edgeobserve.New()
	apiSrv.RegisterHandler("edge.observed", func(_ context.Context, _ json.RawMessage) (any, error) {
		return edgeObserver.Snapshot(), nil
	})

	// brp.reload — hot-reload the signed-profile library so a promoted profile
	// goes live without a daemon restart. Reads the same dirs as startup.
	if brpMatcher != nil {
		apiSrv.RegisterHandler("brp.reload", func(_ context.Context, _ json.RawMessage) (any, error) {
			loaded, rejected, err := brpMatcher.Reload("/usr/share/xhelix/brp", "/etc/xhelix/brp")
			if err != nil {
				log.Warn("brp hot-reload I/O error", "err", err)
			}
			log.Info("brp profile library hot-reloaded",
				"loaded", loaded, "rejected", rejected, "size", brpMatcher.Size())
			return map[string]any{"loaded": loaded, "rejected": rejected, "size": brpMatcher.Size()}, nil
		})
	}

	p := &pipeline.Pipeline{
		RequireAuthenticatedAttribution: true,
		Workloads:                       workloads,
		Log:                             log,
		HotStore:                        hot,
		StoreFilter:                     pipelineStoreSkp,
		Rules:                           eng,
		Correlator:                      corr,
		YaraScanner:                     yaraScanner,
		IntelMgr:                        intelMgr,
		DomainRep:                       reputationService.Load(),
		MLDetector:                      mlDetector,
		ProcTree:                        procTree,
		ForensicsChain:                  forensicsChain,
		ImageCache:                      imgCache,
		SessionTracker:                  sessionTracker,
		BeaconDet:                       beaconDet,
		WorkloadKey:                     currentWorkloadKey, // fair per-workload beacon track admission
		DNSExfilDet:                     dnsexfilDet,
		BaselineAgg:                     baselineAgg,
		UnitBaselineAgg:                 unitLearningAgg.Load(),
		CageWorkloads:                   cagePipelineResolverArmed(log), // + armed-policy lookups for pivot/beacon
		CagePivot:                       newWiredCagePivot(),            // loopback relay + DNS-tunnel detections (pkg/pipeline/cage_pivot.go)
		AttributionBlind:                attributionBlind.Load(),
		UnitShadow:                      unitShadowSink(),  // Phase P5 shadow gate (nil until the policy API registers it)
		UnitEventTime:                   vclockEventTime(), // nil in every release build (vclock_release.go)
		CGroupClassifier:                cgroupClassifier,
		ConnTable:                       connTable,
		DNSCollector:                    dnsCollector,
		ShmDet:                          shmDet,
		BrandDet:                        brandDet,
		Catalog:                         cat,
		ColdStore:                       coldStore,
		RuntimeAllow:                    ra,
		AutoBaseline:                    abMgr,
		FileReadBurst:                   fileBurst,
		SpawnBurst:                      spawnBurst,
		Emit:                            emit,
		EgressObserver:                  egressObs,
		AppIdent:                        appIdentifier,
		VhostCorr:                       vhostCorrelator,
		IPTimeSeries:                    ipTS,
		ProcScrape:                      procScrapeSensor,
		SNICheck:                        sniCheck,
		UnitSNICapture:                  unitSNICaptureActive.Load(),
		UnitSNICaptureSince:             unitSNICaptureSinceTime(),
		UnitDNSAttribution:              dnsAttributionHook(dnsCaptureTracker.Load()),
		DNSCapture:                      dnsCaptureTracker.Load(),
		SourceMinter:                    srcMinter,
		SystemdRoots:                    systemdroot.New(),
		WebRoots:                        webroot.New(),
		Requests:                        requestscope.New(),
		Hops: hopjoin.New(hopjoin.Config{ClientExes: requestFCGIConfig.clientExes,
			PendingTTL: uint64(requestFCGIConfig.pendingTTL.Nanoseconds())}),
		FCGIPorts:          requestFCGIConfig.ports,
		RequestKernel:      requestKernelHealth,
		FileChain:          newFileChainEngine(),
		FileChainKernel:    fileChainKernelHealth,
		LearnRequestChains: requestFCGIConfig.learnChains,
		ContainerRoots:     containerroot.New(),
		FileTaint:          fileTaint,
		SourceStore:        srcStore,
		BRPMatcher:         brpMatcher,
		BRPRuntime:         brpRuntime,
		BRPPhases:          brpPhases,
		BRPWriterCache:     brpWriterCache,
		IntegrityTester:    integrityTester,
		VerifyEngine:       verifyEngine,
		BRPEdges:           brpEdges,
		EdgeObserver:       edgeObserver,
		AssetResolver:      assetResolver,
		SecretTaint:        secretTaint,
		EgressGuard:        egressGuard,
		IncidentGraph:      incidentGraph,
		SSHBrute:           sshBrute,
		PkgMgr:             pkgMgrStore,
		PkgLifecycle:       pkgLifecycleTagger,
		LongWindow:         longWindow,
		CDNDNS:             cdnDNS,
		FlowStats:          flowStats,
		EgressLedger:       egressLedger,
		AppLookup:          appLookup,
		HotGraph:           hotGraph,
		ProcKeys:           procKeys,
		// DestClassifier drives smart per-class CIDR bucketing in the
		// ledger (exact IP for raw/unknown/intel_bad; /16 for cdn/cloud).
		// Wired with intelMgr so threat-intel-matched IPs classify as
		// intel_bad → exact-IP forensic capture in the ledger. nil
		// intelMgr would still satisfy the interface (typed-nil trap)
		// and panic inside Classify — guard with explicit nil check.
		DestClassifier: func() *destclass.Classifier {
			var dc *destclass.Classifier
			if intelMgr != nil {
				dc = destclass.New(destclass.WithIntel(intelMgr))
			} else {
				dc = destclass.New()
			}
			// Org-based fallback: when CIDR/SNI tables miss, the geoip
			// ASN org name still reveals major cloud/CDN operators. Uses
			// a seed-loaded geoip instance (the seed already carries the
			// major cloud/CDN ASN orgs); operator CSV enrichment of the
			// org tier is a future hoist of the daemon-level geoDB.
			orgGeo := geoip.NewInMemory()
			orgGeo.Load(geoip.SeedEntries())
			dc.SetOrgProvider(geoOrgAdapter{db: orgGeo})
			return dc
		}(),
		EgressPolicy:            egressPolicyEng,
		TrustZone:               trustMgr,
		TLSPlaintext:            tlsPlaintext,
		Origins:                 origins,
		RecordWindow:            recWindow,
		Recorder:                rec,
		LearningGate:            learningGate,
		FreezeLearning:          freezeLearning,
		DatabaseVolumeOperation: databaseVolumeOperation,
		DedupeConnectOff:        dedupeConnectOff.Load(),
	}
	// Connect dedupe counters beside the flow ratios (xhelixctl netflow stats).
	if connTable != nil {
		connTable.SetDedupeReporter(p.ConnectDedupeStats)
	}
	// P2b-D: ssh login -> sudo -> commands on one chain. The binder joins kernel
	// audit sessions (loginuid, sessionid) to sshd "Accepted" anchors; the join
	// rules live in pkg/sessionchain. Login names resolve through os/user (pure
	// Go /etc/passwd under CGO_ENABLED=0); an unresolvable name never joins.
	p.SessionBinder = sessionchain.New(sessionchain.Config{ResolveUID: resolveLoginUID})
	// An "Accepted" line the identity tailer drops (channel full) is a session
	// that can never bind: surfaced in session.stats and as a ratio caveat.
	if sshLoginDropped != nil {
		p.SessionBinder.SetLossSource(sshLoginDropped)
	}
	apiSrv.RegisterHandler("filechain.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return p.FileChainStats(), nil
	})
	apiSrv.RegisterHandler("request.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return p.RequestStats(), nil
	})
	apiSrv.RegisterHandler("hop.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return p.HopStats(), nil
	})
	apiSrv.RegisterHandler("session.stats", func(_ context.Context, _ json.RawMessage) (any, error) {
		return p.SessionStats(), nil
	})
	if rec != nil {
		dispatchWorkers.Go("recorder-flush", func(ctx context.Context) {
			tk := time.NewTicker(30 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-tk.C:
					// Pick up out-of-band learning-window toggles (e.g. an
					// operator touching/removing the control file directly).
					recWindow.Refresh()
					if err := rec.Tick(now); err != nil && log != nil {
						log.Warn("recorder tick", "err", err)
					}
				}
			}
		})
	}
	p.Run(ctx, events)
}

// tryDecodeKey accepts an ed25519 public key as either hex or base64.
// Whitespace and a trailing newline are tolerated. Returns the decoded
// bytes (which the caller should length-check against
// ed25519.PublicKeySize). Falls through to base64 if hex fails.
func tryDecodeKey(raw []byte) []byte {
	s := strings.TrimSpace(string(raw))
	// Strip a "ed25519:" prefix if someone hand-wrote one.
	s = strings.TrimPrefix(s, "ed25519:")
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return b
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b
	}
	return nil
}

// synthVerdictAlert builds the synthesized verdict.incident alert emitted
// when a process lineage crosses the score threshold. It carries the
// triggering event and a human-readable chain of contributing signals.
// binaryOfEvent derives the binary identity for fleet-rarity lookups —
// Image when present, else Comm. Mirrors the baseline aggregator's window
// binary derivation (firstNonEmpty(Image, Comm)) so the agent's Lookup
// binary matches the binary the aggregator uploaded.
func binaryOfEvent(ev model.Event) string {
	if ev.Image != "" {
		return ev.Image
	}
	return ev.Comm
}

func synthVerdictAlert(trigger model.Alert, v *lineagescore.Verdict) *model.Alert {
	parts := make([]string, 0, len(v.Contributors))
	for _, c := range v.Contributors {
		parts = append(parts, fmt.Sprintf("%s(+%d)", c.RuleID, c.Weight))
	}
	ev := trigger.Event
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	} else {
		// copy so we don't mutate the triggering event's map
		cp := make(map[string]string, len(ev.Tags)+2)
		for k, val := range ev.Tags {
			cp[k] = val
		}
		ev.Tags = cp
	}
	ev.Tags["verdict_tier"] = v.Tier
	ev.Tags["verdict_score"] = strconv.Itoa(v.Score)
	if v.Campaign {
		// a campaign is its own incident: no consumer may root it through the
		// trigger event's dropped-file tags
		for k := range ev.Tags {
			if strings.HasPrefix(k, "dropped_") {
				delete(ev.Tags, k)
			}
		}
	}
	if v.Key == "" || v.KeyKind == "legacy_lineage" {
		return &model.Alert{
			Event:  ev,
			RuleID: "verdict.incident",
			Reason: fmt.Sprintf("[%s] lineage %d score %d: %s",
				v.Tier, v.LineageRoot, v.Score, strings.Join(parts, " -> ")),
			Class: 1,
		}
	}
	// P2b-H: chain-keyed incident (or campaign). Every value below is derived
	// from stamped kernel-side facts and label()-filtered; no route/host/comm.
	if own := ev.Tags["chain_id"]; own != "" {
		ev.Tags["trigger_chain_id"] = own
	}
	ev.Tags["incident_key"] = v.Key
	ev.Tags["key_kind"] = v.KeyKind
	ev.Tags["verdict_signals"] = strconv.Itoa(v.Signals)
	ev.Tags["verdict_pidgens"] = strconv.Itoa(v.PIDGens)
	rule := "verdict.incident"
	what := "chain " + v.Ctx.ChainID
	if v.Campaign {
		rule = "verdict.campaign"
		what = "campaign " + v.Key
		delete(ev.Tags, "chain_id")
		ev.Tags["campaign_chains"] = strconv.Itoa(len(v.Members))
		ms := v.Members
		if len(ms) > 20 {
			ms = ms[:20]
		}
		ev.Tags["campaign_members"] = strings.Join(ms, ",")
	} else if v.Ctx.ChainID != "" {
		ev.Tags["chain_id"] = v.Ctx.ChainID // the incident's chain, not the trigger's own
	} else {
		delete(ev.Tags, "chain_id")
		what = "fallback key " + v.Key
	}
	if len(v.LinkedFrom) > 0 {
		// writer chain(s) related to this incident by a dropped fact whose
		// events kept this incident's own key (side reference, never a merge)
		ev.Tags["linked_from"] = strings.Join(v.LinkedFrom, ",")
	}
	if v.Ctx.RootType != "" {
		ev.Tags["incident_root_type"] = v.Ctx.RootType
	}
	if v.Ctx.Phase != "" {
		ev.Tags["incident_phase"] = v.Ctx.Phase
	}
	if v.Ctx.RequestID != "" {
		ev.Tags["incident_request_id"] = v.Ctx.RequestID
	}
	if v.Ctx.Ingress != "" {
		ev.Tags["incident_ingress"] = v.Ctx.Ingress
	}
	if len(v.Steps) > 0 {
		ev.Tags["incident_steps"] = stepsTag(v.Steps)
	}
	return &model.Alert{
		Event:  ev,
		RuleID: rule,
		Reason: fmt.Sprintf("[%s] %s (%s) score %d: %s",
			v.Tier, what, v.KeyKind, v.Score, strings.Join(parts, " -> ")),
		Class: 1,
	}
}

// geoOrgAdapter adapts a *geoip.InMemory to destclass.OrgProvider, exposing
// the ASN org name for org-based cloud/CDN classification (EO.4).
type geoOrgAdapter struct{ db *geoip.InMemory }

func (g geoOrgAdapter) OrgOf(ip net.IP) (org, asn string, ok bool) {
	if g.db == nil || ip == nil {
		return "", "", false
	}
	r, found := g.db.Lookup(ip.String())
	if !found || r.ASNOrg == "" {
		return "", "", false
	}
	return r.ASNOrg, r.ASN, true
}
