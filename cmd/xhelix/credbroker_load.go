package main

import (
	"context"
	"log/slog"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/credbroker"
)

// loadCredBroker constructs the daemon's credbroker.Broker.
// Reads the master key from /var/lib/xhelix/credbroker.key (creates
// it if missing) and the policy contract from
// /etc/xhelix/credbroker.yaml. Missing rules deny; invalid policy disables release.
func loadCredBroker(log *slog.Logger) *credbroker.Broker {
	return loadCredBrokerPaths(log, "/var/lib/xhelix/credbroker.key", "/etc/xhelix/credbroker.yaml", "/etc/xhelix/contracts.d")
}

// Separate paths keep failure validation isolated from host credentials.
func loadCredBrokerPaths(log *slog.Logger, keyPath, contractPath, appDir string) *credbroker.Broker {
	key, err := credbroker.LoadOrCreateMasterKey(keyPath)
	if err != nil {
		log.Warn("credbroker master key unavailable; credential decisions disabled", "err", err)
		return credbroker.NewBroker(nil, 0)
	}
	defer clear(key)
	sealer, err := credbroker.NewAESGCMSealer(key, "default")
	if err != nil {
		log.Warn("credbroker sealer init failed; credential decisions disabled", "err", err)
		return credbroker.NewBroker(nil, 0)
	}

	b := credbroker.NewBroker(sealer, 0)

	contract, err := credbroker.LoadContract(contractPath)
	if err != nil {
		log.Warn("credbroker contract load failed; credential decisions disabled", "err", err)
		return credbroker.NewBroker(nil, 0)
	} else {
		log.Info("credbroker contract loaded",
			"path", contractPath,
			"rules", len(contract.Rules),
			"default_deny", contract.DefaultDeny)
	}
	b.WithContract(contract)

	// Layer-2 contracts: /etc/xhelix/contracts.d/*.yaml. Each file is
	// a per-app declared access policy (binary + allowed sealed
	// paths + optional SHA pin + parent shape + rate cap). Missing
	// dir is silently OK. Any parse error disables release rather than allowing
	// a partially loaded set to fall back to broader Layer-1 grants.
	appSet, errs := credbroker.LoadAppContractsDir(appDir)
	for _, e := range errs {
		log.Warn("credbroker app-contract load error", "err", e)
	}
	if len(errs) > 0 {
		return credbroker.NewBroker(nil, 0)
	}
	if n := len(appSet.Contracts()); n > 0 {
		log.Info("credbroker Layer-2 app contracts loaded", "count", n)
	}
	b.WithAppContracts(appSet)

	return b
}

// startFanGate brings up the fanotify-based file_open interception
// gate on Linux. Walks /var/lib/xhelix/sealed/ (and any operator-
// configured roots) to find .sealed files and FAN_MARK them with
// FAN_OPEN_PERM. From that point on every open(2) of a sealed file
// suspends until the broker's Decide returns. Honey decoys (.honey)
// are also marked and every open emits a high-confidence alert.
//
// emit (may be nil) is the daemon's alert publisher. When non-nil
// the fangate routes every deny / honey-touch into model.Alert so
// the rule engine, sinks, and pkg/takeover scorer all observe it.
//
// Failure modes (all logged + degrade gracefully — the rest of
// xhelix keeps working):
//   - missing CAP_SYS_ADMIN: FanotifyInit returns EPERM
//   - non-Linux: returns "linux only" error
//   - no .sealed files present yet: count=0 (operator seals
//     credentials later via `xhelixctl credbroker seal`)
func startFanGate(ctx context.Context, log *slog.Logger, broker *credbroker.Broker, ptCfg config.PlaintextGateConfig, emit func(a interface{})) {
	gate, err := credbroker.NewFanGate(broker, log)
	if err != nil {
		log.Warn("credbroker fangate disabled (init failed)", "err", err)
		return
	}
	if emit != nil {
		em := &credBrokerAlertEmitter{emit: castEmit(emit)}
		gate.WithAlertEmitter(em)
	}
	sealRoots := []string{
		"/var/lib/xhelix/sealed",
		"/root/.aws", "/root/.gcp", "/root/.kube", "/root/.docker",
		"/root/.config/gh", "/root/.config/gcloud", "/root/.config/op",
		"/etc/xhelix/sealed",
	}
	totalSealed := 0
	totalHoney := 0
	for _, root := range sealRoots {
		n, _ := gate.MarkSealedFilesIn(root)
		totalSealed += n
		h, _ := gate.MarkHoneyFilesIn(root)
		totalHoney += h
	}

	// Plaintext credential gate (P-PLAINTEXT). Defaults to
	// detect-only — every open of a watched plaintext credential
	// file produces an AlertPlaintextRead with the full reader
	// lineage. Operator flips to enforce mode via
	// credbroker.plaintext.enforce: true in xhelix.yaml; then
	// non-allowlisted readers are denied at FAN_OPEN_PERM time.
	plaintextPaths := append(credbroker.DefaultPlaintextPaths(), ptCfg.ExtraPaths...)
	totalPlaintext, plaintextErrs := gate.MarkPlaintextPaths(plaintextPaths)
	if len(plaintextErrs) > 0 {
		// Per-path errors are expected (file doesn't exist on this
		// host); only loud-warn if EVERY path failed.
		if totalPlaintext == 0 {
			log.Warn("credbroker plaintext gate: no paths marked",
				"first_err", plaintextErrs[0])
		}
	}
	gate.SetPlaintextAllowlist(
		append(credbroker.DefaultPlaintextReaderComms(), ptCfg.ExtraReaderComms...),
		append(credbroker.DefaultPlaintextReaderImages(), ptCfg.ExtraReaderImages...),
		append(credbroker.DefaultPlaintextReaderImageGlobs(), ptCfg.ExtraReaderImageGlobs...),
	)
	gate.SetPlaintextEnforce(ptCfg.Enforce)

	if err := gate.Start(ctx); err != nil {
		log.Warn("credbroker fangate start failed", "err", err)
		return
	}
	log.Info("credbroker fangate started",
		"sealed_files_marked", totalSealed,
		"honey_files_marked", totalHoney,
		"plaintext_files_marked", totalPlaintext,
		"plaintext_enforce", gate.PlaintextEnforce(),
		"seal_roots", sealRoots)
}
