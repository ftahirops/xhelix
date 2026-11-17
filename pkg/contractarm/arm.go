package contractarm

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/prevent/apparmor"
)

// ServiceSpec is the minimal per-service input the Armorer needs. The
// caller maps a compiled service into this shape — contractarm stays
// decoupled from contractcompiler.
type ServiceSpec struct {
	Unit             string
	SeccompDirective string            // "SystemCallFilter=~…" or ""
	AppArmor         *apparmor.Profile // nil = no AppArmor for this service
	EgressDirective  string            // "IPAddressAllow=…\nIPAddressDeny=any" or ""
}

// ServiceStatus is the per-service arm result/state.
type ServiceStatus struct {
	Unit       string `json:"unit"`
	Armed      bool   `json:"armed"`
	DropInPath string `json:"drop_in_path,omitempty"`
	Seccomp    bool   `json:"seccomp"`
	AppArmor   bool   `json:"apparmor"`
	Warning    string `json:"warning,omitempty"`
}

// ArmResult is returned by Arm/Disarm.
type ArmResult struct {
	App            string          `json:"app"`
	Services       []ServiceStatus `json:"services"`
	PendingRestart bool            `json:"pending_restart"`
}

// Armorer installs/removes systemd unit drop-ins to arm or disarm a
// compiled contract. All systemd interaction goes through Runner so the
// flow is unit-testable and the destructive op is isolated.
type Armorer struct {
	mu         sync.Mutex
	SystemdDir string // default /etc/systemd/system
	// SystemdUnitDirs are additional systemd unit source roots to inspect
	// before unloading a managed AppArmor profile. New configures the standard
	// vendor, administrator, runtime, and generator directories.
	SystemdUnitDirs []string
	ApparmorDir     string // default apparmor.DefaultProfileDir
	Apparmor        bool   // attempt AppArmor arming
	Runner          func(args ...string) error
	// AppArmorLoad and AppArmorUnload are injectable for transaction tests.
	// Production defaults invoke apparmor_parser directly.
	AppArmorLoad   func(path string) error
	AppArmorUnload func(path string) error
	// AppArmorLoaded reads the kernel's loaded-profile state. Managed profile
	// cleanup requires this readback before removal and after an unload.
	AppArmorLoaded func(name string) (bool, error)
	Now            func() time.Time
	// SettleDelay is how long to wait between is-active polls after a
	// restart before declaring a service failed. Default 1s; set 0 in tests.
	SettleDelay time.Duration
	// SettleTries is how many times is-active is polled. Default 3.
	SettleTries int
	// ReadServiceActivation returns one coherent systemd active-state and
	// activation-generation snapshot for crash-safe restart recovery.
	ReadServiceActivation     func(unit string) (ServiceActivation, error)
	checkpointServiceRecovery func(serviceRecoveryIntent) error
	// sleep is injectable so tests don't actually wait. Defaults to time.Sleep.
	sleep func(time.Duration)
}

type dropInSnapshot struct {
	exists bool
	data   []byte
	mode   os.FileMode
}

// New returns an Armorer with production defaults. AppArmor arming is
// enabled only when the host actually supports it.
func New() *Armorer {
	return &Armorer{
		SystemdDir: "/etc/systemd/system",
		SystemdUnitDirs: []string{
			"/etc/systemd/system", "/run/systemd/system",
			"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
			"/run/systemd/generator.early", "/run/systemd/generator", "/run/systemd/generator.late",
		},
		ApparmorDir:           apparmor.DefaultProfileDir,
		Apparmor:              apparmor.Available(),
		Runner:                defaultRunner,
		Now:                   time.Now,
		SettleDelay:           time.Second,
		SettleTries:           3,
		ReadServiceActivation: readSystemdServiceActivation,
	}
}

// Arm journals each prior managed drop-in and AppArmor profile before
// mutation, loads profiles, and runs `systemctl daemon-reload`. It does NOT
// restart any service — enforcement applies on the next (re)start. Returns
// the per-service status with PendingRestart=true when anything was armed.
// Interrupted transactions are restored before another Arm can proceed.
func (a *Armorer) Arm(app, mode string, svcs []ServiceSpec) (ArmResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := ArmResult{App: app}
	var journalEntries []recoveryEntry
	journalSeen := make(map[string]struct{})
	if err := a.recoverLocked(); err != nil {
		return res, fmt.Errorf("contractarm: recover interrupted transaction: %w", err)
	}

	rollback := func() error {
		return a.recoverLocked()
	}
	recordPreimage := func(root, path string, snapshot dropInSnapshot) error {
		key := root + "\x00" + path
		if _, ok := journalSeen[key]; ok {
			return nil
		}
		entry, err := a.makeRecoveryEntry(root, path, snapshot)
		if err != nil {
			return err
		}
		journalEntries = append(journalEntries, entry)
		if err := a.writeRecoveryJournalEntries(journalEntries); err != nil {
			journalEntries = journalEntries[:len(journalEntries)-1]
			return err
		}
		journalSeen[key] = struct{}{}
		return nil
	}

	for _, svc := range svcs {
		st := ServiceStatus{Unit: svc.Unit}

		apparmorName := ""
		if a.Apparmor && svc.AppArmor != nil && svc.AppArmor.Body != "" {
			if !validAppArmorName(svc.AppArmor.Name) {
				rollbackErr := rollback()
				return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: invalid AppArmor profile name"), rollbackErr)
			}
			profilePath := filepath.Join(a.apparmorDir(), svc.AppArmor.Name)
			if _, err := a.recoveryTarget("apparmor", svc.AppArmor.Name); err != nil {
				rollbackErr := rollback()
				return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: unsafe AppArmor profile path: %w", err), rollbackErr)
			}
			snapshot, err := snapshotDropIn(profilePath)
			if err == nil {
				err = recordPreimage("apparmor", profilePath, snapshot)
			}
			if err == nil {
				err = a.installAppArmor(*svc.AppArmor, journalEntries)
			}
			if err == nil {
				apparmorName = svc.AppArmor.Name
				st.AppArmor = true
			} else {
				rollbackErr := rollback()
				return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: AppArmor activation failed: %w", err), rollbackErr)
			}
		}

		text := RenderDropIn(app, mode, svc.Unit, svc.SeccompDirective, apparmorName, svc.EgressDirective, a.now())
		if text == "" {
			// Nothing to enforce for this service.
			res.Services = append(res.Services, st)
			continue
		}
		st.Seccomp = svc.SeccompDirective != ""

		dir := a.dropInDir(svc.Unit)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: mkdir %s: %w", dir, err), rollbackErr)
		}
		path := filepath.Join(dir, DropInName(app))
		snapshot, err := snapshotDropIn(path)
		if err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: inspect %s: %w", path, err), rollbackErr)
		}
		// Persist the pre-image before changing this unit. The journal is
		// rewritten atomically after every snapshot so a crash at any point
		// can restore every path already touched by this transaction.
		if err := recordPreimage("systemd", path, snapshot); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: persist recovery journal: %w", err), rollbackErr)
		}
		if err := atomicWrite(path, []byte(text), 0o644); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: write %s: %w", path, err), rollbackErr)
		}
		st.Armed = true
		st.DropInPath = path
		res.Services = append(res.Services, st)
	}

	if len(journalEntries) > 0 {
		if err := a.Runner("daemon-reload"); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: daemon-reload: %w", err), rollbackErr)
		}
		if err := a.clearRecoveryJournal(); err != nil {
			return ArmResult{App: app}, fmt.Errorf("contractarm: committed policy but recovery journal remains: %w", err)
		}
		res.PendingRestart = true
	}
	return res, nil
}

type recoveryEntry struct {
	Path    string `json:"path"`
	Root    string `json:"root,omitempty"`
	Exists  bool   `json:"exists"`
	Data    []byte `json:"data"`
	Mode    uint32 `json:"mode,omitempty"`
	Applied bool   `json:"applied,omitempty"`
}

type recoveryJournal struct {
	Version         int                    `json:"version"`
	Entries         []recoveryEntry        `json:"entries"`
	Phase           string                 `json:"phase,omitempty"`
	ServiceRecovery *serviceRecoveryIntent `json:"service_recovery,omitempty"`
}

type serviceRecoveryIntent struct {
	App      string                `json:"app"`
	Units    []serviceRecoveryUnit `json:"units"`
	Profiles []string              `json:"profiles,omitempty"`
}

type serviceRecoveryUnit struct {
	Unit                        string `json:"unit"`
	Recovered                   bool   `json:"recovered,omitempty"`
	RestartPrepared             bool   `json:"restart_prepared,omitempty"`
	RestartWasActive            bool   `json:"restart_was_active,omitempty"`
	RestartActivationGeneration string `json:"restart_activation_generation,omitempty"`
}

// ServiceActivation captures systemd's ActiveState and a generation token
// identifying the current activation. InvocationID is preferred; monotonic
// active-enter time is the compatibility fallback.
type ServiceActivation struct {
	Active     bool
	Generation string
}

const maxRecoveryJournalBytes = 16 << 20

func (a *Armorer) journalPath() string {
	return filepath.Join(a.systemdDir(), ".xhelix-contractarm-recovery.json")
}

func (a *Armorer) systemdDir() string {
	if a.SystemdDir == "" {
		return "/etc/systemd/system"
	}
	return filepath.Clean(a.SystemdDir)
}

func (a *Armorer) apparmorDir() string {
	if a.ApparmorDir == "" {
		return apparmor.DefaultProfileDir
	}
	return filepath.Clean(a.ApparmorDir)
}

func (a *Armorer) makeRecoveryEntry(root, path string, snapshot dropInSnapshot) (recoveryEntry, error) {
	base := a.systemdDir()
	if root == "apparmor" {
		base = a.apparmorDir()
	} else if root != "systemd" {
		return recoveryEntry{}, fmt.Errorf("unknown managed artifact root")
	}
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return recoveryEntry{}, fmt.Errorf("unsafe managed path %s", path)
	}
	entry := recoveryEntry{Root: root, Path: rel, Exists: snapshot.exists}
	if snapshot.exists {
		entry.Data = append([]byte{}, snapshot.data...)
		entry.Mode = uint32(snapshot.mode.Perm())
	}
	return entry, nil
}

// writeRecoveryJournal durably records snapshots before their paths are
// mutated. Existing journal entries are carried forward in transaction order.
func (a *Armorer) writeRecoveryJournal(snapshots map[string]dropInSnapshot, touched []string, current string) error {
	ordered := append(append([]string(nil), touched...), current)
	entries := make([]recoveryEntry, 0, len(ordered))
	for _, path := range ordered {
		snapshot, ok := snapshots[path]
		if !ok {
			return fmt.Errorf("missing snapshot for %s", path)
		}
		entry, err := a.makeRecoveryEntry("systemd", path, snapshot)
		if err != nil {
			return err
		}
		entries = append(entries, entry)
	}
	return a.writeRecoveryJournalEntries(entries)
}

func (a *Armorer) writeRecoveryJournalEntries(entries []recoveryEntry) error {
	if len(entries) == 0 || len(entries) > 256 {
		return fmt.Errorf("recovery transaction exceeds entry limit")
	}
	journal := recoveryJournal{Version: 2, Entries: append([]recoveryEntry(nil), entries...)}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if len(raw) > maxRecoveryJournalBytes {
		return fmt.Errorf("recovery transaction exceeds journal size limit")
	}
	return atomicWrite(a.journalPath(), raw, 0o600)
}

func (a *Armorer) writeServiceRecoveryIntent(intent serviceRecoveryIntent) error {
	if len(intent.Units) == 0 || len(intent.Units) > 256 {
		return fmt.Errorf("service recovery unit count outside supported bounds")
	}
	name := DropInName(intent.App)
	if app, ok := appFromDropIn(name); !ok || app != intent.App {
		return fmt.Errorf("invalid application for service recovery")
	}
	seen := make(map[string]struct{}, len(intent.Units))
	for _, unit := range intent.Units {
		if unit.Unit == "" || safeUnit(unit.Unit) != unit.Unit {
			return fmt.Errorf("invalid unit in service recovery intent")
		}
		if _, exists := seen[unit.Unit]; exists {
			return fmt.Errorf("duplicate unit in service recovery intent")
		}
		if err := validateRestartCheckpoint(unit); err != nil {
			return err
		}
		seen[unit.Unit] = struct{}{}
	}
	seenProfiles := make(map[string]struct{}, len(intent.Profiles))
	for _, profile := range intent.Profiles {
		if !validAppArmorName(profile) {
			return fmt.Errorf("invalid AppArmor profile in service recovery intent")
		}
		if _, exists := seenProfiles[profile]; exists {
			return fmt.Errorf("duplicate AppArmor profile in service recovery intent")
		}
		seenProfiles[profile] = struct{}{}
	}
	journal := recoveryJournal{Version: 4, Phase: "restart-and-verify", ServiceRecovery: &intent}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if len(raw) > maxRecoveryJournalBytes {
		return fmt.Errorf("service recovery intent exceeds journal size limit")
	}
	return atomicWrite(a.journalPath(), raw, 0o600)
}

func validateRestartCheckpoint(unit serviceRecoveryUnit) error {
	if unit.Recovered && !unit.RestartPrepared {
		return fmt.Errorf("recovered service lacks a prepared restart checkpoint")
	}
	if unit.RestartPrepared && unit.RestartWasActive == (unit.RestartActivationGeneration == "") {
		return fmt.Errorf("invalid pre-restart activation identity")
	}
	if !unit.RestartPrepared && (unit.RestartWasActive || unit.RestartActivationGeneration != "") {
		return fmt.Errorf("unprepared service has restart identity data")
	}
	if len(unit.RestartActivationGeneration) > 256 || strings.ContainsAny(unit.RestartActivationGeneration, "\x00\r\n") {
		return fmt.Errorf("invalid pre-restart activation generation")
	}
	return nil
}

func (a *Armorer) serviceActivation(unit string) (ServiceActivation, error) {
	if unit == "" || safeUnit(unit) != unit {
		return ServiceActivation{}, fmt.Errorf("invalid systemd unit name")
	}
	read := a.ReadServiceActivation
	if read == nil {
		read = readSystemdServiceActivation
	}
	activation, err := read(unit)
	if err != nil {
		return ServiceActivation{}, err
	}
	if activation.Active {
		activation.Generation = strings.TrimSpace(activation.Generation)
		if activation.Generation == "" || len(activation.Generation) > 256 || strings.ContainsAny(activation.Generation, "\x00\r\n") {
			return ServiceActivation{}, fmt.Errorf("active systemd unit has no valid activation generation")
		}
	} else {
		activation.Generation = ""
	}
	return activation, nil
}

func (a *Armorer) persistServiceRecoveryCheckpoint(intent serviceRecoveryIntent) error {
	if a.checkpointServiceRecovery != nil {
		return a.checkpointServiceRecovery(intent)
	}
	return a.writeServiceRecoveryIntent(intent)
}

func (a *Armorer) markAppArmorApplied(entries []recoveryEntry, profilePath string) error {
	rel, err := filepath.Rel(a.apparmorDir(), profilePath)
	if err != nil {
		return err
	}
	for i := range entries {
		if entries[i].Root == "apparmor" && entries[i].Path == rel {
			entries[i].Applied = true
			return a.writeRecoveryJournalEntries(entries)
		}
	}
	return fmt.Errorf("missing AppArmor pre-image journal entry")
}

func (a *Armorer) installAppArmor(profile apparmor.Profile, entries []recoveryEntry) error {
	if profile.Name == "" || profile.Body == "" || !validAppArmorName(profile.Name) {
		return fmt.Errorf("invalid generated AppArmor profile")
	}
	path := filepath.Join(a.apparmorDir(), profile.Name)
	if err := atomicWrite(path, []byte(profile.Body), 0o644); err != nil {
		return fmt.Errorf("write AppArmor profile: %w", err)
	}
	if err := a.markAppArmorApplied(entries, path); err != nil {
		return fmt.Errorf("mark AppArmor activation in journal: %w", err)
	}
	if err := a.loadAppArmor(path); err != nil {
		return err
	}
	return nil
}

func validAppArmorName(name string) bool {
	if !strings.HasPrefix(name, apparmor.ProfileNamePrefix+".") || filepath.Base(name) != name || name == apparmor.ProfileNamePrefix+"." {
		return false
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func runAppArmorParser(args ...string) error {
	parser := ""
	for _, candidate := range []string{"/usr/sbin/apparmor_parser", "/sbin/apparmor_parser", "/usr/bin/apparmor_parser"} {
		if _, err := os.Stat(candidate); err == nil {
			parser = candidate
			break
		}
	}
	if parser == "" {
		var err error
		parser, err = exec.LookPath("apparmor_parser")
		if err != nil {
			return fmt.Errorf("apparmor_parser not found: %w", err)
		}
	}
	cmd := exec.Command(parser, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("apparmor_parser %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (a *Armorer) loadAppArmor(path string) error {
	if a.AppArmorLoad != nil {
		return a.AppArmorLoad(path)
	}
	return runAppArmorParser("-r", "--write-cache", path)
}

func (a *Armorer) unloadAppArmor(path string) error {
	if a.AppArmorUnload != nil {
		return a.AppArmorUnload(path)
	}
	return runAppArmorParser("-R", path)
}

// Recover restores the managed filesystem and AppArmor pre-image of an
// interrupted activation/disarm transaction, or completes a pending unarmed
// service-recovery intent. Call at daemon startup and before every mutation.
func (a *Armorer) Recover() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.recoverLocked()
}

func (a *Armorer) recoverLocked() error {
	path := a.journalPath()
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("recovery journal is not a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("recovery journal permissions are not exactly 0600")
	}
	if info.Size() <= 0 || info.Size() > maxRecoveryJournalBytes {
		return fmt.Errorf("recovery journal size is outside supported bounds")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var journal recoveryJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return fmt.Errorf("invalid recovery journal: %w", err)
	}
	canonical, err := json.Marshal(journal)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fmt.Errorf("recovery journal is not canonical")
	}
	if journal.Version == 3 || journal.Version == 4 {
		if journal.Phase != "restart-and-verify" || journal.ServiceRecovery == nil || len(journal.Entries) != 0 {
			return fmt.Errorf("unsupported or invalid service recovery journal")
		}
		if journal.Version == 3 {
			// v3 checkpointed only a boolean after is-active. Preserve completed
			// units, but let unfinished units capture the stronger generation
			// checkpoint before any further restart.
			for i := range journal.ServiceRecovery.Units {
				unit := &journal.ServiceRecovery.Units[i]
				if unit.RestartPrepared || unit.RestartWasActive || unit.RestartActivationGeneration != "" {
					return fmt.Errorf("legacy service recovery journal contains v4 restart fields")
				}
				if unit.Recovered {
					unit.RestartPrepared = true
				}
			}
		}
		return a.recoverServiceRecoveryLocked(journal.ServiceRecovery)
	}
	if (journal.Version != 1 && journal.Version != 2) || len(journal.Entries) == 0 || len(journal.Entries) > 256 || journal.Phase != "" || journal.ServiceRecovery != nil {
		return fmt.Errorf("unsupported or invalid recovery journal")
	}
	seen := make(map[string]struct{}, len(journal.Entries))
	for _, entry := range journal.Entries {
		if journal.Version == 1 && entry.Root != "" {
			return fmt.Errorf("unsupported root in legacy recovery journal")
		}
		if journal.Version == 2 && entry.Root != "systemd" && entry.Root != "apparmor" {
			return fmt.Errorf("invalid recovery journal root")
		}
		if entry.Applied && entry.Root != "apparmor" {
			return fmt.Errorf("invalid applied marker in recovery journal")
		}
		root := entry.Root
		if root == "" {
			root = "systemd"
		}
		key := root + "\x00" + entry.Path
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate recovery journal path")
		}
		seen[key] = struct{}{}
		if entry.Exists {
			if len(entry.Data) > 1<<20 || entry.Data == nil || entry.Mode&^uint32(0o777) != 0 || entry.Mode == 0 {
				return fmt.Errorf("invalid recovery snapshot")
			}
		} else if len(entry.Data) != 0 || entry.Mode != 0 {
			return fmt.Errorf("unexpected data for absent recovery snapshot")
		}
	}
	for i := len(journal.Entries) - 1; i >= 0; i-- {
		entry := journal.Entries[i]
		root := entry.Root
		if root == "" {
			root = "systemd"
		}
		target, err := a.recoveryTarget(root, entry.Path)
		if err != nil {
			return err
		}
		if root == "apparmor" {
			if err := a.restoreAppArmorEntry(target, entry); err != nil {
				return fmt.Errorf("restore AppArmor artifact %s: %w", target, err)
			}
			continue
		}
		if entry.Exists {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := atomicWrite(target, entry.Data, os.FileMode(entry.Mode)); err != nil {
				return fmt.Errorf("restore %s: %w", target, err)
			}
		} else if err := removeManagedFile(target); err != nil {
			return fmt.Errorf("remove interrupted policy %s: %w", target, err)
		}
	}
	if err := a.Runner("daemon-reload"); err != nil {
		return fmt.Errorf("daemon-reload recovered policy: %w", err)
	}
	return a.clearRecoveryJournal()
}

// recoverServiceRecoveryLocked completes a durable auto-rollback intent. The
// journal represents the desired unarmed state, so recovery removes generated
// policy, reloads systemd, restarts each affected unit unconstrained, verifies
// it active, then clears the intent. The caller holds a.mu.
func (a *Armorer) recoverServiceRecoveryLocked(intent *serviceRecoveryIntent) error {
	if intent == nil || len(intent.Units) == 0 || len(intent.Units) > 256 {
		return fmt.Errorf("invalid service recovery intent")
	}
	name := DropInName(intent.App)
	if app, ok := appFromDropIn(name); !ok || app != intent.App {
		return fmt.Errorf("invalid application in service recovery intent")
	}
	seenUnits := make(map[string]struct{}, len(intent.Units))
	excluded := make(map[string]struct{}, len(intent.Units))
	for _, unit := range intent.Units {
		if unit.Unit == "" || safeUnit(unit.Unit) != unit.Unit {
			return fmt.Errorf("invalid unit in service recovery intent")
		}
		if _, exists := seenUnits[unit.Unit]; exists {
			return fmt.Errorf("duplicate unit in service recovery intent")
		}
		if err := validateRestartCheckpoint(unit); err != nil {
			return err
		}
		seenUnits[unit.Unit] = struct{}{}
		excluded[filepath.Join(a.dropInDir(unit.Unit), name)] = struct{}{}
	}
	profiles := make(map[string]string, len(intent.Profiles))
	for _, profile := range intent.Profiles {
		if !validAppArmorName(profile) {
			return fmt.Errorf("invalid AppArmor profile in service recovery intent")
		}
		if _, exists := profiles[profile]; exists {
			return fmt.Errorf("duplicate AppArmor profile in service recovery intent")
		}
		if _, err := a.recoveryTarget("apparmor", profile); err != nil {
			return fmt.Errorf("unsafe service recovery profile: %w", err)
		}
		profiles[profile] = filepath.Join(a.apparmorDir(), profile)
	}
	dropIns := make([]string, 0, len(intent.Units))
	for _, unit := range intent.Units {
		path := filepath.Join(a.dropInDir(unit.Unit), name)
		if _, err := a.recoveryTarget("systemd", filepath.Join(safeUnit(unit.Unit)+".d", name)); err != nil {
			return fmt.Errorf("unsafe service recovery drop-in: %w", err)
		}
		snapshot, err := snapshotDropIn(path)
		if err != nil {
			return err
		}
		if !snapshot.exists {
			continue
		}
		dropIns = append(dropIns, path)
	}
	profileNames := make([]string, 0, len(profiles))
	for profile := range profiles {
		profileNames = append(profileNames, profile)
	}
	sort.Strings(profileNames)
	for _, profile := range profileNames {
		path := profiles[profile]
		referenced, err := a.appArmorProfileReferencedOutside(profile, excluded)
		if err != nil {
			return fmt.Errorf("check service recovery profile references: %w", err)
		}
		if referenced {
			continue
		}
		if err := a.unloadAndRemoveAppArmorProfile(profile, path); err != nil {
			return fmt.Errorf("service recovery AppArmor profile %s: %w", profile, err)
		}
	}
	for _, path := range dropIns {
		if err := removeManagedFile(path); err != nil {
			return fmt.Errorf("remove service recovery policy: %w", err)
		}
	}
	if err := a.Runner("daemon-reload"); err != nil {
		return fmt.Errorf("daemon-reload service recovery policy: %w", err)
	}
	for i := range intent.Units {
		unitState := &intent.Units[i]
		if unitState.Recovered {
			continue
		}
		unit := unitState.Unit
		if !unitState.RestartPrepared {
			before, err := a.serviceActivation(unit)
			if err != nil {
				return fmt.Errorf("read pre-restart activation for %s: %w", unit, err)
			}
			unitState.RestartPrepared = true
			unitState.RestartWasActive = before.Active
			unitState.RestartActivationGeneration = before.Generation
			if err := a.persistServiceRecoveryCheckpoint(*intent); err != nil {
				return fmt.Errorf("persist pre-restart activation for %s: %w", unit, err)
			}
		}
		current, err := a.serviceActivation(unit)
		if err != nil {
			return fmt.Errorf("read current activation for %s: %w", unit, err)
		}
		if current.Active && (!unitState.RestartWasActive || current.Generation != unitState.RestartActivationGeneration) {
			unitState.Recovered = true
			if err := a.persistServiceRecoveryCheckpoint(*intent); err != nil {
				return fmt.Errorf("persist observed restart for %s: %w", unit, err)
			}
			continue
		}
		if err := a.Runner("reset-failed", "--", safeUnit(unit)); err != nil {
			return fmt.Errorf("reset-failed %s during service recovery: %w", unit, err)
		}
		if err := a.Runner("restart", "--", safeUnit(unit)); err != nil {
			return fmt.Errorf("restart %s during service recovery: %w", unit, err)
		}
		current, err = a.serviceActivation(unit)
		if err != nil {
			return fmt.Errorf("verify restarted activation for %s: %w", unit, err)
		}
		if !current.Active {
			return fmt.Errorf("%s did not become active during service recovery", unit)
		}
		if unitState.RestartWasActive && current.Generation == unitState.RestartActivationGeneration {
			return fmt.Errorf("%s remained in its pre-restart activation after restart", unit)
		}
		unitState.Recovered = true
		if err := a.persistServiceRecoveryCheckpoint(*intent); err != nil {
			return fmt.Errorf("persist verified service recovery for %s: %w", unit, err)
		}
	}
	return a.clearRecoveryJournal()
}

func (a *Armorer) beginServiceRecoveryLocked(app string, units []string) error {
	if len(units) != 1 || units[0] == "" || safeUnit(units[0]) != units[0] {
		return fmt.Errorf("service recovery requires one canonical unit")
	}
	name := DropInName(app)
	if resolved, ok := appFromDropIn(name); !ok || resolved != app {
		return fmt.Errorf("invalid application for service recovery")
	}
	intent := serviceRecoveryIntent{App: app, Units: []serviceRecoveryUnit{{Unit: units[0]}}}
	path := filepath.Join(a.dropInDir(units[0]), name)
	if _, err := a.recoveryTarget("systemd", filepath.Join(safeUnit(units[0])+".d", name)); err != nil {
		return fmt.Errorf("unsafe service recovery drop-in: %w", err)
	}
	snapshot, err := snapshotDropIn(path)
	if err != nil {
		return err
	}
	if snapshot.exists {
		profile, err := appArmorProfileFromDropIn(snapshot.data)
		if err != nil {
			return fmt.Errorf("inspect service recovery AppArmor directive: %w", err)
		}
		if profile != "" {
			referenced, err := a.appArmorProfileReferencedOutside(profile, map[string]struct{}{path: {}})
			if err != nil {
				return fmt.Errorf("check service recovery profile references: %w", err)
			}
			if !referenced {
				if _, err := a.recoveryTarget("apparmor", profile); err != nil {
					return fmt.Errorf("unsafe service recovery profile: %w", err)
				}
				profileSnapshot, err := snapshotDropIn(filepath.Join(a.apparmorDir(), profile))
				if err != nil {
					return err
				}
				if !profileSnapshot.exists {
					return fmt.Errorf("referenced AppArmor profile is missing; loaded state is ambiguous")
				}
				intent.Profiles = append(intent.Profiles, profile)
			}
		}
	}
	if err := a.writeServiceRecoveryIntent(intent); err != nil {
		return fmt.Errorf("persist service recovery intent: %w", err)
	}
	return a.recoverServiceRecoveryLocked(&intent)
}

func (a *Armorer) appArmorProfileLoaded(name string) (bool, error) {
	if !validAppArmorName(name) {
		return false, fmt.Errorf("invalid AppArmor profile name")
	}
	if a.AppArmorLoaded != nil {
		return a.AppArmorLoaded(name)
	}
	f, err := os.Open("/sys/kernel/security/apparmor/profiles")
	if err != nil {
		return false, fmt.Errorf("open AppArmor profile state: %w", err)
	}
	defer f.Close()
	return appArmorProfileLoadedIn(f, name)
}

func appArmorProfileLoadedIn(source io.Reader, name string) (bool, error) {
	if !validAppArmorName(name) {
		return false, fmt.Errorf("invalid AppArmor profile name")
	}
	reader := bufio.NewReaderSize(io.LimitReader(source, (4<<20)+1), 4096)
	var consumed int
	for {
		line, readErr := reader.ReadSlice('\n')
		consumed += len(line)
		if consumed > 4<<20 {
			return false, fmt.Errorf("AppArmor profile state exceeds read limit")
		}
		if readErr == bufio.ErrBufferFull {
			return false, fmt.Errorf("AppArmor profile state line exceeds read limit")
		}
		state := strings.TrimSpace(string(line))
		state = strings.TrimSuffix(state, " (enforce)")
		state = strings.TrimSuffix(state, " (complain)")
		if state == name {
			return true, nil
		}
		if readErr == io.EOF {
			return false, nil
		}
		if readErr != nil {
			return false, readErr
		}
	}
}

func (a *Armorer) recoveryTarget(root, rel string) (string, error) {
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || filepath.IsAbs(clean) || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe recovery journal path")
	}
	base := a.systemdDir()
	if root == "systemd" {
		parts := strings.Split(clean, string(filepath.Separator))
		if len(parts) != 2 || !strings.HasSuffix(parts[0], ".service.d") {
			return "", fmt.Errorf("recovery journal path is outside managed service drop-ins")
		}
		unit := strings.TrimSuffix(parts[0], ".d")
		app, ok := appFromDropIn(parts[1])
		if unit == "" || safeUnit(unit) != unit || !ok || DropInName(app) != parts[1] {
			return "", fmt.Errorf("recovery journal path is not a canonical managed drop-in")
		}
	} else if root == "apparmor" {
		if filepath.Base(clean) != clean || !validAppArmorName(clean) {
			return "", fmt.Errorf("recovery journal path is not a canonical AppArmor profile")
		}
		base = a.apparmorDir()
	} else {
		return "", fmt.Errorf("unknown recovery journal root")
	}
	target := filepath.Join(base, clean)
	if !strings.HasPrefix(target, base+string(filepath.Separator)) {
		return "", fmt.Errorf("recovery path escaped systemd directory")
	}
	for current := base; ; {
		info, err := os.Lstat(current)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("symlink in recovery path %s", current)
		}
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		if current == target {
			if err == nil && !info.Mode().IsRegular() {
				return "", fmt.Errorf("recovery target is not a regular file")
			}
			break
		}
		relToTarget, _ := filepath.Rel(current, target)
		part := strings.SplitN(relToTarget, string(filepath.Separator), 2)[0]
		current = filepath.Join(current, part)
	}
	return target, nil
}

func (a *Armorer) restoreAppArmorEntry(target string, entry recoveryEntry) error {
	info, err := os.Lstat(target)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("profile path is not a regular file")
	}
	if entry.Exists {
		if err := atomicWrite(target, entry.Data, os.FileMode(entry.Mode)); err != nil {
			return err
		}
		if err := a.loadAppArmor(target); err != nil {
			return fmt.Errorf("reload previous profile: %w", err)
		}
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if entry.Applied || err == nil {
		if err := a.unloadAndRemoveAppArmorProfile(filepath.Base(target), target); err != nil {
			return fmt.Errorf("remove interrupted profile: %w", err)
		}
	}
	return nil
}

func removeManagedFile(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("managed path is not a regular file")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (a *Armorer) unloadAndRemoveAppArmorProfile(name, path string) error {
	info, statErr := os.Lstat(path)
	profileExists := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	if profileExists && !info.Mode().IsRegular() {
		return fmt.Errorf("managed AppArmor profile is not a regular file")
	}
	loaded, err := a.appArmorProfileLoaded(name)
	if err != nil {
		return fmt.Errorf("read loaded AppArmor state for %s: %w", name, err)
	}
	if loaded {
		if !profileExists {
			return fmt.Errorf("AppArmor profile %s remains loaded but its managed policy file is missing", name)
		}
		if err := a.unloadAppArmor(path); err != nil {
			return fmt.Errorf("unload AppArmor profile %s: %w", name, err)
		}
		loaded, err = a.appArmorProfileLoaded(name)
		if err != nil {
			return fmt.Errorf("verify AppArmor unload for %s: %w", name, err)
		}
		if loaded {
			return fmt.Errorf("AppArmor profile %s remains loaded after unload", name)
		}
	}
	if profileExists {
		return removeManagedFile(path)
	}
	return nil
}

func (a *Armorer) clearRecoveryJournal() error {
	path := a.journalPath()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	dir, err := os.Open(a.systemdDir())
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func snapshotDropIn(path string) (dropInSnapshot, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return dropInSnapshot{}, nil
	}
	if err != nil {
		return dropInSnapshot{}, err
	}
	if !info.Mode().IsRegular() {
		return dropInSnapshot{}, fmt.Errorf("managed drop-in is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return dropInSnapshot{}, err
	}
	return dropInSnapshot{exists: true, data: data, mode: info.Mode().Perm()}, nil
}

// atomicWrite makes an individual drop-in replacement all-or-nothing. The
// rollback path uses the same helper to restore a previous reviewed policy.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".xhelix-dropin-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func withRollback(cause, rollbackErr error) error {
	if rollbackErr != nil {
		return fmt.Errorf("%w (%v)", cause, rollbackErr)
	}
	return fmt.Errorf("%w (rolled back)", cause)
}

// Disarm removes the drop-in for each unit, unloads AppArmor profiles,
// and runs daemon-reload. Enforcement fully clears on the next restart;
// removing the drop-in means a future start is unconstrained.
func (a *Armorer) Disarm(app string, svcs []ServiceSpec) (ArmResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := ArmResult{App: app}
	changed := false
	var entries []recoveryEntry
	seen := make(map[string]struct{})
	record := func(root, path string, snapshot dropInSnapshot) error {
		key := root + "\x00" + path
		if _, ok := seen[key]; ok {
			return nil
		}
		entry, err := a.makeRecoveryEntry(root, path, snapshot)
		if err != nil {
			return err
		}
		entries = append(entries, entry)
		if err := a.writeRecoveryJournalEntries(entries); err != nil {
			entries = entries[:len(entries)-1]
			return err
		}
		seen[key] = struct{}{}
		return nil
	}
	rollback := func(cause error) (ArmResult, error) {
		if err := a.recoverLocked(); err != nil {
			return res, fmt.Errorf("%w (rollback incomplete: %v)", cause, err)
		}
		return res, cause
	}
	if err := a.recoverLocked(); err != nil {
		return res, fmt.Errorf("contractarm: recover interrupted transaction before disarm: %w", err)
	}
	excludedDropIns := make(map[string]struct{}, len(svcs))
	for _, svc := range svcs {
		excludedDropIns[filepath.Join(a.dropInDir(svc.Unit), DropInName(app))] = struct{}{}
	}
	for _, svc := range svcs {
		st := ServiceStatus{Unit: svc.Unit}
		path := filepath.Join(a.dropInDir(svc.Unit), DropInName(app))
		if snapshot, err := snapshotDropIn(path); err != nil {
			return rollback(fmt.Errorf("contractarm: inspect drop-in before disarm: %w", err))
		} else if snapshot.exists {
			if err := record("systemd", path, snapshot); err != nil {
				return rollback(fmt.Errorf("contractarm: journal drop-in before disarm: %w", err))
			}
			if err := removeManagedFile(path); err != nil {
				return rollback(fmt.Errorf("contractarm: remove drop-in: %w", err))
			}
			changed = true
		}
		if a.Apparmor && svc.AppArmor != nil && svc.AppArmor.Name != "" {
			if !validAppArmorName(svc.AppArmor.Name) {
				return rollback(fmt.Errorf("contractarm: invalid AppArmor profile name"))
			}
			aaPath := filepath.Join(a.apparmorDir(), svc.AppArmor.Name)
			if _, err := a.recoveryTarget("apparmor", svc.AppArmor.Name); err != nil {
				return rollback(fmt.Errorf("contractarm: unsafe AppArmor profile path: %w", err))
			}
			referenced, err := a.appArmorProfileReferencedOutside(svc.AppArmor.Name, excludedDropIns)
			if err != nil {
				return rollback(fmt.Errorf("contractarm: check shared AppArmor profile references: %w", err))
			}
			if referenced {
				res.Services = append(res.Services, st)
				continue
			}
			if snapshot, err := snapshotDropIn(aaPath); err != nil {
				return rollback(fmt.Errorf("contractarm: inspect AppArmor profile before disarm: %w", err))
			} else if snapshot.exists {
				if err := record("apparmor", aaPath, snapshot); err != nil {
					return rollback(fmt.Errorf("contractarm: journal AppArmor profile before disarm: %w", err))
				}
			}
			if err := a.unloadAndRemoveAppArmorProfile(svc.AppArmor.Name, aaPath); err != nil {
				return rollback(fmt.Errorf("contractarm: remove AppArmor profile: %w", err))
			}
		}
		res.Services = append(res.Services, st)
	}
	if changed {
		if err := a.Runner("daemon-reload"); err != nil {
			return rollback(fmt.Errorf("contractarm: daemon-reload: %w", err))
		}
		res.PendingRestart = true // a running service still has the old filter until restart
	}
	if len(entries) > 0 {
		if err := a.clearRecoveryJournal(); err != nil {
			return res, fmt.Errorf("contractarm: disarm committed but recovery journal remains: %w", err)
		}
	}
	return res, nil
}

// Restart issues `systemctl try-restart` for each unit — the disruptive
// step that makes an armed (or disarmed) policy take effect on the live
// process. try-restart only restarts units that are currently running.
func (a *Armorer) Restart(units []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.recoverLocked(); err != nil {
		return fmt.Errorf("contractarm: recover interrupted transaction before restart: %w", err)
	}
	for _, u := range units {
		// "--" terminates option parsing so a unit name can never be
		// interpreted as a systemctl flag (registry validation already
		// forbids a leading dash; this is defense in depth).
		if err := a.Runner("try-restart", "--", safeUnit(u)); err != nil {
			return fmt.Errorf("contractarm: try-restart %s: %w", u, err)
		}
	}
	return nil
}

// DisarmUnits removes the xhelix drop-in for each of the named units of
// an app and runs daemon-reload if anything changed. Used by the
// reconciler to clean up orphaned arms (deleted/downgraded apps) where
// only the unit names are known, not the full ServiceSpecs.
func (a *Armorer) DisarmUnits(app string, units []string) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.removeManagedUnitsLocked(app, units)
}

// removeManagedUnitsLocked removes managed drop-ins and any generated
// AppArmor profile they reference as one journaled transaction. The caller
// holds a.mu. A failure restores all pre-images; an interrupted operation is
// recovered before the next mutating call.
func (a *Armorer) removeManagedUnitsLocked(app string, units []string) (int, error) {
	if err := a.recoverLocked(); err != nil {
		return 0, fmt.Errorf("contractarm: recover interrupted transaction before removal: %w", err)
	}
	var entries []recoveryEntry
	seen := make(map[string]struct{})
	record := func(root, path string, snapshot dropInSnapshot) error {
		key := root + "\x00" + path
		if _, ok := seen[key]; ok {
			return nil
		}
		entry, err := a.makeRecoveryEntry(root, path, snapshot)
		if err != nil {
			return err
		}
		entries = append(entries, entry)
		if err := a.writeRecoveryJournalEntries(entries); err != nil {
			entries = entries[:len(entries)-1]
			return err
		}
		seen[key] = struct{}{}
		return nil
	}
	rollback := func(cause error) (int, error) {
		if err := a.recoverLocked(); err != nil {
			return 0, fmt.Errorf("%w (rollback incomplete: %v)", cause, err)
		}
		return 0, cause
	}
	removed := 0
	excluded := make(map[string]struct{}, len(units))
	handledProfiles := make(map[string]struct{})
	for _, unit := range units {
		excluded[filepath.Join(a.dropInDir(unit), DropInName(app))] = struct{}{}
	}
	for _, unit := range units {
		path := filepath.Join(a.dropInDir(unit), DropInName(app))
		snapshot, err := snapshotDropIn(path)
		if err != nil {
			return rollback(fmt.Errorf("contractarm: inspect managed drop-in: %w", err))
		}
		if !snapshot.exists {
			continue
		}
		profileName, err := appArmorProfileFromDropIn(snapshot.data)
		if err != nil {
			return rollback(fmt.Errorf("contractarm: inspect AppArmor directive: %w", err))
		}
		if profileName != "" {
			if _, done := handledProfiles[profileName]; done {
				profileName = ""
			}
		}
		if profileName != "" {
			referenced, err := a.appArmorProfileReferencedOutside(profileName, excluded)
			if err != nil {
				return rollback(fmt.Errorf("contractarm: check shared AppArmor profile references: %w", err))
			}
			if referenced {
				handledProfiles[profileName] = struct{}{}
				if err := record("systemd", path, snapshot); err != nil {
					return rollback(fmt.Errorf("contractarm: journal managed drop-in: %w", err))
				}
				if err := removeManagedFile(path); err != nil {
					return rollback(fmt.Errorf("contractarm: remove managed drop-in: %w", err))
				}
				removed++
				continue
			}
		}
		if err := record("systemd", path, snapshot); err != nil {
			return rollback(fmt.Errorf("contractarm: journal managed drop-in: %w", err))
		}
		if profileName != "" {
			profilePath := filepath.Join(a.apparmorDir(), profileName)
			if _, err := a.recoveryTarget("apparmor", profileName); err != nil {
				return rollback(fmt.Errorf("contractarm: unsafe referenced AppArmor profile: %w", err))
			}
			profileSnapshot, err := snapshotDropIn(profilePath)
			if err != nil {
				return rollback(fmt.Errorf("contractarm: inspect referenced AppArmor profile: %w", err))
			}
			if !profileSnapshot.exists {
				return rollback(fmt.Errorf("contractarm: referenced AppArmor profile is missing; refusing ambiguous cleanup"))
			}
			if err := record("apparmor", profilePath, profileSnapshot); err != nil {
				return rollback(fmt.Errorf("contractarm: journal AppArmor profile: %w", err))
			}
			if err := a.unloadAndRemoveAppArmorProfile(profileName, profilePath); err != nil {
				return rollback(fmt.Errorf("contractarm: remove AppArmor profile: %w", err))
			}
			handledProfiles[profileName] = struct{}{}
		}
		if err := removeManagedFile(path); err != nil {
			return rollback(fmt.Errorf("contractarm: remove managed drop-in: %w", err))
		}
		removed++
	}
	if removed == 0 {
		return 0, nil
	}
	if err := a.Runner("daemon-reload"); err != nil {
		return rollback(fmt.Errorf("contractarm: daemon-reload after removal: %w", err))
	}
	if err := a.clearRecoveryJournal(); err != nil {
		return removed, fmt.Errorf("contractarm: removal committed but recovery journal remains: %w", err)
	}
	return removed, nil
}

func appArmorProfileFromDropIn(raw []byte) (string, error) {
	profile := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "AppArmorProfile=") {
			continue
		}
		if profile != "" {
			return "", fmt.Errorf("multiple AppArmorProfile directives")
		}
		profile = strings.TrimSpace(strings.TrimPrefix(line, "AppArmorProfile="))
		if !validAppArmorName(profile) {
			return "", fmt.Errorf("invalid generated AppArmor profile name")
		}
	}
	return profile, nil
}

func (a *Armorer) appArmorProfileReferencedOutside(profile string, excluded map[string]struct{}) (bool, error) {
	const (
		maxEntries = 65536
		maxBytes   = 32 << 20
		maxFile    = 1 << 20
	)
	entriesSeen, bytesRead := 0, int64(0)
	for _, root := range a.systemdUnitDirs() {
		root = filepath.Clean(root)
		rootInfo, err := os.Stat(root)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("inspect systemd unit source root %s: %w", root, err)
		}
		if !rootInfo.IsDir() {
			return false, fmt.Errorf("systemd unit source root is not a directory: %s", root)
		}
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			return false, fmt.Errorf("resolve systemd unit source root %s: %w", root, err)
		}
		root = resolvedRoot
		err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) && path == root {
				return filepath.SkipDir
			}
			if walkErr != nil {
				return walkErr
			}
			entriesSeen++
			if entriesSeen > maxEntries {
				return fmt.Errorf("systemd unit source scan exceeds entry limit")
			}
			if path == root {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 && strings.HasSuffix(entry.Name(), ".service.d") {
				return fmt.Errorf("cannot verify AppArmor references through symlinked drop-in directory %s", path)
			}
			if entry.IsDir() {
				return nil
			}
			isUnit := strings.HasSuffix(entry.Name(), ".service")
			isDropIn := strings.Contains(filepath.ToSlash(path), ".service.d/") && strings.HasSuffix(entry.Name(), ".conf")
			if !isUnit && !isDropIn {
				return nil
			}
			if _, ok := excluded[path]; ok {
				return nil
			}
			info, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("inspect systemd unit source %s: %w", path, err)
			}
			if !info.Mode().IsRegular() || info.Size() > maxFile {
				return fmt.Errorf("systemd unit source is not a bounded regular file: %s", path)
			}
			if info.Size() > maxBytes-bytesRead {
				return fmt.Errorf("systemd unit source scan exceeds byte limit")
			}
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			data, readErr := io.ReadAll(io.LimitReader(file, maxFile+1))
			closeErr := file.Close()
			if readErr != nil {
				return readErr
			}
			if closeErr != nil {
				return closeErr
			}
			if len(data) > maxFile {
				return fmt.Errorf("systemd unit source exceeds read limit: %s", path)
			}
			bytesRead += int64(len(data))
			if hasAppArmorProfileDirective(data, profile) {
				return errAppArmorProfileReferenced
			}
			return nil
		})
		if errors.Is(err, errAppArmorProfileReferenced) {
			return true, nil
		}
		if err != nil {
			return false, fmt.Errorf("scan systemd unit sources in %s: %w", root, err)
		}
	}
	return false, nil
}

var errAppArmorProfileReferenced = errors.New("AppArmor profile referenced")

func (a *Armorer) systemdUnitDirs() []string {
	seen := make(map[string]struct{}, len(a.SystemdUnitDirs)+1)
	dirs := make([]string, 0, len(a.SystemdUnitDirs)+1)
	add := func(path string) {
		if path == "" {
			return
		}
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		dirs = append(dirs, path)
	}
	add(a.systemdDir())
	for _, path := range a.SystemdUnitDirs {
		add(path)
	}
	return dirs
}

func hasAppArmorProfileDirective(raw []byte, profile string) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "AppArmorProfile" && strings.TrimSpace(value) == profile {
			return true
		}
	}
	return false
}

// RolledBack names a unit whose arm was auto-reverted after it failed to
// come back active post-restart, with the failure detail.
type RolledBack struct {
	Unit   string `json:"unit"`
	Reason string `json:"reason"`
}

// RestartAndVerify restarts each unit, then verifies it became active.
// Any unit that does NOT return to active is treated as bricked-by-policy:
// its drop-in is removed, systemd reloaded, and the unit restarted again
// UNCONSTRAINED so availability is restored. The auto-rollback fires ONLY
// on this unambiguous availability failure — never on deny volume, which
// is attacker-controllable.
//
// Returns the list of units that were rolled back (empty = all healthy).
func (a *Armorer) RestartAndVerify(app string, units []string) ([]RolledBack, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.recoverLocked(); err != nil {
		return nil, fmt.Errorf("contractarm: recover interrupted transaction before restart verification: %w", err)
	}
	for _, u := range units {
		if err := a.Runner("try-restart", "--", safeUnit(u)); err != nil {
			return nil, fmt.Errorf("contractarm: try-restart %s: %w", u, err)
		}
	}
	var rolled []RolledBack
	for _, u := range units {
		if a.isActive(u) {
			continue
		}
		// Keep a durable desired-unarmed intent until systemd reload, reset,
		// unconstrained restart and active-state readback all succeed. Startup
		// recovery resumes this phase before any later policy mutation.
		if err := a.beginServiceRecoveryLocked(app, []string{u}); err != nil {
			rolled = append(rolled, RolledBack{Unit: u, Reason: "policy removal/service recovery remains pending: " + err.Error()})
			return rolled, fmt.Errorf("contractarm: finish unarmed recovery for %s: %w", u, err)
		}
		rolled = append(rolled, RolledBack{Unit: u,
			Reason: "failed to become active after arm; drop-in removed and unit restored unconstrained"})
	}
	return rolled, nil
}

// isActive polls `systemctl is-active <unit>` up to SettleTries times,
// giving a slow-starting service time to come up. Returns true if the
// unit is active on any poll. The Runner returns nil exactly when
// is-active exits 0 (active).
func (a *Armorer) isActive(unit string) bool {
	tries := a.SettleTries
	if tries <= 0 {
		tries = 1
	}
	for i := 0; i < tries; i++ {
		if a.Runner("is-active", "--", safeUnit(unit)) == nil {
			return true
		}
		if i < tries-1 {
			a.napOnce()
		}
	}
	return false
}

func (a *Armorer) napOnce() {
	if a.SettleDelay <= 0 {
		return
	}
	if a.sleep != nil {
		a.sleep(a.SettleDelay)
		return
	}
	time.Sleep(a.SettleDelay)
}

// ScanArmed walks SystemdDir for xhelix-managed drop-ins and returns a
// map of app name → units currently armed on disk. Used by the reconciler
// to find orphaned arms (e.g. for deleted or downgraded apps) without
// needing the original declaration. Drop-ins are named
// <SystemdDir>/<unit>.d/50-xhelix-<app>.conf.
func (a *Armorer) ScanArmed() (map[string][]string, error) {
	base := a.SystemdDir
	if base == "" {
		base = "/etc/systemd/system"
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string][]string{}, nil
		}
		return nil, err
	}
	out := map[string][]string{}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".d") {
			continue
		}
		unit := strings.TrimSuffix(e.Name(), ".d")
		dropIns, err := os.ReadDir(filepath.Join(base, e.Name()))
		if err != nil {
			continue
		}
		for _, d := range dropIns {
			app, ok := appFromDropIn(d.Name())
			if !ok {
				continue
			}
			out[app] = append(out[app], unit)
		}
	}
	return out, nil
}

// appFromDropIn extracts the app name from "50-xhelix-<app>.conf".
func appFromDropIn(filename string) (string, bool) {
	const prefix, suffix = "50-xhelix-", ".conf"
	if !strings.HasPrefix(filename, prefix) || !strings.HasSuffix(filename, suffix) {
		return "", false
	}
	app := filename[len(prefix) : len(filename)-len(suffix)]
	if app == "" {
		return "", false
	}
	return app, true
}

// Status reports whether each unit currently carries an xhelix drop-in.
func (a *Armorer) Status(app string, units []string) []ServiceStatus {
	out := make([]ServiceStatus, 0, len(units))
	for _, u := range units {
		st := ServiceStatus{Unit: u}
		path := filepath.Join(a.dropInDir(u), DropInName(app))
		if data, err := os.ReadFile(path); err == nil {
			st.Armed = true
			st.DropInPath = path
			st.Seccomp = strings.Contains(string(data), "SystemCallFilter=")
			st.AppArmor = strings.Contains(string(data), "AppArmorProfile=")
		}
		out = append(out, st)
	}
	return out
}

// dropInDir returns /etc/systemd/system/<unit>.d. The unit name is
// reduced to its base component so a traversal value like
// "../../etc/cron.d/x" can never escape the systemd dir, even though the
// registry already validates unit names — defense in depth for a write
// performed as root.
func (a *Armorer) dropInDir(unit string) string {
	return filepath.Join(a.systemdDir(), safeUnit(unit)+".d")
}

// safeUnit strips any path component and rejects traversal tokens.
func safeUnit(unit string) string {
	unit = filepath.Base(unit)
	if unit == "" || unit == "." || unit == ".." ||
		unit == string(filepath.Separator) || unit[0] == '-' {
		return "invalid-unit"
	}
	return unit
}

func (a *Armorer) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func readSystemdServiceActivation(unit string) (ServiceActivation, error) {
	if unit == "" || safeUnit(unit) != unit {
		return ServiceActivation{}, fmt.Errorf("invalid systemd unit name")
	}
	cmd := exec.Command("systemctl", "show", "--property=ActiveState", "--property=InvocationID", "--property=ActiveEnterTimestampMonotonic", unit)
	output, err := cmd.Output()
	if err != nil {
		return ServiceActivation{}, fmt.Errorf("read systemd activation for %s: %w", unit, err)
	}
	return parseSystemdServiceActivation(unit, output)
}

func parseSystemdServiceActivation(unit string, output []byte) (ServiceActivation, error) {
	properties := make(map[string]string, 3)
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			properties[key] = value
		}
	}
	state, ok := properties["ActiveState"]
	if !ok {
		return ServiceActivation{}, fmt.Errorf("systemd activation response omitted ActiveState for %s", unit)
	}
	if state != "active" {
		return ServiceActivation{}, nil
	}
	invocation := strings.TrimSpace(properties["InvocationID"])
	if decoded, decodeErr := hex.DecodeString(invocation); decodeErr == nil && len(decoded) == 16 {
		allZero := true
		for _, b := range decoded {
			if b != 0 {
				allZero = false
				break
			}
		}
		if !allZero {
			return ServiceActivation{Active: true, Generation: "invocation:" + strings.ToLower(invocation)}, nil
		}
	}
	monotonic := strings.TrimSpace(properties["ActiveEnterTimestampMonotonic"])
	value, err := strconv.ParseUint(monotonic, 10, 64)
	if err != nil || value == 0 {
		return ServiceActivation{}, fmt.Errorf("systemd activation response has no usable generation for active unit %s", unit)
	}
	return ServiceActivation{Active: true, Generation: fmt.Sprintf("active-enter:%d", value)}, nil
}

func defaultRunner(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w (%s)",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
