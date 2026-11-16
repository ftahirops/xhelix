package contractarm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	mu          sync.Mutex
	SystemdDir  string // default /etc/systemd/system
	ApparmorDir string // default apparmor.DefaultProfileDir
	Apparmor    bool   // attempt AppArmor arming
	Runner      func(args ...string) error
	Now         func() time.Time
	// SettleDelay is how long to wait between is-active polls after a
	// restart before declaring a service failed. Default 1s; set 0 in tests.
	SettleDelay time.Duration
	// SettleTries is how many times is-active is polled. Default 3.
	SettleTries int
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
		SystemdDir:  "/etc/systemd/system",
		ApparmorDir: apparmor.DefaultProfileDir,
		Apparmor:    apparmor.Available(),
		Runner:      defaultRunner,
		Now:         time.Now,
		SettleDelay: time.Second,
		SettleTries: 3,
	}
}

// Arm writes a unit drop-in for each service, loads AppArmor profiles
// (best-effort), and runs `systemctl daemon-reload`. It does NOT restart
// any service — enforcement applies on the next (re)start. Returns the
// per-service status with PendingRestart=true when anything was armed.
// Arm is transactional: if any write fails mid-loop, every drop-in
// written in THIS call is removed (and loaded AppArmor profiles unloaded)
// before the error is returned, so a partial failure never leaves the
// system in a split state (files present, systemd unaware).
func (a *Armorer) Arm(app, mode string, svcs []ServiceSpec) (ArmResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := ArmResult{App: app}
	var written []string // drop-in paths written this call
	previous := make(map[string]dropInSnapshot)
	var loadedAA []string // apparmor profile names loaded this call
	if err := a.recoverLocked(); err != nil {
		return res, fmt.Errorf("contractarm: recover interrupted transaction: %w", err)
	}

	rollback := func() error {
		var failures []string
		for i := len(written) - 1; i >= 0; i-- {
			p := written[i]
			snapshot := previous[p]
			if snapshot.exists {
				if err := atomicWrite(p, snapshot.data, snapshot.mode); err != nil {
					failures = append(failures, fmt.Sprintf("restore %s: %v", p, err))
				}
			} else if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				failures = append(failures, fmt.Sprintf("remove %s: %v", p, err))
			}
		}
		for _, name := range loadedAA {
			if err := apparmor.Unload(a.ApparmorDir, name); err != nil {
				failures = append(failures, fmt.Sprintf("unload AppArmor %s: %v", name, err))
			}
		}
		if len(written) > 0 {
			if err := a.Runner("daemon-reload"); err != nil { // resync restored files
				failures = append(failures, "daemon-reload restored policy: "+err.Error())
			}
		}
		if len(failures) == 0 {
			if err := a.clearRecoveryJournal(); err != nil {
				failures = append(failures, "clear recovery journal: "+err.Error())
			}
		}
		if len(failures) > 0 {
			return fmt.Errorf("rollback incomplete: %s", strings.Join(failures, "; "))
		}
		return nil
	}

	for _, svc := range svcs {
		st := ServiceStatus{Unit: svc.Unit}

		apparmorName := ""
		if a.Apparmor && svc.AppArmor != nil && svc.AppArmor.Body != "" {
			if installed, err := svc.AppArmor.Install(a.ApparmorDir, false); err == nil {
				apparmorName = installed.Name
				loadedAA = append(loadedAA, installed.Name)
				st.AppArmor = true
			} else {
				st.Warning = "apparmor load failed: " + err.Error()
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
		previous[path] = snapshot
		// Persist the pre-image before changing this unit. The journal is
		// rewritten atomically after every snapshot so a crash at any point
		// can restore every path already touched by this transaction.
		if err := a.writeRecoveryJournal(previous, written, path); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: persist recovery journal: %w", err), rollbackErr)
		}
		// Record before replacement: atomicWrite can report a directory-sync
		// error after rename, in which case rollback must still restore it.
		written = append(written, path)
		if err := atomicWrite(path, []byte(text), 0o644); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: write %s: %w", path, err), rollbackErr)
		}
		st.Armed = true
		st.DropInPath = path
		res.Services = append(res.Services, st)
	}

	if len(written) > 0 {
		if err := a.Runner("daemon-reload"); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: daemon-reload: %w", err), rollbackErr)
		}
		if err := a.clearRecoveryJournal(); err != nil {
			rollbackErr := rollback()
			return ArmResult{App: app}, withRollback(fmt.Errorf("contractarm: clear committed recovery journal: %w", err), rollbackErr)
		}
		res.PendingRestart = true
	}
	return res, nil
}

type recoveryEntry struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Data   []byte `json:"data"`
	Mode   uint32 `json:"mode,omitempty"`
}

type recoveryJournal struct {
	Version int             `json:"version"`
	Entries []recoveryEntry `json:"entries"`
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

// writeRecoveryJournal durably records snapshots before their paths are
// mutated. Existing journal entries are carried forward in transaction order.
func (a *Armorer) writeRecoveryJournal(snapshots map[string]dropInSnapshot, touched []string, current string) error {
	ordered := append(append([]string(nil), touched...), current)
	journal := recoveryJournal{Version: 1, Entries: make([]recoveryEntry, 0, len(ordered))}
	for _, path := range ordered {
		snapshot, ok := snapshots[path]
		if !ok {
			return fmt.Errorf("missing snapshot for %s", path)
		}
		rel, err := filepath.Rel(a.systemdDir(), path)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return fmt.Errorf("unsafe managed path %s", path)
		}
		entry := recoveryEntry{Path: rel, Exists: snapshot.exists}
		if snapshot.exists {
			entry.Data = append([]byte{}, snapshot.data...)
			entry.Mode = uint32(snapshot.mode.Perm())
		}
		journal.Entries = append(journal.Entries, entry)
	}
	if len(journal.Entries) > 256 {
		return fmt.Errorf("recovery transaction exceeds entry limit")
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if len(raw) > maxRecoveryJournalBytes {
		return fmt.Errorf("recovery transaction exceeds journal size limit")
	}
	return atomicWrite(a.journalPath(), raw, 0o600)
}

// Recover restores the filesystem pre-image of an interrupted Arm transaction.
// It is safe to call at daemon startup and before every subsequent Arm.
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
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("recovery journal is group/world writable")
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
	if journal.Version != 1 || len(journal.Entries) == 0 || len(journal.Entries) > 256 {
		return fmt.Errorf("unsupported or invalid recovery journal")
	}
	seen := make(map[string]struct{}, len(journal.Entries))
	for _, entry := range journal.Entries {
		if _, ok := seen[entry.Path]; ok {
			return fmt.Errorf("duplicate recovery journal path")
		}
		seen[entry.Path] = struct{}{}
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
		target, err := a.recoveryTarget(entry.Path)
		if err != nil {
			return err
		}
		if entry.Exists {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := atomicWrite(target, entry.Data, os.FileMode(entry.Mode)); err != nil {
				return fmt.Errorf("restore %s: %w", target, err)
			}
		} else {
			if err := removeManagedFile(target); err != nil {
				return fmt.Errorf("remove interrupted policy %s: %w", target, err)
			}
		}
	}
	if err := a.Runner("daemon-reload"); err != nil {
		return fmt.Errorf("daemon-reload recovered policy: %w", err)
	}
	return a.clearRecoveryJournal()
}

func (a *Armorer) recoveryTarget(rel string) (string, error) {
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || filepath.IsAbs(clean) || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("unsafe recovery journal path")
	}
	parts := strings.Split(clean, string(filepath.Separator))
	if len(parts) != 2 || !strings.HasSuffix(parts[0], ".service.d") {
		return "", fmt.Errorf("recovery journal path is outside managed service drop-ins")
	}
	unit := strings.TrimSuffix(parts[0], ".d")
	app, ok := appFromDropIn(parts[1])
	if unit == "" || safeUnit(unit) != unit || !ok || DropInName(app) != parts[1] {
		return "", fmt.Errorf("recovery journal path is not a canonical managed drop-in")
	}
	root := a.systemdDir()
	target := filepath.Join(root, clean)
	if !strings.HasPrefix(target, root+string(filepath.Separator)) {
		return "", fmt.Errorf("recovery path escaped systemd directory")
	}
	for current := root; ; {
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
	for _, svc := range svcs {
		st := ServiceStatus{Unit: svc.Unit}
		path := filepath.Join(a.dropInDir(svc.Unit), DropInName(app))
		if err := os.Remove(path); err == nil {
			changed = true
		} else if !os.IsNotExist(err) {
			st.Warning = "remove drop-in: " + err.Error()
		}
		if a.Apparmor && svc.AppArmor != nil && svc.AppArmor.Name != "" {
			_ = apparmor.Unload(a.ApparmorDir, svc.AppArmor.Name)
		}
		res.Services = append(res.Services, st)
	}
	if changed {
		if err := a.Runner("daemon-reload"); err != nil {
			return res, fmt.Errorf("contractarm: daemon-reload: %w", err)
		}
		res.PendingRestart = true // a running service still has the old filter until restart
	}
	return res, nil
}

// Restart issues `systemctl try-restart` for each unit — the disruptive
// step that makes an armed (or disarmed) policy take effect on the live
// process. try-restart only restarts units that are currently running.
func (a *Armorer) Restart(units []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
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
	removed := 0
	for _, u := range units {
		path := filepath.Join(a.dropInDir(u), DropInName(app))
		if err := os.Remove(path); err == nil {
			removed++
		} else if !os.IsNotExist(err) {
			return removed, fmt.Errorf("contractarm: remove %s: %w", path, err)
		}
	}
	if removed > 0 {
		if err := a.Runner("daemon-reload"); err != nil {
			return removed, fmt.Errorf("contractarm: daemon-reload: %w", err)
		}
	}
	return removed, nil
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
		// Bricked by the armed policy — revert this unit and restore it.
		if err := a.disarmUnit(app, u); err != nil {
			rolled = append(rolled, RolledBack{Unit: u,
				Reason: "failed to start after arm AND auto-rollback failed: " + err.Error()})
			continue
		}
		_ = a.Runner("daemon-reload")
		// Recovery MUST use reset-failed + restart, NOT try-restart:
		// after a brick the unit is in the FAILED state, and try-restart
		// is a no-op on a non-active unit — it would leave the service
		// down (drop-in gone but never restarted). reset-failed clears the
		// failed state (and any start-limit) so restart reliably brings it
		// back unconstrained. Found by live validation: try-restart left a
		// bricked unit dead even though the dangerous drop-in was removed.
		_ = a.Runner("reset-failed", "--", safeUnit(u))
		_ = a.Runner("restart", "--", safeUnit(u))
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

// disarmUnit removes the xhelix drop-in for one (app, unit) pair.
func (a *Armorer) disarmUnit(app, unit string) error {
	path := filepath.Join(a.dropInDir(unit), DropInName(app))
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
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

func defaultRunner(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w (%s)",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
