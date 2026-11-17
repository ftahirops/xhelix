package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/xhelix/xhelix/pkg/appregistry"
	"github.com/xhelix/xhelix/pkg/contractarm"
)

const liveEgressDropIn = "51-xhelix-egress-dynamic.conf"

const (
	maxEgressRefreshUnits       = 1024
	maxEgressRefreshPrefixes    = 4096
	maxEgressRefreshJournalSize = 32 << 20
	maxEgressDropInSize         = 1 << 20
)

// liveEgressApplier stages a whole resolver pass, writes it durably, reloads
// systemd once, and restores every touched file if the reload fails. The
// refresher records an allow-set only after this Commit succeeds.
type liveEgressApplier struct {
	arm *contractarm.Armorer

	mu          sync.Mutex
	hadNonEmpty map[string]bool // unit -> committed or pre-existing non-empty policy
	staged      map[string]egressDropInChange
	journalPath string
	recoveryErr error
}

type egressDropInChange struct {
	allow  []string
	remove bool
}

type egressDropInSnapshot struct {
	exists bool
	data   []byte
	mode   os.FileMode
}

type egressRefreshJournal struct {
	Version int                         `json:"version"`
	Entries []egressRefreshJournalEntry `json:"entries"`
}

type egressRefreshJournalEntry struct {
	Unit   string `json:"unit"`
	Exists bool   `json:"exists"`
	Data   []byte `json:"data,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
}

func (e egressRefreshJournalEntry) snapshot() egressDropInSnapshot {
	return egressDropInSnapshot{exists: e.Exists, data: append([]byte(nil), e.Data...), mode: os.FileMode(e.Mode)}
}

func journalEntry(unit string, snapshot egressDropInSnapshot) egressRefreshJournalEntry {
	return egressRefreshJournalEntry{Unit: unit, Exists: snapshot.exists, Data: append([]byte(nil), snapshot.data...), Mode: uint32(snapshot.mode)}
}

func newLiveEgressApplier(arm *contractarm.Armorer, journalPath ...string) *liveEgressApplier {
	path := ""
	if len(journalPath) != 0 {
		path = journalPath[0]
	} else if arm != nil && arm.SystemdDir != "" {
		path = filepath.Join(arm.SystemdDir, ".xhelix-egress-refresh-journal.json")
	}
	return &liveEgressApplier{arm: arm, hadNonEmpty: map[string]bool{}, staged: map[string]egressDropInChange{}, journalPath: path}
}

func (a *liveEgressApplier) dropInPath(unit string) string {
	if a.arm == nil {
		return ""
	}
	return filepath.Join(a.arm.SystemdDir, unit+".d", liveEgressDropIn)
}

func validateEgressUnit(unit string) error {
	return appregistry.ValidateApp(appregistry.App{Name: "xhelix", Services: []appregistry.Service{{UnitName: unit}}})
}

func normalizeEgressAllowSet(in []string) ([]string, error) {
	if len(in) > maxEgressRefreshPrefixes {
		return nil, fmt.Errorf("egress allow-set exceeds %d prefixes", maxEgressRefreshPrefixes)
	}
	set := make(map[string]struct{}, len(in))
	for _, raw := range in {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid egress allow prefix %q: %w", raw, err)
		}
		set[prefix.Masked().String()] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for prefix := range set {
		out = append(out, prefix)
	}
	sort.Strings(out)
	return out, nil
}

func (a *liveEgressApplier) Apply(unit string, allowCIDRs []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recoveryErr != nil {
		return fmt.Errorf("live egress recovery required: %w", a.recoveryErr)
	}
	if err := validateEgressUnit(unit); err != nil {
		return fmt.Errorf("live egress: invalid unit: %w", err)
	}
	if a.arm == nil || a.arm.SystemdDir == "" || a.arm.Runner == nil {
		return fmt.Errorf("live egress: systemd armorer unavailable")
	}
	allowCIDRs, err := normalizeEgressAllowSet(allowCIDRs)
	if err != nil {
		return err
	}
	if !a.hadNonEmpty[unit] {
		path := a.dropInPath(unit)
		info, statErr := os.Lstat(path)
		if statErr == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("live egress: existing policy is not a regular file")
			}
			a.hadNonEmpty[unit] = true
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("live egress: inspect existing policy: %w", statErr)
		}
	}
	// A cold empty resolution must never install a lockout. If a non-empty
	// proposal was staged earlier in this same uncommitted pass, discard it.
	if len(allowCIDRs) == 0 && !a.hadNonEmpty[unit] {
		delete(a.staged, unit)
		return nil
	}
	a.staged[unit] = egressDropInChange{allow: append([]string(nil), allowCIDRs...)}
	if len(a.staged) > maxEgressRefreshUnits {
		delete(a.staged, unit)
		return fmt.Errorf("live egress staged unit capacity exceeded")
	}
	return nil
}

// Forget stages removal so it participates in the same durable reload and
// rollback boundary as updates. Invalid units are ignored because this method
// is intentionally fire-and-forget and only receives registry-owned names.
func (a *liveEgressApplier) Forget(unit string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if validateEgressUnit(unit) != nil || a.arm == nil || a.arm.SystemdDir == "" {
		return
	}
	a.staged[unit] = egressDropInChange{remove: true}
	if len(a.staged) > maxEgressRefreshUnits {
		delete(a.staged, unit)
	}
}

// Recover rolls back an interrupted batch before the refresher is allowed to
// submit another policy. The journal remains in place if any restore or reload
// step fails so a later daemon start can retry the same recovery.
func (a *liveEgressApplier) Recover() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.recoverLocked()
}

func (a *liveEgressApplier) recoverLocked() error {
	journal, found, err := a.readJournal()
	if err != nil {
		a.recoveryErr = err
		return err
	}
	if !found {
		a.recoveryErr = nil
		return nil
	}
	units := make([]string, 0, len(journal.Entries))
	snapshots := make(map[string]egressDropInSnapshot, len(journal.Entries))
	for _, entry := range journal.Entries {
		units = append(units, entry.Unit)
		snapshots[entry.Unit] = entry.snapshot()
	}
	if err := a.restoreDropIns(units, snapshots); err != nil {
		a.recoveryErr = err
		return err
	}
	if a.arm == nil || a.arm.Runner == nil {
		a.recoveryErr = fmt.Errorf("systemd reload runner unavailable during recovery")
		return a.recoveryErr
	}
	if err := a.arm.Runner("daemon-reload"); err != nil {
		a.recoveryErr = fmt.Errorf("reload restored egress policy: %w", err)
		return a.recoveryErr
	}
	if err := a.removeJournal(); err != nil {
		a.recoveryErr = fmt.Errorf("clear recovered egress journal: %w", err)
		return a.recoveryErr
	}
	for _, entry := range journal.Entries {
		if entry.Exists {
			a.hadNonEmpty[entry.Unit] = true
		} else {
			delete(a.hadNonEmpty, entry.Unit)
		}
	}
	a.recoveryErr = nil
	return nil
}

func (a *liveEgressApplier) Commit() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.recoverLocked(); err != nil {
		return fmt.Errorf("live egress recovery required: %w", err)
	}
	if len(a.staged) == 0 {
		return nil
	}
	if a.arm == nil || a.arm.SystemdDir == "" || a.arm.Runner == nil {
		return fmt.Errorf("live egress: systemd armorer unavailable")
	}
	units := make([]string, 0, len(a.staged))
	for unit := range a.staged {
		units = append(units, unit)
	}
	sort.Strings(units)
	snapshots := make(map[string]egressDropInSnapshot, len(units))
	touched := make([]string, 0, len(units))
	changed := false
	for _, unit := range units {
		path := a.dropInPath(unit)
		snapshot, err := snapshotEgressDropIn(path)
		if err != nil {
			return fmt.Errorf("live egress: snapshot %s: %w", unit, err)
		}
		snapshots[unit] = snapshot
	}
	journal := egressRefreshJournal{Version: 1, Entries: make([]egressRefreshJournalEntry, 0, len(units))}
	for _, unit := range units {
		journal.Entries = append(journal.Entries, journalEntry(unit, snapshots[unit]))
	}
	if err := a.writeJournal(journal); err != nil {
		return fmt.Errorf("live egress persist recovery journal: %w", err)
	}
	for _, unit := range units {
		path := a.dropInPath(unit)
		snapshot := snapshots[unit]
		desired := a.staged[unit]
		if dropInMatches(snapshot, desired) {
			continue
		}
		touched = append(touched, unit)
		if err := writeEgressDropIn(path, desired); err != nil {
			rollbackErr := a.restoreDropIns(touched, snapshots)
			if reloadErr := a.arm.Runner("daemon-reload"); reloadErr != nil {
				if rollbackErr != nil {
					rollbackErr = fmt.Errorf("%v; reload restored configuration: %w", rollbackErr, reloadErr)
				} else {
					rollbackErr = fmt.Errorf("reload restored configuration: %w", reloadErr)
				}
			}
			if rollbackErr == nil {
				if clearErr := a.removeJournal(); clearErr != nil {
					rollbackErr = clearErr
				}
			}
			if rollbackErr != nil {
				a.recoveryErr = rollbackErr
			}
			return withEgressRollback(fmt.Errorf("write %s: %w", unit, err), rollbackErr)
		}
		changed = true
	}
	if changed {
		if err := a.arm.Runner("daemon-reload"); err != nil {
			rollbackErr := a.restoreDropIns(touched, snapshots)
			if reloadErr := a.arm.Runner("daemon-reload"); reloadErr != nil {
				if rollbackErr != nil {
					rollbackErr = fmt.Errorf("%v; reload restored configuration: %w", rollbackErr, reloadErr)
				} else {
					rollbackErr = fmt.Errorf("reload restored configuration: %w", reloadErr)
				}
			}
			if rollbackErr == nil {
				if clearErr := a.removeJournal(); clearErr != nil {
					rollbackErr = clearErr
				}
			}
			if rollbackErr != nil {
				a.recoveryErr = rollbackErr
			}
			return withEgressRollback(fmt.Errorf("daemon-reload: %w", err), rollbackErr)
		}
	}
	if err := a.removeJournal(); err != nil {
		rollbackErr := a.restoreDropIns(touched, snapshots)
		if reloadErr := a.arm.Runner("daemon-reload"); reloadErr != nil {
			if rollbackErr != nil {
				rollbackErr = fmt.Errorf("%v; reload restored configuration: %w", rollbackErr, reloadErr)
			} else {
				rollbackErr = fmt.Errorf("reload restored configuration: %w", reloadErr)
			}
		}
		if rollbackErr == nil {
			rollbackErr = a.removeJournal()
		}
		if rollbackErr != nil {
			a.recoveryErr = rollbackErr
		}
		return withEgressRollback(fmt.Errorf("clear committed egress journal: %w", err), rollbackErr)
	}
	for _, unit := range units {
		change := a.staged[unit]
		if change.remove {
			delete(a.hadNonEmpty, unit)
		} else if len(change.allow) > 0 {
			a.hadNonEmpty[unit] = true
		}
	}
	a.staged = make(map[string]egressDropInChange)
	return nil
}

func snapshotEgressDropIn(path string) (egressDropInSnapshot, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return egressDropInSnapshot{}, nil
	}
	if err != nil {
		return egressDropInSnapshot{}, err
	}
	if !info.Mode().IsRegular() {
		return egressDropInSnapshot{}, fmt.Errorf("managed drop-in is not a regular file")
	}
	if info.Size() > maxEgressDropInSize {
		return egressDropInSnapshot{}, fmt.Errorf("managed drop-in exceeds size limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return egressDropInSnapshot{}, err
	}
	if err := validateManagedEgressDropIn(data); err != nil {
		return egressDropInSnapshot{}, err
	}
	return egressDropInSnapshot{exists: true, data: data, mode: info.Mode().Perm()}, nil
}

func (a *liveEgressApplier) writeJournal(journal egressRefreshJournal) error {
	if a.journalPath == "" || len(journal.Entries) == 0 || len(journal.Entries) > maxEgressRefreshUnits {
		return fmt.Errorf("invalid egress journal path or entry count")
	}
	if err := ensureEgressJournalDir(filepath.Dir(a.journalPath), true); err != nil {
		return err
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if len(raw) > maxEgressRefreshJournalSize {
		return fmt.Errorf("egress recovery journal exceeds size limit")
	}
	return writeEgressBytes(a.journalPath, raw, 0o600)
}

func (a *liveEgressApplier) readJournal() (egressRefreshJournal, bool, error) {
	if a.journalPath == "" {
		return egressRefreshJournal{}, false, fmt.Errorf("egress journal path unavailable")
	}
	if err := ensureEgressJournalDir(filepath.Dir(a.journalPath), false); err != nil {
		return egressRefreshJournal{}, false, err
	}
	fd, err := syscall.Open(a.journalPath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return egressRefreshJournal{}, false, nil
	}
	if err != nil {
		return egressRefreshJournal{}, false, err
	}
	f := os.NewFile(uintptr(fd), a.journalPath)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return egressRefreshJournal{}, false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxEgressRefreshJournalSize || info.Mode().Perm()&0077 != 0 || stat.Uid != uint32(os.Geteuid()) {
		return egressRefreshJournal{}, false, fmt.Errorf("invalid egress recovery journal file")
	}
	dec := json.NewDecoder(io.LimitReader(f, maxEgressRefreshJournalSize+1))
	dec.DisallowUnknownFields()
	var journal egressRefreshJournal
	if err := dec.Decode(&journal); err != nil {
		return egressRefreshJournal{}, false, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return egressRefreshJournal{}, false, fmt.Errorf("egress journal has trailing data")
	}
	if journal.Version != 1 || len(journal.Entries) == 0 || len(journal.Entries) > maxEgressRefreshUnits {
		return egressRefreshJournal{}, false, fmt.Errorf("invalid egress journal metadata")
	}
	seen := make(map[string]struct{}, len(journal.Entries))
	total := 0
	for _, entry := range journal.Entries {
		if validateEgressUnit(entry.Unit) != nil {
			return egressRefreshJournal{}, false, fmt.Errorf("invalid unit in egress journal")
		}
		if _, ok := seen[entry.Unit]; ok {
			return egressRefreshJournal{}, false, fmt.Errorf("duplicate unit in egress journal")
		}
		seen[entry.Unit] = struct{}{}
		if !entry.Exists && (len(entry.Data) != 0 || entry.Mode != 0) {
			return egressRefreshJournal{}, false, fmt.Errorf("invalid absent-file snapshot")
		}
		if entry.Exists && entry.Mode&^uint32(0o777) != 0 {
			return egressRefreshJournal{}, false, fmt.Errorf("invalid file mode in egress journal")
		}
		if len(entry.Data) > maxEgressDropInSize {
			return egressRefreshJournal{}, false, fmt.Errorf("egress journal snapshot exceeds size limit")
		}
		if entry.Exists {
			if err := validateManagedEgressDropIn(entry.Data); err != nil {
				return egressRefreshJournal{}, false, fmt.Errorf("invalid managed drop-in snapshot: %w", err)
			}
		}
		total += len(entry.Data)
		if total > maxEgressRefreshJournalSize {
			return egressRefreshJournal{}, false, fmt.Errorf("egress journal snapshots exceed size limit")
		}
	}
	return journal, true, nil
}

func (a *liveEgressApplier) removeJournal() error {
	if a.journalPath == "" {
		return fmt.Errorf("egress journal path unavailable")
	}
	if err := os.Remove(a.journalPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncEgressDir(filepath.Dir(a.journalPath))
}

func ensureEgressJournalDir(dir string, create bool) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("egress journal directory must be an absolute path")
	}
	dir = filepath.Clean(dir)
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	current := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(dir, current), current)
	for _, part := range parts {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) && !create {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("egress journal directory path contains a non-directory or symlink component")
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint32(stat.Uid) != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("egress journal directory must be owned by the daemon and not group/world writable")
	}
	return nil
}

func dropInContent(allow []string) []byte {
	return []byte("# Managed by xhelix egressrefresh. Do not edit by hand.\n" +
		"[Service]\nIPAddressAllow=" + strings.Join(allow, " ") + "\n")
}

func validateManagedEgressDropIn(data []byte) error {
	lines := strings.Split(string(data), "\n")
	if len(lines) != 4 || lines[1] != "[Service]" || !strings.HasPrefix(lines[2], "IPAddressAllow=") || lines[3] != "" {
		return fmt.Errorf("managed drop-in has unexpected directives or framing")
	}
	if lines[0] != "# Managed by xhelix egressrefresh (SP-1b.2b.2). Do not edit by hand." && lines[0] != "# Managed by xhelix egressrefresh. Do not edit by hand." {
		return fmt.Errorf("managed drop-in has an unexpected owner marker")
	}
	for _, raw := range strings.Fields(strings.TrimPrefix(lines[2], "IPAddressAllow=")) {
		if _, err := netip.ParsePrefix(raw); err != nil {
			return fmt.Errorf("managed drop-in contains invalid allow prefix %q", raw)
		}
	}
	return nil
}

func dropInMatches(snapshot egressDropInSnapshot, change egressDropInChange) bool {
	if change.remove {
		return !snapshot.exists
	}
	return snapshot.exists && bytes.Equal(snapshot.data, dropInContent(change.allow))
}

func writeEgressDropIn(path string, change egressDropInChange) error {
	dir := filepath.Dir(path)
	if change.remove {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return syncEgressDir(dir)
	}
	return writeEgressBytes(path, dropInContent(change.allow), 0o644)
}

func writeEgressBytes(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".xhelix-egress-*")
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
	return syncEgressDir(dir)
}

func restoreEgressDropIn(path string, snapshot egressDropInSnapshot) error {
	if !snapshot.exists {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Stat(filepath.Dir(path)); os.IsNotExist(err) {
			return nil
		}
		return syncEgressDir(filepath.Dir(path))
	}
	return writeEgressBytes(path, snapshot.data, snapshot.mode)
}

func (a *liveEgressApplier) restoreDropIns(units []string, snapshots map[string]egressDropInSnapshot) error {
	var errs []string
	for i := len(units) - 1; i >= 0; i-- {
		unit := units[i]
		if err := restoreEgressDropIn(a.dropInPath(unit), snapshots[unit]); err != nil {
			errs = append(errs, unit+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("restore drop-ins: %s", strings.Join(errs, "; "))
	}
	return nil
}

func syncEgressDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func withEgressRollback(cause, rollbackErr error) error {
	if rollbackErr != nil {
		return fmt.Errorf("%w (rollback failed: %v)", cause, rollbackErr)
	}
	return fmt.Errorf("%w (files restored)", cause)
}
