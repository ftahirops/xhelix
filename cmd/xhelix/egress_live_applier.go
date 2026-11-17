package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/xhelix/xhelix/pkg/appregistry"
	"github.com/xhelix/xhelix/pkg/contractarm"
)

const liveEgressDropIn = "51-xhelix-egress-dynamic.conf"

// liveEgressApplier stages a whole resolver pass, writes it durably, reloads
// systemd once, and restores every touched file if the reload fails. The
// refresher records an allow-set only after this Commit succeeds.
type liveEgressApplier struct {
	arm *contractarm.Armorer

	mu          sync.Mutex
	hadNonEmpty map[string]bool // unit -> committed or pre-existing non-empty policy
	staged      map[string]egressDropInChange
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

func newLiveEgressApplier(arm *contractarm.Armorer) *liveEgressApplier {
	return &liveEgressApplier{arm: arm, hadNonEmpty: map[string]bool{}, staged: map[string]egressDropInChange{}}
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
}

func (a *liveEgressApplier) Commit() error {
	a.mu.Lock()
	defer a.mu.Unlock()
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
			return withEgressRollback(fmt.Errorf("daemon-reload: %w", err), rollbackErr)
		}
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
	data, err := os.ReadFile(path)
	if err != nil {
		return egressDropInSnapshot{}, err
	}
	return egressDropInSnapshot{exists: true, data: data, mode: info.Mode().Perm()}, nil
}

func dropInContent(allow []string) []byte {
	return []byte("# Managed by xhelix egressrefresh. Do not edit by hand.\n" +
		"[Service]\nIPAddressAllow=" + strings.Join(allow, " ") + "\n")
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
