// Package cagearm arms, verifies and disarms the kernel egress cage of a
// registered workload (docs/WORKLOAD_CAGE_DESIGN_P6_2026-12-01.md, piece 3).
//
// Arming installs the workload's ACTIVE signed policy (pkg/cagepolicy: signed
// activation, attested 7-day shadow soak) as a default-deny allowlist on the
// workload's EMPTY cage slice (pkg/egressguard). It then writes a receipt
// under <dir>/<name>.json. The receipt is what makes the cage survive a
// daemon restart (the kernel pins are re-verified against it) and what lets
// the service's start gate fail closed:
//
//	no receipt             the workload is not caged (learning / not enrolled)
//	receipt + verified     the cage is armed and matches the kernel
//	receipt + NOT verified the workload must not start
//
// Nothing here weakens the policy gate: the policy comes from a PolicySource,
// which the daemon backs with cagepolicy.Store.Active (log-verified, signed,
// shadow-attested). Tests inject fakes; no flag swaps the real source.
package cagearm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/xhelix/xhelix/pkg/cagepivot"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/cageworkload"
	"github.com/xhelix/xhelix/pkg/egressguard"
)

// DefaultDir holds the receipts.
const DefaultDir = "/var/lib/xhelix/cage"

// Installer is the kernel side (egressguard's guard implements it).
type Installer interface {
	InstallWorkloadPolicy(binary, policySHA256, floorDigest string, cgroupID uint64, allowed []egressguard.Endpoint) (egressguard.WorkloadPolicyReceipt, error)
	VerifyWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error
	RemoveWorkloadPolicy(egressguard.WorkloadPolicyReceipt) error
}

// InboundPeerInstaller is the optional peer-filtering side of the inbound
// policy: TCP connections to a caged listener are accepted only from the peer
// classes the policy lists for the port. A guard without it keeps the
// bind-only behaviour and peer-scoped listen entries stay NOT enforced.
type InboundPeerInstaller interface {
	InstallWorkloadInboundPeers(egressguard.WorkloadPolicyReceipt, []egressguard.InboundPort, []egressguard.InboundPeerRule) (egressguard.WorkloadPolicyReceipt, error)
}

// InboundInstaller is the optional kernel inbound (bind) side. egressguard's
// guard implements it; a fake installer without it arms egress only and the
// record then carries no inbound entries.
type InboundInstaller interface {
	InstallWorkloadInbound(egressguard.WorkloadPolicyReceipt, []egressguard.InboundPort) (egressguard.WorkloadPolicyReceipt, error)
}

// PolicySource returns the verified ACTIVE policy of a learning key
// ("workload:<name>"). sha "" means "the only active policy of that key".
type PolicySource interface {
	ActivePolicy(key, sha string) (cagepolicy.Policy, error)
}

// Record is the receipt file. It is data the daemon wrote; the kernel state is
// always re-checked, never trusted from this file.
type Record struct {
	Version       int                               `json:"version"`
	Workload      string                            `json:"workload"`
	Key           string                            `json:"key"`
	SHA256        string                            `json:"sha256"`
	PolicyVersion int                               `json:"policy_version"`
	PolicyHash    string                            `json:"policy_hash"`
	SliceID       uint64                            `json:"slice_cgroup_id"`
	BootID        string                            `json:"boot_id"`
	ArmedAt       time.Time                         `json:"armed_at"`
	Entries       int                               `json:"allowed_entries"`
	// InboundPeerScopedNotEnforced counts listen entries that carry a peer
	// class: the kernel enforces ports only, so they are NOT loaded (loading
	// them as a port allow would widen them to every peer).
	InboundPeerScopedNotEnforced int                               `json:"inbound_peer_scoped_not_enforced,omitempty"`
	// LocalPivotWarnings: allowed egress tuples that name a local service
	// (loopback, link-local, docker bridge). What listens there is not caged.
	// Advisory only: recorded and shown, never blocks (pkg/cagepivot).
	LocalPivotWarnings []string `json:"local_pivot_warnings,omitempty"`
	Receipt                      egressguard.WorkloadPolicyReceipt `json:"receipt"`
}

// recordVersion is the receipt format written for an egress-only cage;
// recordVersionInbound is written when the receipt records an inbound policy.
// Both are readable. An older binary refuses version 2: fail closed.
const (
	recordVersion        = 1
	recordVersionInbound = 2
)

func (r Record) wantVersion() int {
	if r.Receipt.Inbound != nil {
		return recordVersionInbound
	}
	return recordVersion
}

// State of one workload's cage.
type State string

const (
	StateUnarmed State = "unarmed"          // no receipt: not caged
	StateArmed   State = "armed"            // receipt matches the kernel
	StateBroken  State = "armed_unverified" // receipt exists, kernel does not match: must not start
)

// Status is the answer to `cage status` / `cage verify`.
type Status struct {
	Workload string  `json:"workload"`
	State    State   `json:"state"`
	Reason   string  `json:"reason,omitempty"`
	Record   *Record `json:"record,omitempty"`
}

// Armer holds everything arming needs. Registry is read on every call (the
// daemon's registry is an immutable snapshot, so this is cheap).
type Armer struct {
	// mu serialises Arm, Disarm and Reconcile: two concurrent cage.arm calls,
	// or arm racing disarm, could otherwise interleave load, install and save
	// and leave a kernel cage with no receipt.
	mu       sync.Mutex
	// allowMu guards allowCache (EgressAllowed's short-lived answers).
	allowMu    sync.Mutex
	allowCache map[string]allowedEntry
	// pending holds, per workload, a kernel allow-set switch whose receipt write
	// failed (updater.go). Guarded by mu.
	pending map[string]*pendingApply
	// discards counts apply attempts rejected by the revision token. Guarded by mu.
	discards int
	Dir      string
	CgroupFS string // cgroup-v2 mount, "/sys/fs/cgroup"
	Registry func() *cageworkload.Registry
	Policies PolicySource
	Guard    Installer // nil: enforcement unavailable, every Arm fails closed
	BootID   func() string
	Now      func() time.Time
	// StartSlice makes systemd create the slice cgroup (used when re-arming
	// after a reboot, before the workload starts). nil: not attempted.
	StartSlice func(sliceUnit string) error
	// Identity reports the account a workload runs as. Arm REFUSES a workload
	// that runs as root (root can leave its cage slice) or whose account
	// cannot be determined; nil refuses every Arm. Verify applies the same
	// check when set, so a unit changed to root after arming is not "armed".
	Identity IdentityFunc
	// Resolve maps account names to uids for Identity's answer (nil: the
	// local passwd file).
	Resolve UIDResolver
}

func (a *Armer) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *Armer) path(name string) string { return filepath.Join(a.Dir, name+".json") }

func (a *Armer) workload(name string) (cageworkload.Workload, error) {
	w, ok := a.Registry().ByName(name)
	if !ok {
		return cageworkload.Workload{}, fmt.Errorf("workload %q is not registered", name)
	}
	return w, nil
}

func (a *Armer) sliceID(w cageworkload.Workload) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(a.CgroupFS+w.SlicePath(), &st); err != nil {
		return 0, fmt.Errorf("cage slice %s does not exist (start %s first): %w", w.SlicePath(), w.SliceUnit(), err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Ino == 0 {
		return 0, fmt.Errorf("cage slice %s is not a cgroup directory", w.SlicePath())
	}
	return st.Ino, nil
}

// floorDigest binds the receipt to the exact workload definition and policy.
func floorDigest(w cageworkload.Workload, p cagepolicy.Policy) string {
	raw, _ := json.Marshal(struct {
		W          cageworkload.Workload `json:"w"`
		Slice      string                `json:"slice"`
		PolicyHash string                `json:"policy_hash"`
	}{w, w.SlicePath(), p.Hash})
	sum := sha256.Sum256(append([]byte("xhelix.cage.arm.v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

// Arm installs the workload's active policy on its empty slice.
func (a *Armer) Arm(name, sha string) (Record, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.arm(name, sha, false)
}

// arm does the work; the caller holds a.mu. replacing is set only by Reconcile:
// the workload already has a receipt (from an earlier boot), which is left on
// disk until save() atomically replaces it. It must NEVER be removed first:
// a crash, an out-of-memory kill or a full disk between the removal and the new
// receipt left a workload with no receipt and no kernel cage, and the start gate
// reads "no receipt" as "never caged" and lets it start uncaged.
func (a *Armer) arm(name, sha string, replacing bool) (Record, error) {
	delete(a.pending, name) // a fresh install supersedes any unrecorded switch of the old cage
	if a.Guard == nil {
		return Record{}, errors.New("cage enforcement is unavailable (egress guard is not in enforce mode); nothing was armed")
	}
	w, err := a.workload(name)
	if err != nil {
		return Record{}, err
	}
	if v := CheckWorkloadRoot(w, a.Identity, a.Resolve); v.Refuse {
		return Record{}, fmt.Errorf("refusing to arm workload %q: %s", name, v.Reason)
	}
	if !replacing {
		if cur, err := a.load(name); err == nil {
			if st := a.verify(name); st.State == StateArmed {
				return cur, fmt.Errorf("workload %q is already armed (policy version %d)", name, cur.PolicyVersion)
			}
			return Record{}, fmt.Errorf("workload %q has a receipt that does not match the kernel; run `cage remove %s` first", name, name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return Record{}, fmt.Errorf("workload %q has an unreadable receipt (%v); run `cage remove %s` first", name, err, name)
		}
	}
	sliceID, err := a.sliceID(w)
	if err != nil {
		return Record{}, err
	}
	pol, err := a.Policies.ActivePolicy(w.LearningKey(), sha)
	if err != nil {
		return Record{}, fmt.Errorf("no active policy for %s: %w", w.LearningKey(), err)
	}
	if pol.Unit != w.LearningKey() {
		return Record{}, fmt.Errorf("policy is for %q, not %q", pol.Unit, w.LearningKey())
	}
	allowed, err := pol.EgressEndpoints() // verifies the policy hash
	if err != nil {
		return Record{}, err
	}
	// The slice must be empty: the kernel refuses otherwise (a populated
	// cgroup would run uncaged until the policy landed). Reported here first,
	// with the reason an operator needs.
	receipt, err := a.Guard.InstallWorkloadPolicy("workload:"+w.Name, pol.Hash, floorDigest(w, pol), sliceID, allowed)
	if err != nil {
		return Record{}, fmt.Errorf("arm %s: %w (the slice must be empty: stop the service first)", w.SlicePath(), err)
	}
	// Inbound: the policy's peer-less listen entries become the kernel bind()
	// allow set; any other bind is refused with EPERM (default-deny listen).
	listen, peerScoped := pol.ListenEndpoints()
	peerInbound, hasPeer := a.Guard.(InboundPeerInstaller)
	if hasPeer {
		// Peer-scoped TCP entries are enforced by the ingress filter; only
		// classes the kernel cannot judge stay not enforced (and unbound).
		var ports []egressguard.InboundPort
		var rules []egressguard.InboundPeerRule
		ports, rules, peerScoped = inboundPeerPlan(pol.Listen)
		withInbound, perr := peerInbound.InstallWorkloadInboundPeers(receipt, ports, rules)
		if perr == nil {
			receipt = withInbound
		} else {
			if rerr := a.Guard.RemoveWorkloadPolicy(receipt); rerr != nil {
				return Record{}, fmt.Errorf("arm %s: inbound policy failed (%v) and the egress cage could not be rolled back (%v): the slice is caged without a receipt", w.SlicePath(), perr, rerr)
			}
			return Record{}, fmt.Errorf("arm %s: inbound policy: %w", w.SlicePath(), perr)
		}
	} else if inbound, ok := a.Guard.(InboundInstaller); ok {
		ports, perr := inboundPorts(listen)
		if perr == nil {
			var withInbound egressguard.WorkloadPolicyReceipt
			withInbound, perr = inbound.InstallWorkloadInbound(receipt, ports)
			if perr == nil {
				receipt = withInbound
			}
		}
		if perr != nil {
			// The egress cage alone must not be left behind.
			if rerr := a.Guard.RemoveWorkloadPolicy(receipt); rerr != nil {
				return Record{}, fmt.Errorf("arm %s: inbound policy failed (%v) and the egress cage could not be rolled back (%v): the slice is caged without a receipt", w.SlicePath(), perr, rerr)
			}
			return Record{}, fmt.Errorf("arm %s: inbound policy: %w", w.SlicePath(), perr)
		}
	}
	rec := Record{Version: recordVersion, Workload: w.Name, Key: w.LearningKey(), SHA256: pol.SHA256,
		PolicyVersion: pol.PolicyVersion, PolicyHash: pol.Hash, SliceID: sliceID, BootID: a.bootID(),
		ArmedAt: a.now(), Entries: receipt.AllowedEntries, InboundPeerScopedNotEnforced: peerScoped, Receipt: receipt,
		LocalPivotWarnings: localPivotWarnings(allowed)}
	rec.Version = rec.wantVersion()
	if err := a.save(rec); err != nil {
		// The kernel policy is installed but there is no receipt: undo it so
		// the state is never "caged with nothing recording it".
		if rerr := a.Guard.RemoveWorkloadPolicy(receipt); rerr != nil {
			return Record{}, fmt.Errorf("armed but could not write the receipt (%v) and could not roll back (%v): the slice is caged without a receipt", err, rerr)
		}
		return Record{}, fmt.Errorf("could not write the receipt, arming rolled back: %w", err)
	}
	return rec, nil
}

func (a *Armer) bootID() string {
	if a.BootID != nil {
		return a.BootID()
	}
	return ""
}

// Verify reports whether the workload's cage is armed and matches the kernel.
// It takes the armer lock: an allow-set replacement changes the kernel before
// it rewrites the receipt, and a start gate that looked in between reported
// "kernel state does not match the receipt" and refused a healthy workload
// (seen on a VM at boot, when the hostname refresher's first cycle ran while
// the units were starting).
func (a *Armer) Verify(name string) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verify(name)
}

// verify is Verify for a caller that already holds a.mu.
func (a *Armer) verify(name string) Status {
	st := Status{Workload: name, State: StateUnarmed}
	rec, err := a.load(name)
	if errors.Is(err, os.ErrNotExist) {
		return st
	}
	if err != nil {
		st.State, st.Reason = StateBroken, "unreadable receipt: "+err.Error()
		return st
	}
	st.Record, st.State = &rec, StateBroken
	w, err := a.workload(name)
	if err != nil {
		st.Reason = "has a receipt but " + err.Error()
		return st
	}
	if rec.Workload != name || rec.Key != w.LearningKey() {
		st.Reason = "receipt does not belong to this workload"
		return st
	}
	if a.Guard == nil {
		st.Reason = "enforcement is unavailable (egress guard is not in enforce mode)"
		return st
	}
	if rec.BootID != a.bootID() {
		st.Reason = "armed in an earlier boot: the kernel cage is gone until it is re-armed"
		return st
	}
	id, err := a.sliceID(w)
	if err != nil {
		st.Reason = err.Error()
		return st
	}
	if id != rec.SliceID {
		st.Reason = fmt.Sprintf("the slice was recreated (cgroup id %d, armed %d): the new slice has no policy", id, rec.SliceID)
		return st
	}
	if err := a.Guard.VerifyWorkloadPolicy(rec.Receipt); err != nil {
		st.Reason = "kernel state does not match the receipt: " + err.Error()
		if p := a.pending[name]; p != nil {
			st.Reason += fmt.Sprintf(" (an allow-set switch to generation %d is applied in the kernel but its receipt write failed: %s; it is reconciled from kernel readback at the next update)", p.receipt.Generation, p.saveErr)
		}
		return st
	}
	if a.Identity != nil {
		if v := CheckWorkloadRoot(w, a.Identity, a.Resolve); v.Refuse {
			st.Reason = v.Reason
			return st
		}
	}
	// The kernel still enforces what was armed, but the authority for it must
	// still hold: the signed activation chain, the policy files and the gate
	// report are re-verified by the policy store on every call. A store that no
	// longer verifies (tampering) or that now names another active policy
	// (superseded, rolled back, deactivated) must not vouch for the cage.
	if a.Policies != nil {
		pol, err := a.Policies.ActivePolicy(rec.Key, rec.SHA256)
		if err != nil {
			st.Reason = "the policy store no longer vouches for this cage: " + err.Error()
			return st
		}
		if pol.Hash != rec.PolicyHash {
			st.Reason = fmt.Sprintf("the active policy is v%d, the cage was armed with v%d: re-arm it", pol.PolicyVersion, rec.PolicyVersion)
			return st
		}
	}
	st.State = StateArmed
	return st
}

// Disarm removes the cage. The kernel refuses unless the slice is empty.
func (a *Armer) Disarm(name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.pending, name)
	rec, err := a.load(name)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("workload %q is not armed", name)
	}
	if err != nil {
		// An unreadable receipt cannot be disarmed in the kernel; removing the
		// file would orphan a live cage.
		return fmt.Errorf("receipt for %q is unreadable (%v); fix or delete %s by hand", name, err, a.path(name))
	}
	if a.Guard == nil {
		return errors.New("enforcement is unavailable; cannot remove the kernel cage")
	}
	replaced, rerr := a.sliceReplaced(name, rec)
	if rerr != nil {
		// A transient error (EACCES, EIO, ...) is NOT "the slice was replaced":
		// treating it so skipped the kernel removal and deleted the receipt,
		// leaving a live cage with no receipt.
		return fmt.Errorf("cannot tell whether the cage slice of %q still exists: %w", name, rerr)
	}
	if a.bootID() == rec.BootID && !replaced {
		if err := a.Guard.RemoveWorkloadPolicy(rec.Receipt); err != nil {
			return fmt.Errorf("remove the kernel cage: %w (the slice must be empty: stop the service first)", err)
		}
	}
	// else: the kernel cage did not survive the reboot, or the slice it was
	// bound to no longer exists (it was stopped and recreated, which gives the
	// new slice a new cgroup id). A policy bound to a cgroup that does not
	// exist restricts nothing and cannot be removed through the kernel; its
	// inert rows are pruned at the next daemon start. Only the receipt is left.
	if err := os.Remove(a.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// sliceReplaced reports that the cgroup the receipt was armed on is gone: the
// slice no longer exists (ENOENT) or now has a different cgroup id. Any OTHER
// error is returned, never read as "replaced".
func (a *Armer) sliceReplaced(name string, rec Record) (bool, error) {
	w, err := a.workload(name)
	if err != nil {
		return false, nil
	}
	id, err := a.sliceID(w)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	return id != rec.SliceID, nil
}

// ReceiptWorkloads lists the workloads that have a receipt (cheap: no kernel or
// systemd calls). The hostname refresher reconciles each of them on first sight.
func (a *Armer) ReceiptWorkloads() []string {
	entries, err := os.ReadDir(a.Dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() && len(n) > 5 && n[len(n)-5:] == ".json" {
			out = append(out, n[:len(n)-5])
		}
	}
	sort.Strings(out)
	return out
}

// StatusAll reports every registered workload and every receipt on disk.
func (a *Armer) StatusAll() []Status {
	names := map[string]bool{}
	for _, w := range a.Registry().All() {
		names[w.Name] = true
	}
	if entries, err := os.ReadDir(a.Dir); err == nil {
		for _, e := range entries {
			if n := e.Name(); len(n) > 5 && n[len(n)-5:] == ".json" && !e.IsDir() {
				names[n[:len(n)-5]] = true
			}
		}
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	out := make([]Status, 0, len(list))
	for _, n := range list {
		out = append(out, a.Verify(n))
	}
	return out
}

// Reconcile runs at daemon start, before the daemon reports ready. For every
// receipt: if the kernel cage is intact (same boot, daemon restart) nothing
// changes; if it was lost with a reboot, the cage is re-armed from the
// workload's CURRENT active policy, creating the empty slice first. A cage
// that cannot be restored stays unarmed-in-kernel with its receipt, so the
// start gate keeps the workload down (fail closed).
func (a *Armer) Reconcile() []Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Status
	entries, err := os.ReadDir(a.Dir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || len(n) <= 5 || n[len(n)-5:] != ".json" {
			continue
		}
		name := n[:len(n)-5]
		st := a.verify(name)
		if st.State == StateBroken && st.Record != nil && st.Record.BootID != a.bootID() {
			if w, err := a.workload(name); err == nil && a.Guard != nil {
				if a.StartSlice != nil {
					_ = a.StartSlice(w.SliceUnit())
				}
				old := *st.Record
				// The old receipt stays on disk throughout. A successful
				// re-arm replaces it atomically; a failed one leaves it, so the
				// start gate keeps refusing this workload (fail closed).
				if rec, err := a.arm(name, old.SHA256, true); err != nil {
					st.Reason = "re-arm after reboot failed: " + err.Error()
				} else {
					st = Status{Workload: name, State: StateArmed, Record: &rec}
				}
			}
		}
		out = append(out, st)
	}
	return out
}

func (a *Armer) load(name string) (Record, error) {
	if name == "" || filepath.Base(name) != name {
		return Record{}, fmt.Errorf("invalid workload name %q", name)
	}
	if err := CheckReceiptDir(a.Dir); err != nil {
		return Record{}, err // not-exist stays ErrNotExist (never armed)
	}
	f, err := os.OpenFile(a.path(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Record{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Record{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return Record{}, errors.New("receipt is not a regular file or is writable by others")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return Record{}, fmt.Errorf("receipt is owned by uid %d", st.Uid)
	}
	raw := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for len(raw) < 1<<20 {
		n, err := f.Read(buf)
		raw = append(raw, buf[:n]...)
		if err != nil {
			break
		}
	}
	var rec Record
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return Record{}, err
	}
	if rec.Version != rec.wantVersion() || rec.Workload != name {
		return Record{}, errors.New("receipt has the wrong version or names another workload")
	}
	return rec, nil
}

func (a *Armer) save(rec Record) error {
	if err := os.MkdirAll(a.Dir, 0o700); err != nil {
		return err
	}
	if err := CheckReceiptDir(a.Dir); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.path(rec.Workload) + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, a.path(rec.Workload)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(a.Dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// inboundPorts converts the policy's peer-less listen entries to kernel ports.
// An entry that is not exactly TCP or UDP is an error, never silently dropped.
func inboundPorts(listen []cagepolicy.ListenAllow) ([]egressguard.InboundPort, error) {
	seen := map[egressguard.InboundPort]bool{}
	var out []egressguard.InboundPort
	for _, l := range listen {
		var proto uint8
		switch l.Proto {
		case "tcp":
			proto = 6
		case "udp":
			proto = 17
		default:
			return nil, fmt.Errorf("listen %d: protocol %q cannot be enforced", l.Port, l.Proto)
		}
		p := egressguard.InboundPort{Protocol: proto, Port: l.Port}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// inboundPeerPlan turns the policy's listen entries into the kernel bind set
// and the TCP peer rules. A TCP entry with an enforceable peer class (or none:
// any peer) becomes a bind port plus a rule; a UDP entry with a peer class and
// any entry whose class the kernel cannot judge is counted as not enforced and
// opens nothing. The result is de-duplicated.
func inboundPeerPlan(listen []cagepolicy.ListenAllow) (ports []egressguard.InboundPort, rules []egressguard.InboundPeerRule, notEnforced int) {
	seenP := map[egressguard.InboundPort]bool{}
	seenR := map[egressguard.InboundPeerRule]bool{}
	for _, l := range listen {
		var proto uint8
		switch l.Proto {
		case "tcp":
			proto = 6
		case "udp":
			proto = 17
		default:
			notEnforced++
			continue
		}
		if _, ok := egressguard.PeerClassID(l.PeerClass); !ok || (proto == 17 && l.PeerClass != "") || l.Port == 0 {
			notEnforced++
			continue
		}
		p := egressguard.InboundPort{Protocol: proto, Port: l.Port}
		if !seenP[p] {
			seenP[p] = true
			ports = append(ports, p)
		}
		if proto == 6 {
			r := egressguard.InboundPeerRule{Port: l.Port, Class: l.PeerClass}
			if !seenR[r] {
				seenR[r] = true
				rules = append(rules, r)
			}
		}
	}
	return ports, rules, notEnforced
}

// localPivotWarnings turns the allowed tuples that name a local service into
// the advisory warnings recorded in the receipt.
func localPivotWarnings(allowed []egressguard.Endpoint) []string {
	dests := make([]cagepivot.Dest, 0, len(allowed))
	for _, e := range allowed {
		proto := "tcp"
		if e.Protocol == 17 {
			proto = "udp"
		}
		dests = append(dests, cagepivot.Dest{IP: e.IP, Port: e.Port, Proto: proto})
	}
	return cagepivot.Warnings(dests)
}
