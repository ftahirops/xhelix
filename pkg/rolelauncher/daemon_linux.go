//go:build linux && !xhelix_launch_helper

package rolelauncher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhelix/xhelix/pkg/egressguard"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/secretrelease"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

var ErrDaemonActivationUncertain = errors.New("rolelauncher: daemon activation may have committed; no automatic replay")
var ErrDaemonActivationRepeated = errors.New("rolelauncher: binding activation already attempted")

const maxDaemonActivationAttempts = 1024

// DaemonActivatorConfig identifies the protected root daemon socket. Native
// confinement requires root; another expected UID is explicitly unsupported.
type DaemonActivatorConfig struct {
	SocketPath        string
	ExpectedDaemonUID uint32
	Timeout           time.Duration
}

// NewDaemonActivator returns the production Config.Activate callback. It sends
// only independently signed intent/binding, never caller-supplied kernel events.
// Each binding is attempted once per activator, including uncertain outcomes.
// The bounded in-memory guard is not a durable replay or rollback authority;
// the daemon independently enforces signed revisions, nonces and native readback.
func NewDaemonActivator(cfg DaemonActivatorConfig) (func(context.Context, Approval) error, error) {
	if cfg.ExpectedDaemonUID != 0 || !filepath.IsAbs(cfg.SocketPath) || filepath.Clean(cfg.SocketPath) != cfg.SocketPath || len(cfg.SocketPath) > 100 || len(filepath.Base(cfg.SocketPath)) > 64 || strings.ContainsAny(cfg.SocketPath, "\x00\r\n") {
		return nil, fmt.Errorf("explicit protected root daemon socket required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Timeout < 100*time.Millisecond || cfg.Timeout > 10*time.Second {
		return nil, fmt.Errorf("bounded daemon activation timeout required")
	}
	var mu sync.Mutex
	attempted := map[string]bool{}
	return func(ctx context.Context, approval Approval) (err error) {
		if ctx == nil {
			return fmt.Errorf("daemon activation caller context required")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		raw, err := json.Marshal(approval)
		if err != nil || len(raw) > 64<<10 {
			return fmt.Errorf("bounded signed launch approval required")
		}
		var frozen Approval
		if err = json.Unmarshal(raw, &frozen); err != nil {
			return err
		}
		if err = validateDaemonApproval(frozen); err != nil {
			return err
		}
		digest := secretrelease.ConfinementBindingDigest(frozen.Binding)
		mu.Lock()
		_, seen := attempted[digest]
		if seen || len(attempted) >= maxDaemonActivationAttempts {
			mu.Unlock()
			if seen {
				return errors.Join(ErrDaemonActivationRepeated, ErrDaemonActivationUncertain)
			}
			return fmt.Errorf("daemon activation attempt capacity exhausted")
		}
		attempted[digest] = true
		mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
		socket, err := openDaemonSocket(cfg.SocketPath)
		if err != nil {
			return err
		}
		defer socket.close()
		// Connect beneath the pinned protected parent rather than re-resolving all
		// ancestors by name. Only this known /proc/self/fd magic path is followed.
		client, err := localapi.DialContext(ctx, "/proc/self/fd/"+strconv.Itoa(socket.directory)+"/"+socket.name)
		if err != nil {
			return err
		}
		defer client.Close()
		uid, err := client.PeerUID()
		if err != nil || uid != cfg.ExpectedDaemonUID {
			return fmt.Errorf("daemon kernel peer UID differs from independently configured root")
		}
		if err = socket.revalidate(); err != nil {
			return err
		}
		var state secretrelease.ConfinementBindingState
		request := struct {
			Manifest     workloadidentity.SignedManifest        `json:"manifest"`
			Binding      secretrelease.SignedConfinementBinding `json:"binding"`
			EgressPolicy *egressguard.WorkloadPolicyReceipt     `json:"egress_policy,omitempty"`
		}{frozen.Manifest, frozen.Binding, frozen.EgressPolicy}
		if err = client.CallContext(ctx, "native.confinement.admit", request, &state); err != nil {
			if errors.Is(err, localapi.ErrCallUncertain) {
				return errors.Join(ErrDaemonActivationUncertain, err)
			}
			return err
		}
		if err = verifyDaemonActivationState(state, frozen); err != nil {
			return errors.Join(ErrDaemonActivationUncertain, err)
		}
		if err = ctx.Err(); err != nil {
			return errors.Join(ErrDaemonActivationUncertain, err)
		}
		return nil
	}, nil
}
func validateDaemonApproval(a Approval) error {
	b, m := a.Binding.Approval, a.Manifest.Manifest
	if b.Version != 2 || b.ExpectedRevision == 0 || b.ExpectedRevision == math.MaxUint64 || !exactHex(b.FloorDigest, 64) || !exactHex(b.SessionNonce, 64) || !exactHex(b.ExpectedHash, 64) || m.Version != 1 || m.Action != "bind" || m.NodeID != b.Binding.NodeID || m.BootID != b.Binding.BootID || m.Scope != b.Binding.Scope || m.Generation != b.Binding.Generation || m.Role != b.Binding.Scope.Role || m.DeploymentDigest != b.Binding.DeploymentDigest || len(m.Processes) != 1 || m.Processes[0] != b.Process || workloadidentity.Hash(a.Manifest) != b.Binding.ManifestHash {
		return fmt.Errorf("signed daemon activation intent/binding differ")
	}
	for _, signature := range []string{a.Manifest.Signature, a.Binding.Signature} {
		raw, err := base64.StdEncoding.DecodeString(signature)
		if err != nil || len(raw) != 64 {
			return fmt.Errorf("bounded independent signatures required")
		}
	}
	if a.Manifest.Signer == "" || len(a.Manifest.Signer) > 128 || a.Binding.Signer == "" || len(a.Binding.Signer) > 128 {
		return fmt.Errorf("explicit independent signing identities required")
	}
	if a.EgressPolicy == nil {
		if m.EgressPolicySHA256 != "" {
			return fmt.Errorf("manifest names an egress policy without a prearm receipt")
		}
	} else if !a.EgressPolicy.Verified() || a.EgressPolicy.CGroupID != b.Process.CgroupID || a.EgressPolicy.FloorDigest != b.FloorDigest || m.EgressPolicySHA256 != a.EgressPolicy.PolicySHA256 {
		return fmt.Errorf("egress policy receipt differs from signed workload manifest or launch binding")
	}
	return nil
}

// NewDaemonEgressPolicyCallbacks returns prepare/release callbacks for the
// protected root daemon. Prepare runs while the exclusive cgroup is empty;
// release is called only after the launcher has confirmed that it is empty.
func NewDaemonEgressPolicyCallbacks(cfg DaemonActivatorConfig) (
	func(context.Context, string, string, uint64) (egressguard.WorkloadPolicyReceipt, error),
	func(context.Context, egressguard.WorkloadPolicyReceipt) error,
	error,
) {
	if err := validateDaemonActivatorConfig(cfg); err != nil {
		return nil, nil, err
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	prepare := func(ctx context.Context, binary, floorDigest string, cgroupID uint64) (egressguard.WorkloadPolicyReceipt, error) {
		if ctx == nil || binary == "" || len(binary) > 4096 || !exactHex(floorDigest, 64) || cgroupID == 0 {
			return egressguard.WorkloadPolicyReceipt{}, fmt.Errorf("bounded exact egress admission request required")
		}
		request := struct {
			Binary      string `json:"binary"`
			FloorDigest string `json:"floor_digest"`
			CGroupID    uint64 `json:"cgroup_id"`
		}{binary, floorDigest, cgroupID}
		var receipt egressguard.WorkloadPolicyReceipt
		var prepareErr error
		for attempt := 0; attempt < 2; attempt++ {
			receipt = egressguard.WorkloadPolicyReceipt{}
			prepareErr = callProtectedDaemon(ctx, cfg, "native.egress.prepare", request, &receipt)
			if prepareErr == nil && receipt.Verified() && receipt.Binary == binary && receipt.FloorDigest == floorDigest && receipt.CGroupID == cgroupID && exactHex(receipt.PolicySHA256, 64) {
				return receipt, nil
			}
			if prepareErr != nil && !errors.Is(prepareErr, localapi.ErrCallUncertain) || ctx.Err() != nil {
				break
			}
			// The daemon makes prepare idempotent by exact (cgroup, floor,
			// policy) identity. Retry both response loss and malformed receipts
			// to recover the provider's exact retained receipt before failing.
		}
		if prepareErr != nil {
			if errors.Is(prepareErr, localapi.ErrCallUncertain) {
				return egressguard.WorkloadPolicyReceipt{}, errors.Join(ErrDaemonActivationUncertain, prepareErr)
			}
			return egressguard.WorkloadPolicyReceipt{}, prepareErr
		}
		return egressguard.WorkloadPolicyReceipt{}, errors.Join(ErrDaemonActivationUncertain, fmt.Errorf("daemon returned no matching verified egress receipt"))
	}
	release := func(ctx context.Context, receipt egressguard.WorkloadPolicyReceipt) error {
		if ctx == nil || !receipt.Verified() {
			return fmt.Errorf("verified egress policy receipt and context required for release")
		}
		if err := callProtectedDaemon(ctx, cfg, "native.egress.release", receipt, &struct{}{}); err != nil {
			if errors.Is(err, localapi.ErrCallUncertain) {
				return errors.Join(ErrDaemonActivationUncertain, err)
			}
			return err
		}
		return nil
	}
	return prepare, release, nil
}

func validateDaemonActivatorConfig(cfg DaemonActivatorConfig) error {
	if cfg.ExpectedDaemonUID != 0 || !filepath.IsAbs(cfg.SocketPath) || filepath.Clean(cfg.SocketPath) != cfg.SocketPath || len(cfg.SocketPath) > 100 || len(filepath.Base(cfg.SocketPath)) > 64 || strings.ContainsAny(cfg.SocketPath, "\x00\r\n") {
		return fmt.Errorf("explicit protected root daemon socket required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Timeout < 100*time.Millisecond || cfg.Timeout > 10*time.Second {
		return fmt.Errorf("bounded daemon activation timeout required")
	}
	return nil
}

func callProtectedDaemon(ctx context.Context, cfg DaemonActivatorConfig, method string, request, response any) error {
	if ctx == nil {
		return fmt.Errorf("daemon request context required")
	}
	callCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	socket, err := openDaemonSocket(cfg.SocketPath)
	if err != nil {
		return err
	}
	defer socket.close()
	client, err := localapi.DialContext(callCtx, "/proc/self/fd/"+strconv.Itoa(socket.directory)+"/"+socket.name)
	if err != nil {
		return err
	}
	defer client.Close()
	uid, err := client.PeerUID()
	if err != nil || uid != cfg.ExpectedDaemonUID {
		return fmt.Errorf("daemon kernel peer UID differs from independently configured root")
	}
	if err := socket.revalidate(); err != nil {
		return err
	}
	return client.CallContext(callCtx, method, request, response)
}
func verifyDaemonActivationState(state secretrelease.ConfinementBindingState, a Approval) error {
	if err := secretrelease.ValidateConfinementBindingStateSnapshot(state); err != nil {
		return err
	}
	expected := a.Binding.Approval
	if state.NodeID != expected.Binding.NodeID || state.BootID != expected.Binding.BootID {
		return fmt.Errorf("daemon binding snapshot targets another node or boot")
	}
	want := secretrelease.ConfinementBindingDigest(a.Binding)
	found := 0
	for _, record := range state.Records {
		if secretrelease.ConfinementBindingDigest(record.Admission) != want {
			continue
		}
		found++
		if record.Retirement != nil || !record.RetiredAt.IsZero() || record.RetiredRevision != 0 || record.AdmittedRevision != expected.ExpectedRevision+1 || record.AdmittedRevision > state.Revision || record.AdmittedAt.Before(expected.IssuedAt) || !record.AdmittedAt.Before(expected.ExpiresAt) || record.AdmittedAt.After(time.Now().Add(time.Second)) {
			return fmt.Errorf("exact daemon admission is retired, stale or outside approved revision/time")
		}
	}
	if found != 1 {
		return fmt.Errorf("daemon did not confirm exact active independently signed binding")
	}
	return nil
}

type daemonSocket struct {
	directory     int
	name          string
	device, inode uint64
}

func (d *daemonSocket) close() { _ = unix.Close(d.directory) }
func (d *daemonSocket) revalidate() error {
	var st unix.Stat_t
	if err := unix.Fstatat(d.directory, d.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Mode&0002 != 0 || st.Dev != d.device || st.Ino != d.inode {
		return fmt.Errorf("protected daemon socket identity changed")
	}
	return nil
}
func openDaemonSocket(path string) (*daemonSocket, error) {
	parent := filepath.Dir(path)
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*daemonSocket, error) { unix.Close(fd); return nil, err }
	parts := strings.Split(strings.TrimPrefix(parent, "/"), "/")
	if parent == "/" {
		parts = nil
	}
	for i, part := range parts {
		next, e := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return fail(e)
		}
		unix.Close(fd)
		fd = next
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil {
			return fail(e)
		}
		// A root-owned sticky ancestor such as /tmp protects root-owned descendants;
		// the immediate socket directory must always be non-writable by other UIDs.
		stickyAncestor := i < len(parts)-1 && st.Uid == 0 && st.Mode&unix.S_ISVTX != 0
		if st.Uid != 0 || st.Mode&0022 != 0 && !stickyAncestor || st.Mode&06000 != 0 {
			return fail(fmt.Errorf("protected root socket ancestry required"))
		}
	}
	var st unix.Stat_t
	name := filepath.Base(path)
	if err = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fail(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Mode&0002 != 0 {
		return fail(fmt.Errorf("protected root-owned daemon socket required"))
	}
	return &daemonSocket{directory: fd, name: name, device: st.Dev, inode: st.Ino}, nil
}
