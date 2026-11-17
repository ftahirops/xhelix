package secretrelease

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// AppArmorInheritanceContract is an independently reviewed compiled-policy
// contract, not a runtime inference from a profile name or a permissive flag.
// It requires inheritance-only exec, no hats/change_profile/unconfined/stack
// transitions, no capabilities/userns creation/mount/cgroup migration, no
// cross-process ptrace or proc-memory access, and no direct provider secrets.
// The signer must verify the exact compiled policy including abstractions and
// its supported kernel mediation ABI. The provider verifies its kernel hash;
// it does not implement a general AppArmor binary-policy semantic analyzer.
const AppArmorInheritanceContract = "xhelix.apparmor.inherit-role.v1"
const ConfinementLaunchMethod = "xhelix.pre-exec-single-thread-inherit.v1"

type ConfinementBinding struct {
	NodeID           string                 `json:"node_id"`
	BootID           string                 `json:"boot_id"`
	Scope            workloadidentity.Scope `json:"scope"`
	Generation       uint64                 `json:"generation"`
	DeploymentDigest string                 `json:"deployment_digest"`
	ManifestHash     string                 `json:"manifest_hash"`
	UID              uint32                 `json:"uid"`
}
type ConfinementPolicy struct {
	Version          int                `json:"version"`
	Binding          ConfinementBinding `json:"binding"`
	Profile          string             `json:"profile"`
	ProfileDirectory string             `json:"profile_directory"`
	KernelSHA256     string             `json:"kernel_sha256"`
	Contract         string             `json:"contract"`
	IssuedAt         time.Time          `json:"issued_at"`
	ExpiresAt        time.Time          `json:"expires_at"`
}
type SignedConfinementPolicy struct {
	Policy    ConfinementPolicy `json:"policy"`
	Signer    string            `json:"signer"`
	Signature string            `json:"signature"`
}

// ConfinementLaunch v1 is external-trusted compatibility evidence asserting
// pre-thread confinement. V2 is parent-signed measured pinned exec: only the
// approved trusted helper runs before exec; exec discards its other Go runtime
// threads and applies the approved profile before application code executes.
// The child receives no signing key. Immutable inheritance then covers new
// application threads/descendants; each requesting lifetime still needs its own
// exact dynamic admission/receipt. This is not application self-attestation.
// A compromised launcher/reviewer or kernel defeats these trust assumptions.
type ConfinementLaunch struct {
	Version      int                          `json:"version"`
	Binding      ConfinementBinding           `json:"binding"`
	Process      workloadidentity.ProcessRef  `json:"process"`
	StartTicks   uint64                       `json:"start_ticks"`
	PolicyDigest string                       `json:"policy_digest"`
	Method       string                       `json:"method"`
	IssuedAt     time.Time                    `json:"issued_at"`
	ExpiresAt    time.Time                    `json:"expires_at"`
	Evidence     *ConfinementLaunchEvidenceV2 `json:"evidence,omitempty"`
}
type SignedConfinementLaunch struct {
	Launch    ConfinementLaunch `json:"launch"`
	Signer    string            `json:"signer"`
	Signature string            `json:"signature"`
}
type AppArmorConfinementConfig struct {
	TaskProbe             taskprobe.Source             `json:"-" yaml:"-"`
	NodeID                string                       `json:"node_id"`
	BootID                string                       `json:"boot_id"`
	HostNamespaces        HostNamespaces               `json:"host_namespaces"`
	ReceiptDirectory      string                       `json:"receipt_directory"`
	PolicyKeys            map[string]ed25519.PublicKey `json:"policy_keys"`
	LauncherKeys          map[string]ed25519.PublicKey `json:"launcher_keys"`
	Policies              []SignedConfinementPolicy    `json:"policies"`
	RoleFloors            []SignedConfinementRoleFloor `json:"role_floors,omitempty"`
	BindingKeys           map[string]ed25519.PublicKey `json:"binding_keys,omitempty"`
	BindingStoreDirectory string                       `json:"binding_store_directory,omitempty"`
}

type confinementKernel interface {
	check([]SignedConfinementPolicy) error
	receipt(workloadidentity.ProcessRef) (SignedConfinementLaunch, error)
	withPeer(context.Context, workloadidentity.ObservedProcess, ConfinementLaunch, ConfinementPolicy, func(context.Context) error) error
	close() error
}

// AppArmorConfinement is an intentionally narrow production verifier. It never
// loads policy, launches applications or upgrades current observations to trust.
// Global locked AppArmor policy supplies kernel immutability, signed launch
// evidence supplies the pre-thread origin, and exact kernel profile readback
// joins them. Close withdraws admission before waiting for callbacks to join.
type AppArmorConfinement struct {
	mu                       sync.RWMutex
	closing                  atomic.Bool
	cfg                      AppArmorConfinementConfig
	kernel                   confinementKernel
	ctx                      context.Context
	cancel                   context.CancelFunc
	closed                   bool
	bindingsMu               sync.Mutex
	bindingState             ConfinementBindingState
	bindingDisk              confinementBindingDisk
	bindingErr               error
	bindingActive            map[string]map[uint64]context.CancelFunc
	bindingSerial            uint64
	nativeAdmissionCommitted func(string) bool
	closeErr                 error
}

func confinementPayload(domain string, v any) []byte {
	raw, _ := json.Marshal(v)
	return append([]byte(domain+"\x00"), raw...)
}
func ConfinementPolicyDigest(p ConfinementPolicy) string {
	h := sha256.Sum256(confinementPayload("xhelix.confinement.policy.v1", p))
	return hex.EncodeToString(h[:])
}
func SignConfinementPolicy(p ConfinementPolicy, signer string, key ed25519.PrivateKey) (SignedConfinementPolicy, error) {
	if len(key) != ed25519.PrivateKeySize || !bounded(signer, 128) {
		return SignedConfinementPolicy{}, fmt.Errorf("explicit confinement policy signer required")
	}
	p.Version = 1
	s := SignedConfinementPolicy{Policy: p, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, confinementPayload("xhelix.confinement.policy-signature.v1", s)))
	return s, nil
}
func SignConfinementLaunch(p ConfinementLaunch, signer string, key ed25519.PrivateKey) (SignedConfinementLaunch, error) {
	if len(key) != ed25519.PrivateKeySize || !bounded(signer, 128) {
		return SignedConfinementLaunch{}, fmt.Errorf("explicit protected launcher signer required")
	}
	if p.Version != 0 && p.Version != 1 && p.Version != 2 || p.Version != 2 && p.Evidence != nil {
		return SignedConfinementLaunch{}, fmt.Errorf("measured evidence requires explicit v2 receipt; downcast forbidden")
	}
	if p.Version != 2 {
		p.Version = 1
	}
	s := SignedConfinementLaunch{Launch: p, Signer: signer}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, confinementPayload(confinementLaunchSignatureDomain(p.Version), s)))
	return s, nil
}
func verifyConfinementSignature(domain string, v any, signer, signature string, keys map[string]ed25519.PublicKey) error {
	key, ok := keys[signer]
	sig, err := base64.StdEncoding.DecodeString(signature)
	if !ok || len(key) != ed25519.PublicKeySize || err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, confinementPayload(domain, v), sig) {
		return fmt.Errorf("untrusted or invalid confinement signature")
	}
	return nil
}
func confinementComponent(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func (b ConfinementBinding) valid() bool {
	return bounded(b.NodeID, 128) && validBoot(b.BootID) && bounded(b.Scope.Organization, 256) && bounded(b.Scope.Tenant, 256) && bounded(b.Scope.Application, 256) && bounded(b.Scope.Role, 128) && b.Generation != 0 && b.UID != 0 && hexValue(b.ManifestHash, 64) && strings.HasPrefix(b.DeploymentDigest, "sha256:") && hexValue(strings.TrimPrefix(b.DeploymentDigest, "sha256:"), 64)
}

// ValidateAppArmorConfinementConfig validates detached authority inputs without
// observing or modifying the host. Kernel qualification is constructor work.
func ValidateAppArmorConfinementConfig(cfg AppArmorConfinementConfig) error {
	if !bounded(cfg.NodeID, 128) || !validBoot(cfg.BootID) || cfg.HostNamespaces.PID == 0 || cfg.HostNamespaces.User == 0 || cfg.HostNamespaces.Mount == 0 || cfg.HostNamespaces.Cgroup == 0 || !filepath.IsAbs(cfg.ReceiptDirectory) || filepath.Clean(cfg.ReceiptDirectory) != cfg.ReceiptDirectory || cfg.ReceiptDirectory == "/" || len(cfg.ReceiptDirectory) > 4096 || (len(cfg.Policies) == 0 && len(cfg.RoleFloors) == 0) || len(cfg.Policies) > 64 {
		return fmt.Errorf("explicit bounded confinement authority, host view and protected receipts required")
	}
	seen := map[string]bool{}
	for _, keys := range []map[string]ed25519.PublicKey{cfg.PolicyKeys, cfg.LauncherKeys} {
		if len(keys) == 0 || len(keys) > 64 {
			return fmt.Errorf("separate bounded policy and launcher authorities required")
		}
		for name, key := range keys {
			if !bounded(name, 128) || len(key) != ed25519.PublicKeySize || seen[string(key)] {
				return fmt.Errorf("distinct valid confinement authority keys required")
			}
			seen[string(key)] = true
		}
	}
	profiles := map[string]bool{}
	uids := map[uint32]workloadidentity.Scope{}
	for _, s := range cfg.Policies {
		p := s.Policy
		if p.Version != 1 || !p.Binding.valid() || p.Binding.NodeID != cfg.NodeID || p.Binding.BootID != cfg.BootID || !confinementComponent(p.Profile) || p.Profile == "unconfined" || !confinementComponent(p.ProfileDirectory) || !hexValue(p.KernelSHA256, 64) || p.Contract != AppArmorInheritanceContract || p.IssuedAt.IsZero() || !p.IssuedAt.Before(p.ExpiresAt) || profiles[p.Profile] {
			return fmt.Errorf("invalid or duplicate exact approved confinement policy")
		}
		profiles[p.Profile] = true
		if scope, exists := uids[p.Binding.UID]; exists && scope != p.Binding.Scope {
			return fmt.Errorf("distinct application roles require distinct confinement UIDs")
		}
		uids[p.Binding.UID] = p.Binding.Scope
		signature := s.Signature
		s.Signature = ""
		if err := verifyConfinementSignature("xhelix.confinement.policy-signature.v1", s, s.Signer, signature, cfg.PolicyKeys); err != nil {
			return err
		}
	}
	return validateConfinementV2Config(cfg)
}
func newAppArmorConfinement(cfg AppArmorConfinementConfig, k confinementKernel) (*AppArmorConfinement, error) {
	if err := ValidateAppArmorConfinementConfig(cfg); err != nil {
		return nil, err
	}
	if k == nil {
		return nil, fmt.Errorf("real confinement verifier required")
	}
	// Detach every slice/map, including signer keys, from caller mutation.
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var copied AppArmorConfinementConfig
	if err = json.Unmarshal(raw, &copied); err != nil {
		return nil, err
	}
	copied.TaskProbe = cfg.TaskProbe
	ctx, cancel := context.WithCancel(context.Background())
	c := &AppArmorConfinement{cfg: copied, kernel: k, ctx: ctx, cancel: cancel}
	if len(copied.RoleFloors) > 0 {
		var err error
		c.bindingDisk, c.bindingState, err = openConfinementBindingDisk(copied)
		if err != nil {
			cancel()
			return nil, err
		}
		c.bindingActive = make(map[string]map[uint64]context.CancelFunc)
	}
	if err := c.Check(); err != nil {
		cancel()
		if c.bindingDisk != nil {
			c.bindingDisk.close()
		}
		return nil, err
	}
	return c, nil
}
func (c *AppArmorConfinement) checkLocked() error {
	if c == nil || c.ctx == nil {
		return fmt.Errorf("confinement unavailable")
	}
	ctx, cancel := context.WithTimeout(c.ctx, 500*time.Millisecond)
	defer cancel()
	return c.checkLockedContext(ctx)
}
func (c *AppArmorConfinement) checkLockedContext(ctx context.Context) error {
	stageConfinementAudit(ctx, "confinement_lifecycle")
	if c == nil || c.kernel == nil || c.closed || c.closing.Load() {
		return fmt.Errorf("confinement unavailable or closing")
	}
	now := time.Now()
	stageConfinementAudit(ctx, "confinement_policy_lifetime")
	for _, p := range c.cfg.Policies {
		if now.Before(p.Policy.IssuedAt) || !now.Before(p.Policy.ExpiresAt) {
			return fmt.Errorf("confinement policy outside approved lifetime")
		}
	}
	stageConfinementAudit(ctx, "confinement_binding_state_health")
	if len(c.cfg.RoleFloors) > 0 {
		unlock, err := c.lockBindingsContext(ctx)
		if err != nil {
			return err
		}
		err = c.checkBindingsLocked()
		unlock()
		if err != nil {
			return err
		}
	}
	stageConfinementAudit(ctx, "confinement_kernel_policy_health")
	return c.kernel.check(confinementKernelPolicies(c.cfg))
}
func (c *AppArmorConfinement) Check() error {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	return c.CheckContext(ctx)
}
func (c *AppArmorConfinement) CheckContext(ctx context.Context) error {
	if c == nil || ctx == nil {
		return fmt.Errorf("confinement unavailable")
	}
	unlock, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return c.checkLockedContext(ctx)
}
func (c *AppArmorConfinement) Close() error {
	if c == nil {
		return nil
	}
	c.closing.Store(true)
	if c.cancel != nil {
		c.cancel()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.closeErr
	}
	c.closed = true
	if c.bindingDisk != nil {
		if err := c.bindingDisk.close(); err != nil {
			c.closeErr = errors.Join(c.closeErr, err)
		}
	}
	if c.kernel != nil {
		c.closeErr = errors.Join(c.closeErr, c.kernel.close())
	}
	return c.closeErr
}
func (c *AppArmorConfinement) WithAllowedRelease(ctx context.Context, id workloadidentity.ObservedProcess, g Grant, action func(context.Context) error) error {
	if c == nil || ctx == nil || action == nil {
		return fmt.Errorf("explicit confinement admission required")
	}
	unlockRead, err := c.lockReadContext(ctx)
	if err != nil {
		return err
	}
	defer unlockRead()
	if err := c.checkLockedContext(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	if err := g.validate(now); err != nil {
		return err
	}
	expected := ConfinementBinding{NodeID: id.NodeID, BootID: id.BootID, Scope: g.Binding.Scope, Generation: id.Workload.Generation, DeploymentDigest: id.Workload.DeploymentDigest, ManifestHash: id.Workload.ManifestHash, UID: id.Observation.UID}
	w := id.Workload
	if !w.Authenticated || id.Observation.Ambiguous || id.Observation.BootID != id.BootID || id.Observation.ProcessRef != g.Process || expected.NodeID != c.cfg.NodeID || expected.BootID != c.cfg.BootID || expected.Scope.Organization != w.Organization || expected.Scope.Tenant != w.Tenant || expected.Scope.Application != w.Application || expected.Scope.Role != w.Role || w.Role != w.BindingRole || g.Binding.NodeID != expected.NodeID || g.Binding.BootID != expected.BootID || g.Binding.Generation != expected.Generation || g.Binding.DeploymentDigest != expected.DeploymentDigest || g.Binding.ManifestHash != expected.ManifestHash || g.Binding.UID != expected.UID {
		return fmt.Errorf("confinement grant differs from observed role")
	}
	if len(c.cfg.RoleFloors) > 0 {
		return c.withMeasuredReleaseLocked(ctx, id, g, action)
	}
	signed, err := c.kernel.receipt(g.Process)
	if err != nil {
		return err
	}
	receipt := signed.Launch
	signature := signed.Signature
	signed.Signature = ""
	if err = verifyConfinementSignature("xhelix.confinement.launch-signature.v1", signed, signed.Signer, signature, c.cfg.LauncherKeys); err != nil {
		return err
	}
	if receipt.Version != 1 || receipt.Binding != expected || receipt.Process != g.Process || receipt.StartTicks == 0 || receipt.Method != ConfinementLaunchMethod || receipt.IssuedAt.IsZero() || now.Before(receipt.IssuedAt) || !now.Before(receipt.ExpiresAt) {
		return fmt.Errorf("exact pre-exec protected launch receipt required")
	}
	var policy *ConfinementPolicy
	for _, p := range c.cfg.Policies {
		if p.Policy.Binding == expected && ConfinementPolicyDigest(p.Policy) == receipt.PolicyDigest {
			v := p.Policy
			policy = &v
			break
		}
	}
	if policy == nil {
		return fmt.Errorf("launch receipt lacks exact approved confinement policy")
	}
	deadline := g.ExpiresAt
	for _, d := range []time.Time{receipt.ExpiresAt, policy.ExpiresAt, id.BindingExpiresAt} {
		if d.IsZero() {
			return fmt.Errorf("bounded confinement and workload lifetimes required")
		}
		if d.Before(deadline) {
			deadline = d
		}
	}
	combined, cancel := intersectAdmission(ctx, c.ctx)
	defer cancel()
	admit, stop := context.WithDeadline(combined, deadline)
	defer stop()
	if err := admit.Err(); err != nil {
		return err
	}
	return c.kernel.withPeer(admit, id, receipt, *policy, func(stable context.Context) error {
		if stable == nil {
			return fmt.Errorf("confinement context unavailable")
		}
		if err := stable.Err(); err != nil {
			return err
		}
		if c.closing.Load() {
			return fmt.Errorf("confinement closing")
		}
		return action(stable)
	})
}
