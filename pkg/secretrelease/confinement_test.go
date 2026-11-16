package secretrelease

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

type confinementFixtureKernel struct {
	mu       sync.Mutex
	launch   SignedConfinementLaunch
	checkErr error
	closed   bool
}

func (k *confinementFixtureKernel) check([]SignedConfinementPolicy) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.checkErr
}
func (k *confinementFixtureKernel) receipt(workloadidentity.ProcessRef) (SignedConfinementLaunch, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.launch, nil
}
func (k *confinementFixtureKernel) withPeer(ctx context.Context, _ workloadidentity.ObservedProcess, _ ConfinementLaunch, _ ConfinementPolicy, fn func(context.Context) error) error {
	return fn(ctx)
}
func (k *confinementFixtureKernel) close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed = true
	return nil
}

func confinementFixture(t *testing.T) (AppArmorConfinementConfig, *confinementFixtureKernel, workloadidentity.ObservedProcess, Grant, ed25519.PrivateKey) {
	t.Helper()
	policyPub, policyKey, _ := ed25519.GenerateKey(nil)
	launcherPub, launcherKey, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC()
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app", Role: "reader"}
	binding := ConfinementBinding{NodeID: "node", BootID: "01234567-89ab-cdef-0123-456789abcdef", Scope: scope, Generation: 9007199254740993, DeploymentDigest: "sha256:" + strings.Repeat("d", 64), ManifestHash: strings.Repeat("e", 64), UID: 1001}
	policy := ConfinementPolicy{Version: 1, Binding: binding, Profile: "xhelix.app-reader", ProfileDirectory: "xhelix.app-reader.4", KernelSHA256: strings.Repeat("a", 64), Contract: AppArmorInheritanceContract, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	signed, err := SignConfinementPolicy(policy, "reviewer", policyKey)
	if err != nil {
		t.Fatal(err)
	}
	ref := workloadidentity.ProcessRef{PID: 1234, StartBootNS: 9007199254740995, CgroupID: 99}
	launch, err := SignConfinementLaunch(ConfinementLaunch{Version: 1, Binding: binding, Process: ref, StartTicks: 123, PolicyDigest: ConfinementPolicyDigest(policy), Method: ConfinementLaunchMethod, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour)}, "launcher", launcherKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := AppArmorConfinementConfig{NodeID: binding.NodeID, BootID: binding.BootID, HostNamespaces: HostNamespaces{PID: 1, Cgroup: 2, User: 3, Mount: 4}, ReceiptDirectory: "/protected/receipts", PolicyKeys: map[string]ed25519.PublicKey{"reviewer": policyPub}, LauncherKeys: map[string]ed25519.PublicKey{"launcher": launcherPub}, Policies: []SignedConfinementPolicy{signed}}
	id := workloadidentity.ObservedProcess{NodeID: binding.NodeID, BootID: binding.BootID, BindingExpiresAt: now.Add(time.Hour), RegistryRevision: 1, Observation: workloadidentity.Observation{BootID: binding.BootID, UID: 1001, ProcessRef: ref, EventBootNS: ref.StartBootNS + 100}, Workload: model.WorkloadContext{Authenticated: true, Organization: scope.Organization, Tenant: scope.Tenant, Application: scope.Application, Role: scope.Role, BindingRole: scope.Role, Generation: binding.Generation, DeploymentDigest: binding.DeploymentDigest, ManifestHash: binding.ManifestHash}}
	grant := Grant{Version: 1, Binding: Binding{NodeID: binding.NodeID, BootID: binding.BootID, Scope: scope, Generation: binding.Generation, DeploymentDigest: binding.DeploymentDigest, ManifestHash: binding.ManifestHash, UID: binding.UID, SecretID: "db/reader", Purpose: "query", ObjectHash: strings.Repeat("c", 64)}, Process: ref, Nonce: strings.Repeat("1", 32), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	return cfg, &confinementFixtureKernel{launch: launch}, id, grant, launcherKey
}
func TestConfinementExactSignedBindingAndConsumedCallbackLifetime(t *testing.T) {
	cfg, k, id, g, _ := confinementFixture(t)
	c, err := newAppArmorConfinement(cfg, k)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Mutating caller-owned policies and keys cannot change active authority.
	cfg.Policies[0].Policy.KernelSHA256 = strings.Repeat("f", 64)
	cfg.LauncherKeys["launcher"][0] ^= 1
	calls := 0
	if err := c.WithAllowedRelease(context.Background(), id, g, func(ctx context.Context) error {
		calls++
		d, ok := ctx.Deadline()
		if !ok || d.After(g.ExpiresAt) {
			t.Fatal("unbounded admitted context")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("admission action count", calls)
	}
	k.mu.Lock()
	k.checkErr = errors.New("policy readback unavailable")
	k.mu.Unlock()
	if c.WithAllowedRelease(context.Background(), id, g, func(context.Context) error { t.Fatal("missing native evidence allowed release"); return nil }) == nil {
		t.Fatal("missing evidence admitted")
	}
}
func TestConfinementLaunchCannotLaunderScopeOrOrigin(t *testing.T) {
	cases := map[string]func(*ConfinementLaunch){
		"process":       func(p *ConfinementLaunch) { p.Process.PID++ },
		"birth":         func(p *ConfinementLaunch) { p.Process.StartBootNS++ },
		"cgroup":        func(p *ConfinementLaunch) { p.Process.CgroupID++ },
		"tenant":        func(p *ConfinementLaunch) { p.Binding.Scope.Tenant = "other" },
		"role":          func(p *ConfinementLaunch) { p.Binding.Scope.Role = "admin" },
		"generation":    func(p *ConfinementLaunch) { p.Binding.Generation++ },
		"deployment":    func(p *ConfinementLaunch) { p.Binding.DeploymentDigest = "sha256:" + strings.Repeat("1", 64) },
		"manifest":      func(p *ConfinementLaunch) { p.Binding.ManifestHash = strings.Repeat("2", 64) },
		"uid":           func(p *ConfinementLaunch) { p.Binding.UID++ },
		"policy":        func(p *ConfinementLaunch) { p.PolicyDigest = strings.Repeat("3", 64) },
		"leader-only":   func(p *ConfinementLaunch) { p.Method = "leader-current-profile" },
		"missing-ticks": func(p *ConfinementLaunch) { p.StartTicks = 0 },
		"expired":       func(p *ConfinementLaunch) { p.ExpiresAt = time.Now().Add(-time.Second) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, k, id, g, key := confinementFixture(t)
			p := k.launch.Launch
			mutate(&p)
			k.launch, _ = SignConfinementLaunch(p, "launcher", key)
			c, err := newAppArmorConfinement(cfg, k)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.WithAllowedRelease(context.Background(), id, g, func(context.Context) error { t.Fatal("mismatched authority reached action"); return nil }) == nil {
				t.Fatal("receipt mismatch accepted")
			}
		})
	}
}
func TestConfinementRejectsUnsignedAndConflatedAuthority(t *testing.T) {
	cfg, k, id, g, _ := confinementFixture(t)
	bad := cfg
	bad.LauncherKeys = bad.PolicyKeys
	if ValidateAppArmorConfinementConfig(bad) == nil {
		t.Fatal("policy signer can masquerade as launcher")
	}
	bad = cfg
	bad.Policies = append([]SignedConfinementPolicy(nil), cfg.Policies...)
	bad.Policies[0].Policy.Contract = "permissive"
	if ValidateAppArmorConfinementConfig(bad) == nil {
		t.Fatal("changed semantic contract accepted")
	}
	k.launch.Signature = ""
	c, err := newAppArmorConfinement(cfg, k)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.WithAllowedRelease(context.Background(), id, g, func(context.Context) error { t.Fatal("unsigned launch admitted"); return nil }) == nil {
		t.Fatal("unsigned launch accepted")
	}
}
func TestConfinementCloseWithdrawsBeforeJoiningAdmission(t *testing.T) {
	cfg, k, id, g, _ := confinementFixture(t)
	c, err := newAppArmorConfinement(cfg, k)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	canceled := make(chan struct{})
	leave := make(chan struct{})
	admitted := make(chan error, 1)
	go func() {
		admitted <- c.WithAllowedRelease(context.Background(), id, g, func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-leave
			return ctx.Err()
		})
	}()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("close did not withdraw admitted context")
	}
	select {
	case <-closed:
		t.Fatal("close abandoned owned callback")
	default:
	}
	close(leave)
	if <-admitted == nil {
		t.Fatal("withdrawn callback returned clean admission")
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if c.Check() == nil {
		t.Fatal("closed provider became healthy")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.closed {
		t.Fatal("owned roots not closed")
	}
}

func TestConfinementRolesCannotShareUIDAuthority(t *testing.T) {
	for _, sameScope := range []bool{false, true} {
		cfg, _, _, _, _ := confinementFixture(t)
		pub, key, _ := ed25519.GenerateKey(nil)
		cfg.PolicyKeys = map[string]ed25519.PublicKey{"reviewer": pub}
		first := cfg.Policies[0].Policy
		second := first
		second.Profile = "xhelix.other"
		second.ProfileDirectory = "xhelix.other.5"
		second.Binding.Generation++
		if !sameScope {
			second.Binding.Scope.Role = "writer"
		}
		a, _ := SignConfinementPolicy(first, "reviewer", key)
		b, _ := SignConfinementPolicy(second, "reviewer", key)
		cfg.Policies = []SignedConfinementPolicy{a, b}
		err := ValidateAppArmorConfinementConfig(cfg)
		if sameScope && err != nil {
			t.Fatal("same exact role across generations cannot retain UID", err)
		}
		if !sameScope && err == nil {
			t.Fatal("distinct roles can share UID")
		}
	}
}
