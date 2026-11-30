package egresspolicy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/policyselector"
	"gopkg.in/yaml.v3"
)

func newTestStoreWithPolicy(t *testing.T, p Policy) (*Store, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	dir := t.TempDir()
	s, err := NewStore(dir, pub)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	sp, err := Sign(p, "operator-test", priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := s.Save(sp); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if n, err := s.Reload(); err != nil || n != 1 {
		t.Fatalf("Reload: n=%d err=%v", n, err)
	}
	return s, priv
}

func TestEngineNoPolicyReturnsObserve(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	s, err := NewStore(t.TempDir(), pub)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	e := New(s, ModeObserve)
	d := e.Decide(Request{Binary: "/bin/anything", DestIP: net.ParseIP("1.2.3.4"), DestPort: 443})
	if d.Action != ActionObserve {
		t.Fatalf("want Observe, got %s", d.Action)
	}
	if d.PolicyID != "" {
		t.Fatalf("expected empty PolicyID, got %q", d.PolicyID)
	}
}

func TestEngineNilSafe(t *testing.T) {
	var e *Engine
	d := e.Decide(Request{Binary: "/bin/x"})
	if d.Action != ActionObserve {
		t.Fatalf("nil engine should return Observe, got %s", d.Action)
	}
}

func TestEngineAllowAny(t *testing.T) {
	p := samplePolicy()
	p.Mode = ModeAllowAny
	p.Allow = nil
	p.Deny = nil
	p.OnlyUIDs = nil
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	d := e.Decide(Request{Binary: p.Binary, UID: 0, DestIP: net.ParseIP("8.8.8.8"), DestPort: 443})
	if d.Action != ActionAllow || d.Mode != ModeAllowAny {
		t.Fatalf("AllowAny mode: got action=%s mode=%s", d.Action, d.Mode)
	}
}

func TestEngineDenyDefaultAllowMatches(t *testing.T) {
	p := samplePolicy()
	p.OnlyUIDs = nil
	p.Deny = nil
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	req := Request{
		Binary:    p.Binary,
		DestIP:    net.ParseIP("1.1.1.1"),
		DestPort:  443,
		Protocol:  "tcp",
		DestClass: "cloudflare",
	}
	d := e.Decide(req)
	if d.Action != ActionAllow {
		t.Fatalf("expected Allow via cloudflare rule, got %s (%s)", d.Action, d.MatchedBy)
	}
}

func TestEngineDenyDefaultNoMatchDenies(t *testing.T) {
	p := samplePolicy()
	p.OnlyUIDs = nil
	p.Deny = nil
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	d := e.Decide(Request{
		Binary:    p.Binary,
		DestIP:    net.ParseIP("8.8.8.8"),
		DestPort:  53,
		Protocol:  "udp",
		DestClass: "google",
	})
	if d.Action != ActionDeny {
		t.Fatalf("expected Deny (no allow matched), got %s", d.Action)
	}
}

func TestEngineDenyOverridesAllow(t *testing.T) {
	p := samplePolicy()
	p.OnlyUIDs = nil
	// Wide allow + targeted deny.
	p.Allow = []Rule{{Ports: []uint16{443}}}
	p.Deny = []Rule{{DestCIDR: "203.0.113.0/24"}}
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	d := e.Decide(Request{
		Binary:   p.Binary,
		DestIP:   net.ParseIP("203.0.113.5"),
		DestPort: 443,
		Protocol: "tcp",
	})
	if d.Action != ActionDeny {
		t.Fatalf("deny should override allow, got %s", d.Action)
	}
}

func TestEngineTorOnly(t *testing.T) {
	p := Policy{
		SchemaVersion: SchemaVersion,
		Binary:        "/usr/bin/torbrowser",
		Mode:          ModeTorOnly,
		Signer:        "operator-test",
	}
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)

	// Allow: 127.0.0.1:9050
	d := e.Decide(Request{Binary: p.Binary, DestIP: net.ParseIP("127.0.0.1"), DestPort: 9050})
	if d.Action != ActionAllow {
		t.Fatalf("tor loopback should allow, got %s", d.Action)
	}
	// Deny: anything else
	d = e.Decide(Request{Binary: p.Binary, DestIP: net.ParseIP("1.2.3.4"), DestPort: 443})
	if d.Action != ActionDeny {
		t.Fatalf("non-tor should deny, got %s", d.Action)
	}
	// Deny: localhost wrong port
	d = e.Decide(Request{Binary: p.Binary, DestIP: net.ParseIP("127.0.0.1"), DestPort: 8080})
	if d.Action != ActionDeny {
		t.Fatalf("localhost non-9050 should deny, got %s", d.Action)
	}
}

func TestEngineUIDScope(t *testing.T) {
	p := samplePolicy()
	p.Mode = ModeAllowAny
	p.Allow = nil
	p.Deny = nil
	p.OnlyUIDs = []uint32{1000}
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	// In-scope UID -> Allow.
	if d := e.Decide(Request{Binary: p.Binary, UID: 1000}); d.Action != ActionAllow {
		t.Fatalf("uid=1000 should match, got %s", d.Action)
	}
	// Out-of-scope UID -> Observe (default).
	if d := e.Decide(Request{Binary: p.Binary, UID: 33}); d.Action != ActionObserve {
		t.Fatalf("uid=33 out of scope should observe, got %s", d.Action)
	}
}

func TestEngineExceptUIDScope(t *testing.T) {
	p := samplePolicy()
	p.Mode = ModeAllowAny
	p.Allow = nil
	p.Deny = nil
	p.OnlyUIDs = nil
	p.ExceptUIDs = []uint32{0}
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	if d := e.Decide(Request{Binary: p.Binary, UID: 0}); d.Action != ActionObserve {
		t.Fatalf("uid=0 excepted should observe, got %s", d.Action)
	}
	if d := e.Decide(Request{Binary: p.Binary, UID: 1000}); d.Action != ActionAllow {
		t.Fatalf("uid=1000 not excepted should allow, got %s", d.Action)
	}
}

func TestWorkloadScopedPolicyRequiresExactAuthenticatedDeployment(t *testing.T) {
	p := Policy{
		SchemaVersion: SchemaVersion,
		Binary:        "/usr/sbin/nginx",
		Mode:          ModeDenyDefault,
		Signer:        "operator-test",
		WorkloadScope: &WorkloadScope{Organization: "org-a", Tenant: "tenant-a", Application: "store", DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Generation: 17, Role: "web"},
		Allow:         []Rule{{DestCIDR: "203.0.113.0/24", Ports: []uint16{443}, Protocols: []string{"tcp"}, SNI: "api.vendor.example"}},
	}
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	base := model.WorkloadContext{Authenticated: true, Organization: "org-a", Tenant: "tenant-a", Application: "store", DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Generation: 17, Role: "web"}
	request := Request{Binary: p.Binary, DestIP: net.ParseIP("203.0.113.8"), DestPort: 443, Protocol: "tcp", SNI: "api.vendor.example", Workload: &base}
	if d := e.Decide(request); d.Action != ActionAllow {
		t.Fatalf("exact authenticated workload should be allowed: %+v", d)
	}

	for name, mutate := range map[string]func(*model.WorkloadContext){
		"untrusted":        func(w *model.WorkloadContext) { w.Authenticated = false },
		"other-tenant":     func(w *model.WorkloadContext) { w.Tenant = "tenant-b" },
		"other-app":        func(w *model.WorkloadContext) { w.Application = "admin" },
		"other-version":    func(w *model.WorkloadContext) { w.DeploymentDigest = "sha256:" + strings.Repeat("b", 64) },
		"stale-generation": func(w *model.WorkloadContext) { w.Generation++ },
		"other-role":       func(w *model.WorkloadContext) { w.Role = "worker" },
	} {
		t.Run(name, func(t *testing.T) {
			w := base
			mutate(&w)
			req := request
			req.Workload = &w
			if d := e.Decide(req); d.Action != ActionDeny || d.PolicyID != p.Binary || d.Reason == "" {
				t.Fatalf("mismatched workload must fail closed with an explicit decision: %+v", d)
			}
		})
	}
	request.Workload = nil
	if d := e.Decide(request); d.Action != ActionDeny {
		t.Fatalf("unknown workload must not receive app-scoped allow: %+v", d)
	}
}

func TestWorkloadScopeDoesNotAllowOtherServiceAtSharedAddress(t *testing.T) {
	p := Policy{
		SchemaVersion: SchemaVersion,
		Binary:        "/usr/sbin/nginx",
		Mode:          ModeDenyDefault,
		Signer:        "operator-test",
		WorkloadScope: &WorkloadScope{Organization: "org", Tenant: "tenant", Application: "store", DeploymentDigest: "release-7", Generation: 7, Role: "web"},
		Allow:         []Rule{{DestCIDR: "198.51.100.0/24", Ports: []uint16{443}, Protocols: []string{"tcp"}, SNI: "api.shared.example"}},
	}
	s, _ := newTestStoreWithPolicy(t, p)
	e := New(s, ModeObserve)
	w := &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "store", DeploymentDigest: "release-7", Generation: 7, Role: "web"}
	request := Request{Binary: p.Binary, Workload: w, DestIP: net.ParseIP("198.51.100.42"), DestPort: 443, Protocol: "tcp", SNI: "api.shared.example"}
	if d := e.Decide(request); d.Action != ActionAllow {
		t.Fatalf("declared service should match: %+v", d)
	}
	request.SNI = "c2.attacker.example"
	if d := e.Decide(request); d.Action != ActionDeny {
		t.Fatalf("different service on the same shared address must be denied: %+v", d)
	}
	request.SNI = ""
	if d := e.Decide(request); d.Action != ActionDeny {
		t.Fatalf("missing service identity must not inherit shared-address allow: %+v", d)
	}
}

func TestLegacyV1PolicyRemainsValidAndV1CannotCarryWorkloadScope(t *testing.T) {
	p := samplePolicy()
	p.SchemaVersion = 1
	p.OnlyUIDs = nil
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := Sign(p, "operator-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(sp, pub); err != nil {
		t.Fatalf("legacy v1 policy verification failed: %v", err)
	}
	p.WorkloadScope = &WorkloadScope{Organization: "org", Tenant: "tenant", Application: "app", DeploymentDigest: "release", Generation: 1, Role: "web"}
	if err := p.Validate(); err == nil {
		t.Fatal("schema v1 unexpectedly accepted workload scope")
	}
}

func TestWorkloadScopeValidationRequiresExactBoundedIdentity(t *testing.T) {
	p := Policy{SchemaVersion: 2, Binary: "/usr/bin/app", Mode: ModeDenyDefault, Signer: "operator", WorkloadScope: &WorkloadScope{Organization: "org", Tenant: "tenant", Application: "app", DeploymentDigest: "release", Generation: 1, Role: "web"}}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid exact scope rejected: %v", err)
	}
	for name, mutate := range map[string]func(*WorkloadScope){
		"wildcard-app":       func(s *WorkloadScope) { s.Application = "*" },
		"missing-tenant":     func(s *WorkloadScope) { s.Tenant = "" },
		"missing-generation": func(s *WorkloadScope) { s.Generation = 0 },
		"control-character":  func(s *WorkloadScope) { s.Role = "web\nworker" },
	} {
		t.Run(name, func(t *testing.T) {
			cp := p
			scope := *p.WorkloadScope
			mutate(&scope)
			cp.WorkloadScope = &scope
			if err := cp.Validate(); err == nil {
				t.Fatal("invalid workload scope accepted")
			}
		})
	}
}

func TestMatchRuleFields(t *testing.T) {
	r := Rule{
		DestCIDR:  "10.0.0.0/8",
		Ports:     []uint16{443, 8443},
		Protocols: []string{"tcp"},
		SNI:       "*.example.com",
	}
	good := Request{
		DestIP:   net.ParseIP("10.1.2.3"),
		DestPort: 443,
		Protocol: "tcp",
		SNI:      "api.example.com",
	}
	if !matchRule(r, good) {
		t.Fatalf("good req should match")
	}
	bad := good
	bad.DestIP = net.ParseIP("11.1.1.1")
	if matchRule(r, bad) {
		t.Fatalf("wrong CIDR should not match")
	}
	bad = good
	bad.DestPort = 22
	if matchRule(r, bad) {
		t.Fatalf("wrong port should not match")
	}
	bad = good
	bad.SNI = "evil.com"
	if matchRule(r, bad) {
		t.Fatalf("wrong SNI should not match")
	}
}

func TestMatchHostnameWildcard(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "example.com", true}, // bare apex matches
		{"*.example.com", "evil.com", false},
		{".example.com", "deep.api.example.com", true},
		{"exact.com", "exact.com", true},
		{"exact.com", "sub.exact.com", false},
		{"EXACT.com", "exact.com", true},
	}
	for _, c := range cases {
		if got := matchHostname(c.pattern, c.host); got != c.want {
			t.Errorf("matchHostname(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestStoreReloadAfterDelete(t *testing.T) {
	s, _ := newTestStoreWithPolicy(t, samplePolicy())
	if got := s.Get("/usr/bin/curl"); got == nil {
		t.Fatalf("expected policy after save")
	}
	if err := s.Delete("/usr/bin/curl"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := s.Get("/usr/bin/curl"); got != nil {
		t.Fatalf("expected nil after delete")
	}
	// Reload from disk — file should be gone too.
	files, _ := os.ReadDir(s.dir)
	for _, f := range files {
		if filepath.Ext(f.Name()) == ".yaml" {
			t.Fatalf("yaml file should have been removed: %s", f.Name())
		}
	}
}

func TestCorruptOrUnexpectedlyMissingPolicyDoesNotBecomeObserve(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	s, priv := newTestStoreWithPolicy(t, p)
	engine := New(s, ModeObserve)
	req := Request{Binary: p.Binary, UID: 1000, DestIP: net.ParseIP("198.51.100.4"), DestPort: 443, Protocol: "tcp"}
	if got := engine.Decide(req); got.Action != ActionAllow {
		t.Fatalf("valid signed policy decision=%+v", got)
	}
	path := filepath.Join(s.dir, sanitizeBinary(p.Binary)+".yaml")
	if err := os.WriteFile(path, []byte("policy: [broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err == nil {
		t.Fatal("corrupt policy reload should report an error")
	}
	if got := engine.Decide(req); got.Action != ActionDeny || !strings.Contains(got.Reason, "signed policy is corrupt") {
		t.Fatalf("corrupt signed policy fell back to observe: %+v", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err == nil {
		t.Fatal("removing a previously invalid policy should retain an error state")
	}
	if got := engine.Decide(req); got.Action != ActionDeny {
		t.Fatalf("deleting corrupt policy cleared fail-closed state: %+v", got)
	}
	sp, err := Sign(p, "operator-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAndSave(sp); err != nil {
		t.Fatal(err)
	}
	if got := engine.Decide(req); got.Action != ActionAllow {
		t.Fatalf("valid re-install did not recover policy: %+v", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err == nil {
		t.Fatal("unexpected policy disappearance should report an error")
	}
	if got := engine.Decide(req); got.Action != ActionDeny || !strings.Contains(got.Reason, "signed policy is corrupt") {
		t.Fatalf("unexpectedly missing signed policy fell back to observe: %+v", got)
	}
	if err := s.Delete(p.Binary); err != nil {
		t.Fatal(err)
	}
	if got := engine.Decide(req); got.Action != ActionObserve {
		t.Fatalf("explicit policy deletion should use documented default mode: %+v", got)
	}
}

func TestFirstLoadCorruptNamedPolicyFailsClosedForMatchingBinary(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := NewStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, sanitizeBinary("/usr/bin/curl")+".yaml"), []byte("not: [yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reload(); err == nil {
		t.Fatal("first load of malformed policy should report an error")
	}
	decision := New(store, ModeObserve).Decide(Request{Binary: "/usr/bin/curl"})
	if decision.Action != ActionDeny {
		t.Fatalf("first-load corrupt policy fell back to observe: %+v", decision)
	}
}

func TestDurablePolicyInventorySurvivesRestartAndRequiresExplicitDelete(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	s, priv := newTestStoreWithPolicy(t, p)
	dir, pub := s.Dir(), s.PublicKey()
	path := filepath.Join(dir, sanitizeBinary(p.Binary)+".yaml")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Reload(); err == nil {
		t.Fatal("missing inventoried policy was accepted after restart")
	}
	req := Request{Binary: p.Binary, DestIP: net.ParseIP("198.51.100.4"), DestPort: 443, Protocol: "tcp"}
	if got := New(restarted, ModeObserve).Decide(req); got.Action != ActionDeny {
		t.Fatalf("missing inventoried policy fell back to observe after restart: %+v", got)
	}
	sp, err := Sign(p, "operator-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.VerifyAndSave(sp); err != nil {
		t.Fatal(err)
	}
	if got := New(restarted, ModeObserve).Decide(req); got.Action != ActionAllow {
		t.Fatalf("verified reinstall did not restore policy: %+v", got)
	}
	if err := restarted.Delete(p.Binary); err != nil {
		t.Fatal(err)
	}
	afterDelete, err := NewStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := afterDelete.Reload(); err != nil {
		t.Fatalf("explicit deletion did not persist: %v", err)
	}
	if got := New(afterDelete, ModeObserve).Decide(req); got.Action != ActionObserve {
		t.Fatalf("explicitly deleted policy did not return to default mode after restart: %+v", got)
	}
}

func TestCorruptPolicyInventoryFailsClosedForAllEvaluations(t *testing.T) {
	s, _ := newTestStoreWithPolicy(t, samplePolicy())
	indexPath := policyIndexPath(s.Dir())
	if err := os.WriteFile(indexPath, []byte(`{"version":1,"entries":[],"hash":"broken"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewStore(s.Dir(), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Reload(); err == nil {
		t.Fatal("corrupt policy inventory was accepted")
	}
	decision := New(restarted, ModeObserve).Decide(Request{Binary: "/usr/bin/never-configured"})
	if decision.Action != ActionDeny {
		t.Fatalf("corrupt inventory did not fail closed globally: %+v", decision)
	}
}

func TestRemovedPolicyDirectoryCannotEraseInventoryWhileStopped(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := NewStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	other := p
	other.Binary = "/usr/bin/worker"
	for _, policy := range []Policy{p, other} {
		sp, signErr := Sign(policy, "operator-test", priv)
		if signErr != nil {
			t.Fatal(signErr)
		}
		if saveErr := s.VerifyAndSave(sp); saveErr != nil {
			t.Fatal(saveErr)
		}
	}
	if _, err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Reload(); err == nil {
		t.Fatal("removed policy directory erased external inventory")
	}
	decision := New(restarted, ModeObserve).Decide(Request{Binary: p.Binary})
	if decision.Action != ActionDeny {
		t.Fatalf("removed directory did not fail closed: %+v", decision)
	}
	first, _ := Sign(p, "operator-test", priv)
	if err := restarted.VerifyAndSave(first); err == nil {
		t.Fatal("restoring one of two missing policies cleared the global inventory hold")
	}
	if got := New(restarted, ModeObserve).Decide(Request{Binary: p.Binary}); got.Action != ActionDeny {
		t.Fatalf("partial inventory restore enabled policy evaluation: %+v", got)
	}
	second, _ := Sign(other, "operator-test", priv)
	if err := restarted.VerifyAndSave(second); err != nil {
		t.Fatalf("complete inventory restore failed: %v", err)
	}
	if got := New(restarted, ModeObserve).Decide(Request{Binary: p.Binary, DestIP: net.ParseIP("198.51.100.4"), DestPort: 443, Protocol: "tcp"}); got.Action != ActionAllow {
		t.Fatalf("restored policy cache omitted first policy: %+v", got)
	}
}

func TestValidlySignedOutOfBandPolicyReplacementFailsClosed(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	s, priv := newTestStoreWithPolicy(t, p)
	replacement := p
	replacement.Allow = []Rule{{DestCIDR: "203.0.113.9/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}
	signed, err := Sign(replacement, "operator-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := yaml.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), sanitizeBinary(p.Binary)+".yaml"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewStore(s.Dir(), s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Reload(); err == nil {
		t.Fatal("out-of-band signed replacement was accepted")
	}
	decision := New(reopened, ModeObserve).Decide(Request{Binary: p.Binary, DestIP: net.ParseIP("203.0.113.9"), DestPort: 443, Protocol: "tcp"})
	if decision.Action != ActionDeny {
		t.Fatalf("out-of-band replacement did not fail closed: %+v", decision)
	}
}

func TestPolicyInventorySerializesSeparateStoreInstances(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := Sign(p, "operator-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stores := make([]*Store, 4)
	for i := range stores {
		stores[i], err = NewStore(dir, pub)
		if err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := range stores {
		store := stores[i]
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; n < 12; n++ {
				if i == 0 {
					if e := store.VerifyAndSave(sp); e != nil {
						errCh <- e
						return
					}
				} else if _, e := store.Reload(); e != nil {
					errCh <- e
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	final, err := NewStore(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := final.Reload(); err != nil || n != 1 {
		t.Fatalf("final reload=(%d,%v)", n, err)
	}
	if _, err := os.Stat(policyIndexPath(dir)); err != nil {
		t.Fatalf("durable inventory missing: %v", err)
	}
}

func TestPolicyInventoryLockFailureFailsClosed(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	s, _ := newTestStoreWithPolicy(t, p)
	lockPath := policyIndexPath(s.Dir()) + ".lock"
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "attacker-lock"), lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reload(); err == nil {
		t.Fatal("symlinked policy inventory lock was accepted")
	}
	decision := New(s, ModeObserve).Decide(Request{Binary: p.Binary, DestIP: net.ParseIP("198.51.100.4"), DestPort: 443, Protocol: "tcp"})
	if decision.Action != ActionDeny {
		t.Fatalf("lock failure left stale allow policy active: %+v", decision)
	}
}

func TestStoreOwnsItsVerificationKeyAndSaveSnapshot(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/curl", Mode: ModeDenyDefault,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(t.TempDir(), pub)
	if err != nil {
		t.Fatal(err)
	}
	pub[0] ^= 0xff
	sp, err := Sign(p, "operator-test", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(sp); err != nil {
		t.Fatalf("caller mutation changed store trust key: %v", err)
	}
	if n, err := store.Reload(); err != nil || n != 1 {
		t.Fatalf("reload after key alias mutation=(%d,%v)", n, err)
	}
}

func TestStoreWatcherStops(t *testing.T) {
	s, _ := newTestStoreWithPolicy(t, samplePolicy())
	ctx, cancel := context.WithCancel(context.Background())
	stop := s.StartWatcher(ctx)
	cancel()
	stop() // must not panic on double-stop
	stop()
}

func TestSignedPolicySelectorIsAppliedAtRuntime(t *testing.T) {
	selector := &policyselector.Selector{
		Include: policyselector.Scope{PIDs: []uint32{44}, CgroupIDs: []uint64{77}, Executables: []string{"/srv/app"}},
		Exclude: policyselector.Scope{PIDs: []uint32{45}},
	}
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/srv/app", Mode: ModeAllowAny, Selector: selector}
	store, _ := newTestStoreWithPolicy(t, p)
	engine := New(store, ModeObserve)
	request := Request{Binary: "/srv/app", PID: 44, CGroupID: 77}
	if got := engine.Decide(request); got.Action != ActionAllow {
		t.Fatalf("matching selector decision=%+v", got)
	}
	request.PID = 45
	if got := engine.Decide(request); got.Action != ActionObserve || got.Reason != "policy selector did not match: excluded" {
		t.Fatalf("excluded identity widened into policy: %+v", got)
	}
	request.PID = 44
	request.CGroupID = 0
	if got := engine.Decide(request); got.Action != ActionObserve {
		t.Fatalf("missing cgroup identity matched selector: %+v", got)
	}
}

type fixtureKubernetesIdentity struct {
	identity policyselector.KubernetesIdentity
	ok       bool
}

func (f fixtureKubernetesIdentity) ResolveKubernetes(model.Event) (policyselector.KubernetesIdentity, bool) {
	return f.identity, f.ok
}

func TestKubernetesSelectorRequiresProviderAndReportsUnsupported(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Binary: "/srv/kube-app", Mode: ModeAllowAny, Selector: &policyselector.Selector{Include: policyselector.Scope{KubernetesNamespace: "payments", KubernetesLabels: map[string]string{"app": "api"}}}}
	store, _ := newTestStoreWithPolicy(t, p)
	req := Request{Binary: "/srv/kube-app", PID: 9}
	if got := New(store, ModeObserve).Decide(req); got.Action != ActionObserve || !strings.Contains(got.Reason, "unsupported_identity") {
		t.Fatalf("missing Kubernetes provider not reported fail-closed: %+v", got)
	}
	provider := fixtureKubernetesIdentity{ok: true, identity: policyselector.KubernetesIdentity{Namespace: "payments", Labels: map[string]string{"app": "api"}}}
	if got := NewWithIdentityProvider(store, ModeObserve, provider).Decide(req); got.Action != ActionAllow {
		t.Fatalf("trusted provider identity did not match: %+v", got)
	}
}

func TestSelectorCannotBeSilentlyDroppedByOlderSchema(t *testing.T) {
	p := Policy{SchemaVersion: 2, Binary: "/bin/app", Mode: ModeAllowAny, Selector: &policyselector.Selector{Include: policyselector.Scope{PIDs: []uint32{1}}}}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "schema_version 3") {
		t.Fatalf("old policy schema accepted a selector it may ignore: %v", err)
	}
}
