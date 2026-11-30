package egresspolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/policyselector"
)

func TestCompileDefaultDenyProducesOnlyVerifiedExactTuples(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := WorkloadScope{Organization: "org", Tenant: "tenant-a", Application: "shop", DeploymentDigest: "sha256:abc", Generation: 3, Role: "frontend"}
	sp, err := Sign(Policy{
		SchemaVersion: SchemaVersion, Binary: "/usr/sbin/nginx", Mode: ModeDenyDefault,
		WorkloadScope: &scope,
		Allow: []Rule{
			{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp", "udp"}},
			{DestCIDR: "2001:db8::4/128", Ports: []uint16{8443}, Protocols: []string{"tcp"}},
		},
		Deny: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"udp"}}},
	}, "operator", priv)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := CompileDefaultDeny(sp, pub, scope)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.Binary != "/usr/sbin/nginx" || compiled.Signer != "operator" || compiled.PolicySHA256 == "" || compiled.WorkloadScope != scope {
		t.Fatalf("compiled identity/digest mismatch: %+v", compiled)
	}
	want := []string{"198.51.100.4/6/443", "2001:db8::4/6/8443"}
	if len(compiled.Allowed) != len(want) {
		t.Fatalf("compiled endpoints=%+v want %v", compiled.Allowed, want)
	}
	for i, endpoint := range compiled.Allowed {
		got := endpoint.IP.String() + "/" + strconv.Itoa(int(endpoint.Protocol)) + "/" + strconv.Itoa(int(endpoint.Port))
		if got != want[i] {
			t.Fatalf("endpoint[%d]=%s want %s", i, got, want[i])
		}
	}
}

func TestCompileDefaultDenyRejectsUnverifiableOrBroaderSemantics(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := WorkloadScope{Organization: "org", Tenant: "tenant-a", Application: "shop", DeploymentDigest: "sha256:abc", Generation: 3, Role: "frontend"}
	base := Policy{SchemaVersion: SchemaVersion, Binary: "/usr/sbin/nginx", Mode: ModeDenyDefault, WorkloadScope: &scope, Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}
	cases := map[string]func(*Policy){
		"broad CIDR":           func(p *Policy) { p.Allow[0].DestCIDR = "198.51.100.0/24" },
		"SNI semantics":        func(p *Policy) { p.Allow[0].SNI = "api.example.test" },
		"DNS semantics":        func(p *Policy) { p.Allow[0].DNSName = "api.example.test" },
		"implicit port":        func(p *Policy) { p.Allow[0].Ports = nil },
		"implicit protocol":    func(p *Policy) { p.Allow[0].Protocols = nil },
		"unsupported protocol": func(p *Policy) { p.Allow[0].Protocols = []string{"icmp"} },
		"UID selector":         func(p *Policy) { p.OnlyUIDs = []uint32{1000} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := base
			p.Allow = append([]Rule(nil), base.Allow...)
			mutate(&p)
			sp, err := Sign(p, "operator", priv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CompileDefaultDeny(sp, pub, scope); err == nil {
				t.Fatal("unsafe policy compiled to exact kernel tuples")
			}
		})
	}
	sp, err := Sign(base, "operator", priv)
	if err != nil {
		t.Fatal(err)
	}
	wrong := scope
	wrong.Tenant = "tenant-b"
	if _, err := CompileDefaultDeny(sp, pub, wrong); err == nil {
		t.Fatal("scope-mismatched signed policy compiled")
	}
	sp.Policy.Allow[0].Ports[0] = 8443
	if _, err := CompileDefaultDeny(sp, pub, scope); err == nil {
		t.Fatal("tampered signed policy compiled")
	}
}

func TestCompileDefaultDenyCanCompileEmptyClosedAllowlist(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := WorkloadScope{Organization: "org", Tenant: "tenant-a", Application: "shop", DeploymentDigest: "sha256:abc", Generation: 1, Role: "worker"}
	sp, err := Sign(Policy{SchemaVersion: SchemaVersion, Binary: "/usr/bin/worker", Mode: ModeDenyDefault, WorkloadScope: &scope}, "operator", priv)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := CompileDefaultDeny(sp, pub, scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Allowed) != 0 {
		t.Fatalf("empty allow policy compiled endpoints: %+v", compiled.Allowed)
	}
}

func TestCompileNativeDefaultDenyRequiresSignedExecutableDigest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := WorkloadScope{Organization: "org", Tenant: "tenant-a", Application: "shop", DeploymentDigest: "sha256:abc", Generation: 2, Role: "frontend"}
	exe := strings.Repeat("d", 64)
	policy := Policy{SchemaVersion: SchemaVersion, Binary: "/srv/shop/bin/frontend", ExecutableSHA256: exe, Mode: ModeDenyDefault, WorkloadScope: &scope}
	sp, err := Sign(policy, "operator", priv)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(t.TempDir(), pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAndSave(sp); err != nil {
		t.Fatal(err)
	}
	compiled, err := store.CompileNativeDefaultDeny(policy.Binary, scope, exe)
	if err != nil || compiled.ExecutableSHA256 != exe || compiled.Binary != policy.Binary {
		t.Fatalf("native compilation=%+v err=%v", compiled, err)
	}
	if _, err := store.CompileNativeDefaultDeny(policy.Binary, scope, strings.Repeat("e", 64)); err == nil {
		t.Fatal("native compiler accepted a policy for another executable")
	}
	if _, err := store.CompileNativeDefaultDeny(policy.Binary, scope, "bad"); err == nil {
		t.Fatal("native compiler accepted an invalid executable hash")
	}

	missing, err := Sign(Policy{SchemaVersion: SchemaVersion, Binary: "/srv/shop/bin/worker", Mode: ModeDenyDefault, WorkloadScope: &scope}, "operator", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAndSave(missing); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompileNativeDefaultDeny(missing.Policy.Binary, scope, exe); err == nil {
		t.Fatal("native compiler accepted a policy without signed executable identity")
	}
}

func TestExecutableSHA256Validation(t *testing.T) {
	base := Policy{SchemaVersion: SchemaVersion, Binary: "/bin/app", Mode: ModeDenyDefault, WorkloadScope: &WorkloadScope{Organization: "org", Tenant: "tenant", Application: "app", DeploymentDigest: "sha256:x", Generation: 1, Role: "web"}}
	for _, value := range []string{strings.Repeat("A", 64), strings.Repeat("z", 64), "abcd"} {
		p := base
		p.ExecutableSHA256 = value
		if err := p.Validate(); err == nil {
			t.Fatalf("invalid executable hash accepted: %q", value)
		}
	}
}

func TestExactPrefixNormalizesMappedIPv4(t *testing.T) {
	prefix, err := exactPrefix("::ffff:198.51.100.4/128")
	if err != nil {
		t.Fatal(err)
	}
	if prefix != netip.MustParsePrefix("198.51.100.4/32") {
		t.Fatalf("mapped host prefix normalized to %s", prefix)
	}
}

func TestStorePolicySnapshotsCannotMutateCachedAuthorization(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := WorkloadScope{Organization: "org", Tenant: "tenant-a", Application: "shop", DeploymentDigest: "sha256:abc", Generation: 3, Role: "frontend"}
	selector := &policyselector.Selector{Include: policyselector.Scope{CgroupIDs: []uint64{77}, KubernetesLabels: map[string]string{"app": "web"}}}
	sp, err := Sign(Policy{SchemaVersion: SchemaVersion, Binary: "/usr/sbin/nginx", Mode: ModeDenyDefault, WorkloadScope: &scope, Selector: selector,
		Allow: []Rule{{DestCIDR: "198.51.100.4/32", Ports: []uint16{443}, Protocols: []string{"tcp"}}}}, "operator", priv)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(t.TempDir(), pub)
	if err != nil {
		t.Fatal(err)
	}
	tampered := sp
	tampered.Policy.Allow = append([]Rule(nil), sp.Policy.Allow...)
	tampered.Policy.Allow[0].Ports = []uint16{80}
	if err := store.Save(tampered); err == nil {
		t.Fatal("unverified policy entered the store through Save")
	}
	if store.Get(sp.Policy.Binary) != nil {
		t.Fatal("failed unverified save changed cached policy")
	}
	if err := store.VerifyAndSave(sp); err != nil {
		t.Fatal(err)
	}
	snapshot := store.Get(sp.Policy.Binary)
	snapshot.Policy.Allow[0].Ports[0] = 80
	snapshot.Policy.WorkloadScope.Tenant = "tenant-b"
	snapshot.Policy.Selector.Include.CgroupIDs[0] = 99
	snapshot.Policy.Selector.Include.KubernetesLabels["app"] = "evil"
	snapshot.Signature = "tampered"
	all := store.All()
	all[0].Policy.Allow[0].Protocols[0] = "udp"
	key := store.PublicKey()
	key[0] ^= 0xff
	again := store.Get(sp.Policy.Binary)
	if again.Policy.Allow[0].Ports[0] != 443 || again.Policy.Allow[0].Protocols[0] != "tcp" || again.Policy.WorkloadScope.Tenant != "tenant-a" || again.Policy.Selector.Include.CgroupIDs[0] != 77 || again.Policy.Selector.Include.KubernetesLabels["app"] != "web" || again.Signature != sp.Signature {
		t.Fatalf("caller mutated cached signed policy: %+v", again)
	}
	compiled, err := store.CompileStoredDefaultDeny(sp.Policy.Binary, scope)
	if err != nil || len(compiled.Allowed) != 1 || compiled.Allowed[0].Port != 443 {
		t.Fatalf("stored signed policy failed verified compilation: %+v err=%v", compiled, err)
	}
}
