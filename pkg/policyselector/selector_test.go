package policyselector

import (
	"github.com/xhelix/xhelix/pkg/model"
	"testing"
)

func TestMatchRequiresAuthenticatedIdentityAndHonorsExcludes(t *testing.T) {
	s := Selector{Include: Scope{CgroupIDs: []uint64{42}, Applications: []string{"payments"}}, Exclude: Scope{PIDs: []uint32{9}}}
	e := model.Event{PID: 3, CGroupID: 42, Workload: &model.WorkloadContext{Application: "payments"}}
	if ok, reason := s.Match(e); ok || reason != "identity_missing_or_mismatch" {
		t.Fatalf("unauthenticated workload matched: %v %s", ok, reason)
	}
	e.Workload.Authenticated = true
	if ok, reason := s.Match(e); !ok || reason != "matched" {
		t.Fatalf("valid workload did not match: %v %s", ok, reason)
	}
	e.PID = 9
	if ok, reason := s.Match(e); ok || reason != "excluded" {
		t.Fatalf("exclude did not win: %v %s", ok, reason)
	}
}

func TestNamespaceRequiresObservedKernelIdentity(t *testing.T) {
	s := Selector{Include: Scope{NamespaceIDs: []uint64{7}}}
	e := model.Event{}
	if ok, _ := s.Match(e); ok {
		t.Fatal("missing namespace matched")
	}
	e.KernelIdentity = &model.KernelIdentity{PIDNamespaceID: 7}
	if ok, _ := s.Match(e); ok {
		t.Fatal("untrusted namespace matched")
	}
	e.KernelIdentity.Observed = true
	if ok, _ := s.Match(e); !ok {
		t.Fatal("observed namespace did not match")
	}
}

func TestValidateRejectsEmptyAndUnknownIdentitySelectors(t *testing.T) {
	for _, selector := range []Selector{
		{},
		{Include: Scope{CgroupIDs: []uint64{0}}},
		{Include: Scope{NamespaceIDs: []uint64{0}}},
		{Include: Scope{ExecutableSHA256s: []string{"short"}}},
	} {
		if err := selector.Validate(); err == nil {
			t.Fatalf("unsafe or broad selector accepted: %+v", selector)
		}
	}
}

func TestExecutableAndContainerIdentitySelectors(t *testing.T) {
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	s := Selector{Include: Scope{
		Executables:       []string{"/usr/bin/worker", "/opt/worker"},
		ExecutableSHA256s: []string{digest},
		Containers:        []string{"container-a"},
	}}
	e := model.Event{Image: "/opt/worker", Container: "container-a", Tags: map[string]string{"exe_sha256": digest}}
	if ok, reason := s.Match(e); !ok || reason != "matched" {
		t.Fatalf("matching executable identity rejected: %v %s", ok, reason)
	}
	e.Tags["exe_sha256"] = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if ok, _ := s.Match(e); ok {
		t.Fatal("different executable hash matched")
	}
	e.Tags["exe_sha256"] = digest
	e.Container = "container-b"
	if ok, _ := s.Match(e); ok {
		t.Fatal("different container matched")
	}
	e.Container = "container-a"
	e.Image = "/usr/bin/other"
	if ok, _ := s.Match(e); ok {
		t.Fatal("different executable path matched")
	}
}

type testKubernetesProvider struct {
	identity KubernetesIdentity
	ok       bool
}

func (p testKubernetesProvider) ResolveKubernetes(model.Event) (KubernetesIdentity, bool) {
	return p.identity, p.ok
}

func TestKubernetesIdentityRequiresTrustedProvider(t *testing.T) {
	s := Selector{Include: Scope{KubernetesNamespace: "payments", KubernetesLabels: map[string]string{"app": "api"}}}
	if ok, reason := s.Match(model.Event{}); ok || reason != "unsupported_identity" {
		t.Fatalf("missing provider did not report unsupported identity: %v %s", ok, reason)
	}
	p := testKubernetesProvider{ok: true, identity: KubernetesIdentity{Namespace: "payments", Labels: map[string]string{"app": "api"}}}
	if ok, reason := s.MatchWithProvider(model.Event{}, p); !ok || reason != "matched" {
		t.Fatalf("trusted provider did not match: %v %s", ok, reason)
	}
}
