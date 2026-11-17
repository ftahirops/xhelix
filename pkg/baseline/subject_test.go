package baseline

import (
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func TestAuthenticatedGenerationNamespaceCannotBeClaimedByRawTags(t *testing.T) {
	e := model.Event{Image: "nginx", Tags: map[string]string{"app_id": "app", "tenant_id": "tenant", "deployment_digest": "digest", "app_identity_source": "signed_manifest", "workload_generation": "7", "organization_id": "org", "service_role": "web", "workload_identity_verified": "true"}}
	raw := SubjectFromEvent(e)
	if raw.AuthenticatedIntent || raw.Generation != 0 {
		t.Fatal("raw label claimed authenticated generation")
	}
	e.Workload = &model.WorkloadContext{Authenticated: true, Organization: "org", Application: "app", Tenant: "tenant", Generation: 7, Role: "web"}
	verified := SubjectFromEvent(e)
	if !verified.AuthenticatedIntent || verified.Generation != 7 || verified.Organization != "org" {
		t.Fatal("authenticated context not retained")
	}
	if ProfileKey(&Window{Binary: "nginx", Subject: raw}) == ProfileKey(&Window{Binary: "nginx", Subject: verified}) {
		t.Fatal("raw labels impersonate authenticated profile")
	}
	other := *verified
	other.Generation++
	if ProfileKey(&Window{Binary: "nginx", Subject: &other}) == ProfileKey(&Window{Binary: "nginx", Subject: verified}) {
		t.Fatal("new generation inherited old profile")
	}
}

func TestNativeReplicaSubjectsShareApplicationScopeButKeepProofDistinct(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	makeEvent := func(pid uint32, cgroup uint64, binding string) model.Event {
		e := model.Event{Image: "worker", PID: pid, UID: 10001, CGroupID: cgroup, Time: time.Now().UTC(), Tags: map[string]string{}}
		e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: 10, EventBootNS: 20}
		digest := strings.Repeat("a", 64)
		e.Workload = &model.WorkloadContext{
			Authenticated: true, Organization: "org", Tenant: "tenant", Application: "shop",
			DeploymentDigest: "sha256:" + digest, Generation: 4, Role: "worker", BindingRole: "worker", Signer: "binding-authority",
			NativeReplica: &model.NativeReplicaIdentity{
				Version: 2, NodeID: "node", BootID: boot, Organization: "org", Tenant: "tenant", Application: "shop", Role: "worker",
				DeploymentDigest: "sha256:" + digest, Generation: 4, RoleEpoch: 2, BindingID: binding,
				GenerationApprovalDigest: strings.Repeat("b", 64), LifetimeAdmissionDigest: strings.Repeat("c", 64),
				LeaseDigest: strings.Repeat("d", 64), MigrationDigest: strings.Repeat("e", 64), RoleLeaseDigest: strings.Repeat("f", 64),
				LedgerInstance: strings.Repeat("1", 64), LedgerRevision: 9, RegistryRevision: 7,
				PID: pid, UID: 10001, CGroupID: cgroup, ProcessStartBootNS: 10, EventBootNS: 20, ValidatedAtBootNS: 30,
			},
		}
		return e
	}
	a := makeEvent(101, 501, strings.Repeat("2", 64))
	b := makeEvent(102, 502, strings.Repeat("3", 64))
	sa, sb := SubjectFromEvent(a), SubjectFromEvent(b)
	if !AuthenticatedSubject(sa) || !AuthenticatedSubject(sb) || sa.IdentitySource != "native_replica_lifetime" {
		t.Fatalf("native replica process scope not accepted: A=%+v B=%+v", sa, sb)
	}
	if ProfileKey(&Window{Binary: a.Image, Subject: sa}) != ProfileKey(&Window{Binary: b.Image, Subject: sb}) {
		t.Fatal("sibling lifetimes of the same workload were split by process binding identity")
	}
	if a.Workload.NativeReplica.BindingID == b.Workload.NativeReplica.BindingID {
		t.Fatal("test did not retain independent lifetime proofs")
	}
}

func TestApplicationSubjectsDoNotShareExecutableProfiles(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	a := NewAggregator(Config{})
	for _, app := range []string{"site-a", "site-b"} {
		e := model.Event{Image: "/usr/bin/php", Comm: "php", Sensor: "ebpf.net", Time: now, Tags: map[string]string{"app_id": app, "deployment_digest": "release-1", "phase": "request", "dst_ip": "203.0.113.1", "dst_port": "443", "protocol": "tcp"}}
		if app == "site-b" {
			e.Tags["dst_ip"] = "203.0.113.2"
		}
		a.Observe(e)
	}
	windows := a.FlushAll()
	if len(windows) != 2 || ProfileKey(windows[0]) == ProfileKey(windows[1]) {
		t.Fatal("applications sharing PHP were merged")
	}
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1})
	for _, w := range windows {
		s.Score(w, now)
	}
	for _, w := range windows {
		next := *w
		next.Hour = now.Add(2 * time.Hour)
		s.Score(&next, next.Hour)
	}
	if err := s.SealApproved("operator", "reviewed apps"); err != nil {
		t.Fatal(err)
	}
	copy := *windows[0]
	copy.Hour = now.Add(3 * time.Hour)
	copy.Peers = windows[1].Peers
	if s.Score(&copy, copy.Hour) == nil {
		t.Fatal("another application's peer was accepted")
	}
	copy = *windows[0]
	subject := *copy.Subject
	subject.Version = "release-2"
	copy.Subject = &subject
	if s.Score(&copy, copy.Hour) == nil {
		t.Fatal("new release inherited old permissions")
	}
	restarted := NewScorer(s.cfg)
	if _, err := restarted.LoadBaseline(now.AddDate(0, 1, 0)); err != nil {
		t.Fatal(err)
	}
	if len(restarted.Review().Binaries) != 2 {
		t.Fatal("subject metadata lost after restart")
	}
}

func TestLocalPeerPrecisionRetainsSamePrefixAndLocalDatabase(t *testing.T) {
	now := time.Now().UTC()
	a := NewAggregator(Config{})
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "127.0.0.1", "::1"} {
		a.Observe(model.Event{Image: "nginx", Time: now, Tags: map[string]string{"dst_ip": ip, "dst_port": "5432", "protocol": "tcp"}})
	}
	windows := a.FlushAll()
	if len(windows) != 1 || len(windows[0].Peers) != 4 {
		t.Fatal("local peer identity collapsed")
	}
	if len(windows[0].Endpoints) != 1 {
		t.Fatal("fleet cohort representation changed")
	}
}

func TestParentAttributionDoesNotGuessAppOwnership(t *testing.T) {
	now := time.Now().UTC()
	a := NewAggregator(Config{})
	a.Observe(model.Event{Image: "/bin/sh", Comm: "sh", Time: now, Tags: map[string]string{"app_id": "child-app", "parent_comm": "php", "parent_app_id": "other-app"}})
	if windows := a.FlushAll(); len(windows) != 1 {
		t.Fatal("invented parent app relationship")
	}
}

func TestUnscopedIdentityCannotImpersonateSubjectNamespace(t *testing.T) {
	scoped := &Window{Binary: "php", Subject: &Subject{Application: "site-a"}}
	key := ProfileKey(scoped)
	if ProfileKey(&Window{Binary: key}) == key {
		t.Fatal("unscoped binary impersonated application profile")
	}
	escaped := ProfileKey(&Window{Binary: key})
	if ProfileKey(&Window{Binary: escaped}) == escaped {
		t.Fatal("escaped namespace collided")
	}
}

func TestExplicitRolePartitionDoesNotInheritLegacyProfile(t *testing.T) {
	e := model.Event{Image: "php", Tags: map[string]string{"app_id": "app", "tenant_id": "tenant", "deployment_digest": "release"}, Workload: &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "app", Generation: 1, Role: "web"}}
	old := SubjectFromEvent(e)
	e.Workload.BindingRole = "web"
	explicit := SubjectFromEvent(e)
	if explicit.BindingRole != "web" || old.BindingRole != "" {
		t.Fatal("binding role attribution lost")
	}
	if ProfileKey(&Window{Binary: "php", Subject: old}) == ProfileKey(&Window{Binary: "php", Subject: explicit}) {
		t.Fatal("explicit role inherited legacy expectations/permissions")
	}
	e.Workload = nil
	e.Tags["workload_binding_role"] = "web"
	if SubjectFromEvent(e).BindingRole != "" {
		t.Fatal("raw tag asserted role partition")
	}
}
