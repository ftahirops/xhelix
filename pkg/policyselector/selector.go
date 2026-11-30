// Package policyselector implements bounded exact-match workload selectors.
// Missing identity never satisfies a selector that asks for that identity.
package policyselector

import (
	"errors"
	"fmt"

	"github.com/xhelix/xhelix/pkg/model"
)

const maxValues = 128

type Scope struct {
	PIDs                []uint32          `json:"pids,omitempty" yaml:"pids,omitempty"`
	CgroupIDs           []uint64          `json:"cgroup_ids,omitempty" yaml:"cgroup_ids,omitempty"`
	NamespaceIDs        []uint64          `json:"pid_namespace_ids,omitempty" yaml:"pid_namespace_ids,omitempty"`
	Executables         []string          `json:"executables,omitempty" yaml:"executables,omitempty"`
	ExecutableSHA256s   []string          `json:"executable_sha256s,omitempty" yaml:"executable_sha256s,omitempty"`
	Containers          []string          `json:"containers,omitempty" yaml:"containers,omitempty"`
	Organizations       []string          `json:"organizations,omitempty" yaml:"organizations,omitempty"`
	Tenants             []string          `json:"tenants,omitempty" yaml:"tenants,omitempty"`
	Applications        []string          `json:"applications,omitempty" yaml:"applications,omitempty"`
	Roles               []string          `json:"roles,omitempty" yaml:"roles,omitempty"`
	KubernetesNamespace string            `json:"kubernetes_namespace,omitempty" yaml:"kubernetes_namespace,omitempty"`
	KubernetesPod       string            `json:"kubernetes_pod,omitempty" yaml:"kubernetes_pod,omitempty"`
	KubernetesLabels    map[string]string `json:"kubernetes_labels,omitempty" yaml:"kubernetes_labels,omitempty"`
}

type KubernetesIdentity struct {
	Namespace, Pod string
	Labels         map[string]string
}

// KubernetesIdentityProvider is an optional trusted runtime adapter. Selectors
// requiring Kubernetes fields never fall back to event tags if no provider exists.
type KubernetesIdentityProvider interface {
	ResolveKubernetes(model.Event) (KubernetesIdentity, bool)
}

type Selector struct {
	Include Scope `json:"include" yaml:"include"`
	Exclude Scope `json:"exclude,omitempty" yaml:"exclude,omitempty"`
}

func (s Selector) Validate() error {
	if emptyScope(s.Include) {
		return errors.New("selector include scope must contain at least one identity constraint")
	}
	for _, pid := range append(append([]uint32(nil), s.Include.PIDs...), s.Exclude.PIDs...) {
		if pid == 0 {
			return errors.New("selector PID must be nonzero")
		}
	}
	for _, id := range append(append([]uint64(nil), s.Include.CgroupIDs...), s.Exclude.CgroupIDs...) {
		if id == 0 {
			return errors.New("selector cgroup ID must be nonzero")
		}
	}
	for _, id := range append(append([]uint64(nil), s.Include.NamespaceIDs...), s.Exclude.NamespaceIDs...) {
		if id == 0 {
			return errors.New("selector namespace ID must be nonzero")
		}
	}
	for name, values := range map[string]int{"pids": len(s.Include.PIDs) + len(s.Exclude.PIDs), "cgroups": len(s.Include.CgroupIDs) + len(s.Exclude.CgroupIDs), "namespaces": len(s.Include.NamespaceIDs) + len(s.Exclude.NamespaceIDs), "executables": len(s.Include.Executables) + len(s.Exclude.Executables), "executable_sha256": len(s.Include.ExecutableSHA256s) + len(s.Exclude.ExecutableSHA256s), "containers": len(s.Include.Containers) + len(s.Exclude.Containers), "organizations": len(s.Include.Organizations) + len(s.Exclude.Organizations), "tenants": len(s.Include.Tenants) + len(s.Exclude.Tenants), "applications": len(s.Include.Applications) + len(s.Exclude.Applications), "roles": len(s.Include.Roles) + len(s.Exclude.Roles), "kubernetes_labels": len(s.Include.KubernetesLabels) + len(s.Exclude.KubernetesLabels)} {
		if values > maxValues {
			return fmt.Errorf("selector %s exceeds %d values", name, maxValues)
		}
	}
	for _, values := range [][]string{s.Include.Executables, s.Exclude.Executables, s.Include.ExecutableSHA256s, s.Exclude.ExecutableSHA256s, s.Include.Containers, s.Exclude.Containers, s.Include.Organizations, s.Exclude.Organizations, s.Include.Tenants, s.Exclude.Tenants, s.Include.Applications, s.Exclude.Applications, s.Include.Roles, s.Exclude.Roles} {
		for _, value := range values {
			if value == "" || len(value) > 256 {
				return errors.New("selector values must be nonempty and at most 256 bytes")
			}
		}
	}
	for _, value := range []string{s.Include.KubernetesNamespace, s.Include.KubernetesPod, s.Exclude.KubernetesNamespace, s.Exclude.KubernetesPod} {
		if value != "" && len(value) > 256 {
			return errors.New("Kubernetes selector values must be at most 256 bytes")
		}
	}
	for _, values := range [][]string{s.Include.ExecutableSHA256s, s.Exclude.ExecutableSHA256s} {
		for _, value := range values {
			if len(value) != 64 {
				return errors.New("executable SHA-256 selectors must be 64 lowercase hexadecimal characters")
			}
			for _, c := range value {
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
					return errors.New("executable SHA-256 selectors must be 64 lowercase hexadecimal characters")
				}
			}
		}
	}
	for _, scope := range []Scope{s.Include, s.Exclude} {
		for key, value := range scope.KubernetesLabels {
			if key == "" || len(key) > 253 || value == "" || len(value) > 256 {
				return errors.New("invalid bounded Kubernetes label selector")
			}
		}
	}
	return nil
}

// Clone returns a detached copy suitable for signed-policy cache boundaries.
func (s *Selector) Clone() *Selector {
	if s == nil {
		return nil
	}
	out := *s
	cloneScope := func(in Scope) Scope {
		in.PIDs = append([]uint32(nil), in.PIDs...)
		in.CgroupIDs = append([]uint64(nil), in.CgroupIDs...)
		in.NamespaceIDs = append([]uint64(nil), in.NamespaceIDs...)
		in.Executables = append([]string(nil), in.Executables...)
		in.ExecutableSHA256s = append([]string(nil), in.ExecutableSHA256s...)
		in.Containers = append([]string(nil), in.Containers...)
		in.Organizations = append([]string(nil), in.Organizations...)
		in.Tenants = append([]string(nil), in.Tenants...)
		in.Applications = append([]string(nil), in.Applications...)
		in.Roles = append([]string(nil), in.Roles...)
		if in.KubernetesLabels != nil {
			labels := make(map[string]string, len(in.KubernetesLabels))
			for k, v := range in.KubernetesLabels {
				labels[k] = v
			}
			in.KubernetesLabels = labels
		}
		return in
	}
	out.Include = cloneScope(s.Include)
	out.Exclude = cloneScope(s.Exclude)
	return &out
}

// Match applies AND across populated fields, OR within a field. Exclusion wins.
func (s Selector) Match(e model.Event) (bool, string) {
	return s.MatchWithProvider(e, nil)
}

func (s Selector) MatchWithProvider(e model.Event, provider KubernetesIdentityProvider) (bool, string) {
	if err := s.Validate(); err != nil {
		return false, "invalid_selector"
	}
	needsKube := needsKubernetes(s.Include) || needsKubernetes(s.Exclude)
	var kube *KubernetesIdentity
	if needsKube {
		if provider == nil {
			return false, "unsupported_identity"
		}
		identity, ok := provider.ResolveKubernetes(e)
		if !ok {
			return false, "identity_missing_or_mismatch"
		}
		kube = &identity
	}
	if !emptyScope(s.Exclude) && scopeMatches(s.Exclude, e, kube) {
		return false, "excluded"
	}
	if !scopeMatches(s.Include, e, kube) {
		return false, "identity_missing_or_mismatch"
	}
	return true, "matched"
}

func needsKubernetes(s Scope) bool {
	return s.KubernetesNamespace != "" || s.KubernetesPod != "" || len(s.KubernetesLabels) > 0
}

func emptyScope(s Scope) bool {
	return len(s.PIDs)+len(s.CgroupIDs)+len(s.NamespaceIDs)+len(s.Executables)+len(s.ExecutableSHA256s)+len(s.Containers)+len(s.Organizations)+len(s.Tenants)+len(s.Applications)+len(s.Roles)+len(s.KubernetesLabels)+boolInt(s.KubernetesNamespace != "")+boolInt(s.KubernetesPod != "") == 0
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func scopeMatches(s Scope, e model.Event, kube *KubernetesIdentity) bool {
	if len(s.PIDs) > 0 && !contains(s.PIDs, e.PID) {
		return false
	}
	if len(s.CgroupIDs) > 0 && !contains(s.CgroupIDs, e.CGroupID) {
		return false
	}
	if len(s.NamespaceIDs) > 0 {
		if e.KernelIdentity == nil || !e.KernelIdentity.Observed || !contains(s.NamespaceIDs, e.KernelIdentity.PIDNamespaceID) {
			return false
		}
	}
	if len(s.Executables) > 0 && !contains(s.Executables, e.Image) {
		return false
	}
	if len(s.ExecutableSHA256s) > 0 && (e.Tags == nil || !contains(s.ExecutableSHA256s, e.Tags["exe_sha256"])) {
		return false
	}
	if len(s.Containers) > 0 && !contains(s.Containers, e.Container) {
		return false
	}
	if needsKubernetes(s) {
		if kube == nil {
			return false
		}
		if s.KubernetesNamespace != "" && s.KubernetesNamespace != kube.Namespace {
			return false
		}
		if s.KubernetesPod != "" && s.KubernetesPod != kube.Pod {
			return false
		}
		for key, value := range s.KubernetesLabels {
			if kube.Labels[key] != value {
				return false
			}
		}
	}
	if len(s.Organizations)+len(s.Tenants)+len(s.Applications)+len(s.Roles) > 0 {
		w := e.Workload
		if w == nil || !w.Authenticated {
			return false
		}
		if len(s.Organizations) > 0 && !contains(s.Organizations, w.Organization) {
			return false
		}
		if len(s.Tenants) > 0 && !contains(s.Tenants, w.Tenant) {
			return false
		}
		if len(s.Applications) > 0 && !contains(s.Applications, w.Application) {
			return false
		}
		if len(s.Roles) > 0 && !contains(s.Roles, w.Role) {
			return false
		}
	}
	return true
}

func contains[T comparable](values []T, value T) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
