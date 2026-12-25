//go:build xhelix_vm

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xhelix/xhelix/pkg/cagearm"
	"github.com/xhelix/xhelix/pkg/cagepolicy"
)

// TEST-ONLY (build tag xhelix_vm, never built by `make build`/`make deb`):
// the stand-in policy source for disposable-VM end-to-end tests. Producing a
// genuinely ACTIVE policy needs a signed activation and a 7-day attested
// shadow soak, which a VM run cannot wait for. This source reads a hand-sealed
// policy per workload from vmPolicyDir. Everything downstream of the source
// (cagearm, the kernel guard, the start gate, boot re-arm) is the production
// code path; nothing in the real gate is relaxed.
const vmPolicyDir = "/var/lib/xhelix/vm-policies"

type vmPolicySource struct{ dir string }

func (s vmPolicySource) ActivePolicy(key, _ string) (cagepolicy.Policy, error) {
	name := strings.TrimPrefix(key, "workload:")
	if name == key || name == "" || strings.ContainsAny(name, "/.") {
		return cagepolicy.Policy{}, fmt.Errorf("vm policy source: bad key %q", key)
	}
	p, err := cagepolicy.LoadPolicy(filepath.Join(s.dir, name+".json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cagepolicy.Policy{}, fmt.Errorf("vm policy source: no policy for %s", key)
		}
		return cagepolicy.Policy{}, err
	}
	return p, nil
}

// XHELIX_VM_REAL_POLICY=1 (xhelix_vm build only) takes the policies from the
// REAL signed-activation store instead of the stand-in, so the VM can prove
// the production chain (the accelerated clock, vclock_vm.go, drives its soak).
func cagePolicySource() cagearm.PolicySource {
	if os.Getenv("XHELIX_VM_REAL_POLICY") == "1" {
		return storePolicySource{get: cagePolicyStore.Load}
	}
	return vmPolicySource{dir: vmPolicyDir}
}
