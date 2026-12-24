//go:build !xhelix_vm

package main

import "github.com/xhelix/xhelix/pkg/cagearm"

// cagePolicySource is where the daemon gets the ACTIVE policy of a workload:
// always the real policy store (signed activation + attested 7-day shadow
// soak). The only other implementation is cage_policy_source_vm.go, which is
// compiled solely with the xhelix_vm build tag and is never part of a release.
func cagePolicySource() cagearm.PolicySource {
	return storePolicySource{get: cagePolicyStore.Load}
}
