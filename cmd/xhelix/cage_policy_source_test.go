//go:build !xhelix_vm

package main

import "testing"

// A release build must take its cage policies ONLY from the real policy store
// (signed activation + attested shadow soak). The VM stand-in source exists
// solely behind the xhelix_vm build tag.
func TestReleaseBuildUsesTheRealPolicyStore(t *testing.T) {
	if _, ok := cagePolicySource().(storePolicySource); !ok {
		t.Fatalf("cagePolicySource() = %T in a non-xhelix_vm build, want storePolicySource", cagePolicySource())
	}
}
