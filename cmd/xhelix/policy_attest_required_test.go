package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xhelix/xhelix/pkg/cagepolicy"
	"github.com/xhelix/xhelix/pkg/localapi"
)

// F16a: if the shadow service / attestation key cannot be built the policy
// store must NOT open (it used to open with GateAttest=nil, so stored gate
// reports were then accepted by shape alone).
func TestPolicyStoreRefusesToOpenWithoutAttestationKey(t *testing.T) {
	old := shadowSignerFn
	shadowSignerFn = func() (cagepolicy.KeySigner, error) { return cagepolicy.KeySigner{}, fmt.Errorf("no key") }
	defer func() { shadowSignerFn = old }()
	prev := cagePolicyStore.Load()
	cagePolicyStore.Store(nil)
	defer cagePolicyStore.Store(prev)

	rf := newReviewFixture(t, "worker.service", false)
	sock := filepath.Join(t.TempDir(), "p.sock")
	srv := localapi.NewServer(sock)
	registerPolicyAPI(srv, rf.ul, newUnitAPILimiter(2), "")
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown(context.Background())
	c, err := localapi.Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var r policyResponse
	err = c.Call("policy.active", map[string]any{}, &r)
	if err == nil || !strings.Contains(err.Error(), "fail closed") || !strings.Contains(err.Error(), "attestation key unavailable") {
		t.Fatalf("policy.active without an attestation key must fail closed naming the key: %v", err)
	}
	if cagePolicyStore.Load() != nil {
		t.Fatal("a policy store was opened without the gate attestation check")
	}
}
