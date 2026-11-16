//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func TestIdentityAPIRequiresIntentKeyAndLocalFloor(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app"}
	r, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(t.TempDir(), "identity.json"), NodeID: "node", BootID: boot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: scope, BootID: boot, CgroupIDs: []uint64{99}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatal(err)
	}
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.PID = 424242
	e.CGroupID = 99
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: boot, StartBootNS: 10, EventBootNS: uint64(ts.Sec)*1e9 + uint64(ts.Nsec)}
	r.ObserveAndEnrich(&e)
	path := filepath.Join(t.TempDir(), "api.sock")
	server := localapi.NewServer(path)
	audits := make(chan model.Alert, 2)
	registerWorkloadIdentityAPI(server, r, func(a model.Alert) { audits <- a })
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := localapi.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	now := time.Now().UTC()
	manifest := workloadidentity.Manifest{NodeID: "node", BootID: boot, Scope: scope, Generation: 1, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: "web", Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{{PID: 424242, StartBootNS: 10, CgroupID: 99}}}
	var entry workloadidentity.Entry
	if client.Call("identity.apply", workloadidentity.SignedManifest{Manifest: manifest, Signer: "deployer"}, &entry) == nil {
		t.Fatal("unsigned intent accepted")
	}
	_, wrongKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := workloadidentity.Sign(manifest, "deployer", wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	if client.Call("identity.apply", wrong, &entry) == nil {
		t.Fatal("untrusted key accepted")
	}
	valid, err := workloadidentity.Sign(manifest, "deployer", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Call("identity.apply", valid, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Signed.Manifest.Generation != 1 || len(audits) != 1 {
		t.Fatal("applied intent/audit missing")
	}
	var status workloadidentity.Status
	if err := client.Call("identity.workloads", nil, &status); err != nil {
		t.Fatal(err)
	}
	if status.Revision != 1 || len(status.Entries) != 1 || len(status.Observed) != 1 {
		t.Fatal("identity state/observations missing")
	}
}
