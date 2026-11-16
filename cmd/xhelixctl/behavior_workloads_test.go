//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func TestWorkloadCLISignsOfflineAndAppliesBoundIntent(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "deployer.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	scope := workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "app"}
	r, err := workloadidentity.Open(workloadidentity.Config{Path: filepath.Join(dir, "identity.json"), NodeID: "node", BootID: boot, Policy: workloadidentity.Policy{Version: 1, Signers: map[string]workloadidentity.TrustGrant{"deployer": {PublicKey: pub, Floors: []workloadidentity.Floor{{Scope: scope, BootID: boot, CgroupIDs: []uint64{99}}}}}}})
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
	now := time.Now().UTC()
	m := workloadidentity.Manifest{NodeID: "node", BootID: boot, Scope: scope, Generation: 1, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Role: "web", Action: "bind", Sequence: 1, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Hour), Processes: []workloadidentity.ProcessRef{{PID: 424242, StartBootNS: 10, CgroupID: 99}}}
	input := filepath.Join(dir, "manifest.json")
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, raw, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) []byte {
		t.Helper()
		cmd := newBehaviorCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("CLI failed: %v %s", err, &out)
		}
		return out.Bytes()
	}
	signedBytes := run("workload", "sign", "--input", input, "--key", keyPath, "--signer", "deployer")
	if bytes.Contains(signedBytes, []byte(base64.StdEncoding.EncodeToString(key))) {
		t.Fatal("private key leaked in signed output")
	}
	file := filepath.Join(dir, "signed.json")
	if err := os.WriteFile(file, signedBytes, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "api.sock")
	server := localapi.NewServer(path)
	server.RegisterHandler("identity.apply", func(_ context.Context, raw json.RawMessage) (any, error) {
		var s workloadidentity.SignedManifest
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		return r.Apply(s)
	})
	server.RegisterHandler("identity.workloads", func(context.Context, json.RawMessage) (any, error) { return r.Status(), nil })
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	var entry workloadidentity.Entry
	if err := json.Unmarshal(run("workload", "apply", "--manifest", file, "--sock", path), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Signed.Manifest.Scope != scope {
		t.Fatal("CLI changed workload scope")
	}
	var status workloadidentity.Status
	if err := json.Unmarshal(run("workload", "list", "--sock", path), &status); err != nil {
		t.Fatal(err)
	}
	if status.Revision != 1 || len(status.Entries) != 1 {
		t.Fatal("applied intent missing from readback")
	}
}
