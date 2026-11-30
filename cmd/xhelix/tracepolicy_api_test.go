package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/tracepolicy"
)

func TestTracePolicyLocalAPIUsesPersistentTruthfulLifecycle(t *testing.T) {
	packs, err := tracepolicy.BuiltinPacks()
	if err != nil {
		t.Fatal(err)
	}
	store, err := tracepolicy.OpenStore(filepath.Join(t.TempDir(), "policies.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "xhelix.sock")
	server := localapi.NewServer(socket, localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	registerTracePolicyAPI(server, store, "")
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	client, err := localapi.Dial(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var status tracepolicy.RuntimeStatus
	if err := client.Call("trace.policy.install", packs[0], &status); err != nil {
		t.Fatal(err)
	}
	if status.Loaded != 1 || !status.Policies[0].Validated {
		t.Fatalf("install response missing validated policy: %+v", status)
	}
	if err := client.Call("trace.policy.enable", map[string]string{"name": packs[0].Name}, &status); err != nil {
		t.Fatal(err)
	}
	if status.Policies[0].EffectiveState != "unattached" || status.Policies[0].Enforcing || status.Policies[0].Attached {
		t.Fatalf("API claimed a backend that is not attached: %+v", status.Policies[0])
	}
	if err := client.Call("trace.policy.mode", map[string]string{"name": packs[0].Name, "mode": "enforce"}, &status); err == nil {
		t.Fatal("API allowed unsigned enforce mode")
	}
	var policies []tracepolicy.StoredPolicy
	if err := client.Call("trace.policy.list", nil, &policies); err != nil || len(policies) != 1 {
		t.Fatalf("list API returned %d policies, err=%v", len(policies), err)
	}
	if err := client.Call("trace.policy.disable", map[string]string{"name": packs[0].Name}, &status); err != nil {
		t.Fatal(err)
	}
	if status.Policies[0].EffectiveState != "disabled" {
		t.Fatalf("disable did not update desired state: %+v", status.Policies[0])
	}
	if err := client.Call("trace.policy.delete", map[string]string{"name": packs[0].Name}, &status); err != nil || status.Loaded != 0 {
		t.Fatalf("delete response status=%+v err=%v", status, err)
	}
	if err := client.Call("trace.policy.install_builtin", map[string]string{"name": packs[0].Name}, &status); err != nil || status.Loaded != 1 {
		t.Fatalf("built-in install response status=%+v err=%v", status, err)
	}
	if err := client.Call("trace.policy.install_builtin", map[string]string{"name": "arbitrary"}, &status); err == nil {
		t.Fatal("unknown built-in pack was accepted")
	}
}

func TestTracePolicyUnavailableAPIExplainsStoreFailure(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "xhelix.sock")
	server := localapi.NewServer(socket, localapi.OptionAllowUIDs(uint32(os.Geteuid())))
	registerTracePolicyAPI(server, nil, "corrupt policy file")
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	client, err := localapi.Dial(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var status tracepolicy.RuntimeStatus
	if err := client.Call("trace.policy.status", nil, &status); err != nil || status.LastError != "corrupt policy file" {
		t.Fatalf("unavailable store status=%+v err=%v", status, err)
	}
	if err := client.Call("trace.policy.install", tracepolicy.Pack{}, &status); err == nil {
		t.Fatal("install succeeded while policy store was unavailable")
	}
}
