package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/xhelix/xhelix/pkg/baseline"
)

func TestLoadWorkflowCatalogRequiresRootOwnedNoFollowFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership check requires root")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := &baseline.Subject{AuthenticatedIntent: true, Organization: "org", Tenant: "tenant", Application: "app", Version: "release", Generation: 1, Role: "worker", IdentitySource: "signed_intent", Fidelity: "adapter_reported", AttributionConfidence: "reported_context", Module: "module", Workflow: "job"}
	window := &baseline.Window{Binary: "runtime-adapter:app", Subject: subject}
	catalog, err := baseline.SignWorkflowCatalog(baseline.SignedWorkflowCatalog{Target: "machine:test", Revision: 1, Signer: "catalog", Entries: []baseline.WorkflowCatalogEntry{{ProfileID: baseline.ProfileKey(window), Binary: window.Binary, Subject: subject}}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "workflow-catalog.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"catalog": pub}
	if _, err := loadWorkflowCatalog(path, keys, "machine:test"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkflowCatalog(path, keys, "machine:test"); err == nil {
		t.Fatal("group-writable catalog accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWorkflowCatalog(link, keys, "machine:test"); err == nil {
		t.Fatal("symlink catalog accepted")
	}
}
