//go:build linux

package secretrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
	"golang.org/x/sys/unix"
)

func bootstrapFixture(t *testing.T) (string, bootstrapDocument) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	node, boot := "node", "01234567-89ab-cdef-0123-456789abcdef"
	var d bootstrapDocument
	d.Version = 1
	d.NodeID = node
	d.BootID = boot
	d.Controller = "guardian"
	d.Instance = strings.Repeat("d", 32)
	d.HostNamespaces.PID = 1
	d.HostNamespaces.Cgroup = 2
	d.HostNamespaces.User = 3
	d.HostNamespaces.Mount = 4
	d.TaskProbe.ObjectPath = filepath.Join(dir, "task.o")
	object := []byte("test-only object, no kernel load")
	if err := os.WriteFile(d.TaskProbe.ObjectPath, object, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(object)
	d.TaskProbe.ObjectSHA256 = hex.EncodeToString(digest[:])
	d.MasterKeyPath = filepath.Join(dir, "master.key")
	if err := os.WriteFile(d.MasterKeyPath, bytes.Repeat([]byte{7}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	d.SealerKeyID = "native-key"
	d.Socket.Path = filepath.Join(dir, "release.sock")
	d.Socket.TimeoutMS = 500
	d.Socket.MaxConnections = 8
	d.Socket.PerUID = 2
	d.AuthorityPolicyPath = write("authority.json", nativecontrol.Config{Directory: filepath.Join(dir, "state"), Target: node, BootID: boot, OwnershipKeys: map[string]nativecontrol.OwnershipAuthority{"owner": {PublicKey: key(1).Public().(ed25519.PublicKey), Resources: []string{"db/reader"}, Controllers: []string{"guardian"}}}, RecoveryKeys: map[string]ed25519.PublicKey{"recovery": key(2).Public().(ed25519.PublicKey)}})
	sf := &credbroker.SealedFile{Meta: credbroker.Meta{Version: 2, Created: time.Now().UTC(), Purpose: "query", KeyID: d.SealerKeyID}, Ciphertext: bytes.Repeat([]byte{9}, 28)}
	hash, err := ObjectHash(sf)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{NodeID: node, BootID: boot, Scope: workloadidentity.Scope{Organization: "org", Tenant: "tenant", Application: "shop", Role: "reader"}, DeploymentDigest: "sha256:" + strings.Repeat("a", 64), Generation: 9007199254740993, ManifestHash: strings.Repeat("b", 64), UID: 10001, SecretID: "db/reader", Purpose: "query", ObjectHash: hash}
	d.GrantPolicyPath = write("grants.json", Policy{Version: 1, Authorities: map[string]Authority{"approver": {PublicKey: key(3).Public().(ed25519.PublicKey), Floors: []Binding{binding}}}})
	d.CatalogPath = write("catalog.json", bootstrapCatalog{Version: 1, Objects: map[string]*bootstrapObject{"db/reader": {Meta: sf.Meta, Ciphertext: sf.Ciphertext}}})
	now := time.Now().UTC()
	signed, err := SignConfinementPolicy(ConfinementPolicy{Binding: ConfinementBinding{NodeID: node, BootID: boot, Scope: binding.Scope, Generation: binding.Generation, DeploymentDigest: binding.DeploymentDigest, ManifestHash: binding.ManifestHash, UID: binding.UID}, Profile: "reader", ProfileDirectory: "reader.1", KernelSHA256: strings.Repeat("c", 64), Contract: AppArmorInheritanceContract, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}, "policy", key(4))
	if err != nil {
		t.Fatal(err)
	}
	d.ConfinementPolicyPath = write("confinement.json", AppArmorConfinementConfig{NodeID: node, BootID: boot, HostNamespaces: HostNamespaces{PID: 1, Cgroup: 2, User: 3, Mount: 4}, ReceiptDirectory: filepath.Join(dir, "receipts"), PolicyKeys: map[string]ed25519.PublicKey{"policy": key(4).Public().(ed25519.PublicKey)}, LauncherKeys: map[string]ed25519.PublicKey{"launcher": key(5).Public().(ed25519.PublicKey)}, Policies: []SignedConfinementPolicy{signed}})
	return write("bootstrap.json", d), d
}
func writeBootstrapTestJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func TestBootstrapPolicyProtectedSnapshot(t *testing.T) {
	path, d := bootstrapFixture(t)
	b, err := LoadBootstrapPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if b.NodeID != d.NodeID || b.TaskProbe.ObjectSHA256 != d.TaskProbe.ObjectSHA256 || b.Socket.Timeout != 500*time.Millisecond || b.Release.Policy.Authorities["approver"].Floors[0].Generation != 9007199254740993 || b.Catalog == nil {
		t.Fatalf("lost explicit bootstrap fields: %+v", b)
	}
	if _, err = LoadNativeBroker(b.MasterKeyPath, b.SealerKeyID); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(b.Authority.Directory); !os.IsNotExist(err) {
		t.Fatalf("loader initialized authority state: %v", err)
	}
	if _, err = os.Stat(b.Socket.Path); !os.IsNotExist(err) {
		t.Fatalf("loader created listener: %v", err)
	}
	if err = os.WriteFile(d.CatalogPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if len(b.Catalog.objects) != 1 {
		t.Fatal("catalog not snapshotted")
	}
}

func TestBootstrapPolicyV3PathsAreExplicitAndAllOrNone(t *testing.T) {
	for _, partial := range []bool{true, false} {
		path, d := bootstrapFixture(t)
		d.ReplicaStoreDirectory = filepath.Join(filepath.Dir(path), "replicas")
		if !partial {
			d.ReplicaTrustPolicyPath = filepath.Join(filepath.Dir(path), "trust.json")
			d.ReplicaOriginStoreDirectory = filepath.Join(filepath.Dir(path), "origins")
			d.ReplicaOriginPolicyPath = filepath.Join(filepath.Dir(path), "origin-policy.json")
			d.ReplicaResourcePolicyPath = filepath.Join(filepath.Dir(path), "resource-policy.json")
		}
		writeBootstrapTestJSON(t, path, d)
		if _, err := LoadBootstrapPolicy(path); err == nil {
			t.Fatalf("partial=%v V3 bootstrap paths unexpectedly accepted", partial)
		}
	}
}
func TestBootstrapPolicyRejectsMalformedAndUnboundAuthority(t *testing.T) {
	for _, which := range []string{"version", "namespace", "digest", "uidzero", "wrongboot", "catalog", "controller", "recovery", "confinement", "unknown", "case", "duplicate", "trailing", "depth", "fraction", "instance", "instancecase"} {
		t.Run(which, func(t *testing.T) {
			path, d := bootstrapFixture(t)
			switch which {
			case "instance":
				d.Instance = "controller-one"
				writeBootstrapTestJSON(t, path, d)
			case "instancecase":
				d.Instance = strings.Repeat("D", 32)
				writeBootstrapTestJSON(t, path, d)
			case "version":
				d.Version = 0
				writeBootstrapTestJSON(t, path, d)
			case "namespace":
				d.HostNamespaces.PID = 0
				writeBootstrapTestJSON(t, path, d)
			case "digest":
				d.TaskProbe.ObjectSHA256 = strings.Repeat("0", 64)
				writeBootstrapTestJSON(t, path, d)
			case "controller":
				d.Controller = "unapproved"
				writeBootstrapTestJSON(t, path, d)
			case "uidzero", "wrongboot":
				var p Policy
				raw, _ := os.ReadFile(d.GrantPolicyPath)
				if err := json.Unmarshal(raw, &p); err != nil {
					t.Fatal(err)
				}
				a := p.Authorities["approver"]
				if which == "uidzero" {
					a.Floors[0].UID = 0
				} else {
					a.Floors[0].BootID = "11234567-89ab-cdef-0123-456789abcdef"
				}
				p.Authorities["approver"] = a
				writeBootstrapTestJSON(t, d.GrantPolicyPath, p)
			case "catalog":
				var c bootstrapCatalog
				raw, _ := os.ReadFile(d.CatalogPath)
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatal(err)
				}
				c.Objects["db/reader"].Ciphertext[0]++
				writeBootstrapTestJSON(t, d.CatalogPath, c)
			case "recovery":
				var c nativecontrol.Config
				raw, _ := os.ReadFile(d.AuthorityPolicyPath)
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatal(err)
				}
				c.RecoveryKeys["recovery"] = c.OwnershipKeys["owner"].PublicKey
				writeBootstrapTestJSON(t, d.AuthorityPolicyPath, c)
			case "confinement":
				var c AppArmorConfinementConfig
				raw, _ := os.ReadFile(d.ConfinementPolicyPath)
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatal(err)
				}
				c.Policies[0].Policy.Profile = "other"
				writeBootstrapTestJSON(t, d.ConfinementPolicyPath, c)
			default:
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				switch which {
				case "unknown":
					raw = bytes.Replace(raw, []byte(`"node_id":`), []byte(`"untrusted":`), 1)
				case "case":
					raw = bytes.Replace(raw, []byte(`"node_id":`), []byte(`"Node_ID":`), 1)
				case "duplicate":
					raw = bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
				case "trailing":
					raw = append(raw, []byte(` {}`)...)
				case "depth":
					raw = []byte(strings.Repeat("[", 35) + "0" + strings.Repeat("]", 35))
				case "fraction":
					raw = bytes.Replace(raw, []byte(`"timeout_ms":500`), []byte(`"timeout_ms":500.0`), 1)
				}
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadBootstrapPolicy(path); err == nil {
				t.Fatal("unsafe policy accepted")
			}
		})
	}
}
func TestBootstrapArtifactCustodyAndKeyNoCreation(t *testing.T) {
	for _, kind := range []string{"symlink", "ancestor", "writable", "parent", "fifo", "hardlink", "oversize", "owner"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "policy")
			if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "symlink":
				target := path + ".target"
				if err := os.Rename(path, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "ancestor":
				link := dir + "-link"
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(link)
				path = filepath.Join(link, "policy")
			case "writable":
				if err := os.Chmod(path, 0660); err != nil {
					t.Fatal(err)
				}
			case "parent":
				if err := os.Chmod(dir, 0770); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+".link"); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				if err := os.WriteFile(path, make([]byte, 100), 0600); err != nil {
					t.Fatal(err)
				}
			case "owner":
				if os.Geteuid() != 0 {
					t.Skip("foreign owner test requires chown")
				}
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := readBootstrapArtifact(path, 32, false); err == nil {
				t.Fatal("unsafe custody accepted")
			}
		})
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.key")
	if _, err := LoadNativeBroker(missing, "native"); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("missing key created")
	}
	for _, test := range []struct {
		name string
		raw  []byte
		mode os.FileMode
	}{{"zero", make([]byte, 32), 0600}, {"short", []byte("short"), 0600}, {"public", bytes.Repeat([]byte{1}, 32), 0644}, {"long", bytes.Repeat([]byte{1}, 33), 0600}} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(dir, test.name)
			if err := os.WriteFile(path, test.raw, test.mode); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadNativeBroker(path, "native"); err == nil {
				t.Fatal("unsafe key accepted")
			}
		})
	}
}

func TestBootstrapJSONRejectsNestedAmbiguityAndNonBase64Keys(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"authorities":{"signer":{"public_key":"AA==","floors":[],"floors":[]}}}`,
		`{"version":1,"authorities":{"signer":{"Public_Key":"AA==","floors":[]}}}`,
		`{"version":1,"authorities":{"signer":{"public_key":[1,2,3],"floors":[]}}}`,
		`{"version":1,"authorities":{"signer":{"public_key":"AA==","floors":[{"unexpected":true}]}}}`,
	} {
		var p Policy
		if err := strictBootstrapJSON([]byte(raw), &p); err == nil {
			t.Fatal("ambiguous or unsupported nested schema accepted")
		}
	}
	var p Policy
	if err := strictBootstrapJSON([]byte{'{', '"', 0xff, '"', ':', '1', '}'}, &p); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}
