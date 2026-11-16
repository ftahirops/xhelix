package secretrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xhelix/xhelix/pkg/credbroker"
	"github.com/xhelix/xhelix/pkg/nativecontrol"
	"github.com/xhelix/xhelix/pkg/releasehealth"
	"github.com/xhelix/xhelix/pkg/taskprobe"
	"github.com/xhelix/xhelix/pkg/workloadidentity"
)

// BootstrapPolicy is a snapshot of independently provisioned local startup
// authority. Loading does not observe/approve the host, create keys, attach BPF,
// initialize authority state, or start a listener. Protected files remain subject
// to trusted/root writers; this is not independent rollback or root attestation.
type BootstrapPolicy struct {
	Confinement                                                                     AppArmorConfinementConfig
	ConfinementPolicyPath                                                           string
	NodeID, BootID, Controller, Instance                                            string
	HostNamespaces                                                                  HostNamespaces
	TaskProbe                                                                       taskprobe.Config
	Authority                                                                       nativecontrol.Config
	Release                                                                         Config
	Socket                                                                          SocketConfig
	Catalog                                                                         *Catalog
	MasterKeyPath, SealerKeyID                                                      string
	AuthorityPolicyPath, GrantPolicyPath, CatalogPath                               string
	Health                                                                          releasehealth.Config
	ReplicaStoreDirectory, ReplicaTrustPolicyPath                                   string
	ReplicaOriginStoreDirectory, ReplicaOriginPolicyPath, ReplicaResourcePolicyPath string
	ReplicaTrustPolicy                                                              workloadidentity.ReplicaTrustPolicy
	ReplicaOriginPolicy                                                             ReplicaOriginStoreConfig
	ReplicaResourcePolicy                                                           ReplicaResourcePolicy
	ReplicaV3Enabled                                                                bool
}

type bootstrapDocument struct {
	ConfinementPolicyPath string `json:"confinement_policy_path"`
	Version               int    `json:"version"`
	NodeID                string `json:"node_id"`
	BootID                string `json:"boot_id"`
	Controller            string `json:"controller"`
	Instance              string `json:"instance"`
	HostNamespaces        struct {
		PID    uint64 `json:"pid"`
		Cgroup uint64 `json:"cgroup"`
		User   uint64 `json:"user"`
		Mount  uint64 `json:"mount"`
	} `json:"host_namespaces"`
	TaskProbe struct {
		ObjectPath   string `json:"object_path"`
		ObjectSHA256 string `json:"object_sha256"`
	} `json:"task_probe"`
	AuthorityPolicyPath         string `json:"authority_policy_path"`
	GrantPolicyPath             string `json:"grant_policy_path"`
	CatalogPath                 string `json:"catalog_path"`
	ReplicaStoreDirectory       string `json:"replica_store_directory,omitempty"`
	ReplicaTrustPolicyPath      string `json:"replica_trust_policy_path,omitempty"`
	ReplicaOriginStoreDirectory string `json:"replica_origin_store_directory,omitempty"`
	ReplicaOriginPolicyPath     string `json:"replica_origin_policy_path,omitempty"`
	ReplicaResourcePolicyPath   string `json:"replica_resource_policy_path,omitempty"`
	MasterKeyPath               string `json:"master_key_path"`
	SealerKeyID                 string `json:"sealer_key_id"`
	Socket                      struct {
		Path           string `json:"path"`
		TimeoutMS      uint64 `json:"timeout_ms"`
		MaxConnections int    `json:"max_connections"`
		PerUID         int    `json:"per_uid"`
	} `json:"socket"`
}
type bootstrapObject struct {
	Meta       credbroker.Meta `json:"meta"`
	Ciphertext []byte          `json:"ciphertext"`
}
type bootstrapCatalog struct {
	Version int                         `json:"version"`
	Objects map[string]*bootstrapObject `json:"objects"`
}

func bootstrapPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && len(path) <= 4096 && !strings.ContainsRune(path, 0)
}

// LoadBootstrapPolicy reads one strict bounded manifest and its explicit policy
// artifacts. Paths are absolute and no symlink components are accepted. Expected
// identities/digests are supplied by this protected authority, never self-derived.
func LoadBootstrapPolicy(path string) (*BootstrapPolicy, error) {
	var d bootstrapDocument
	if err := loadBootstrapJSON(path, 64<<10, &d); err != nil {
		return nil, fmt.Errorf("native bootstrap: %w", err)
	}
	if d.Version != 1 || !bounded(d.NodeID, 128) || !validBoot(d.BootID) || !bounded(d.Controller, 128) || !hexValue(d.Instance, 32) || d.HostNamespaces.PID == 0 || d.HostNamespaces.Cgroup == 0 || d.HostNamespaces.User == 0 || d.HostNamespaces.Mount == 0 || !hexValue(d.TaskProbe.ObjectSHA256, 64) || !bounded(d.SealerKeyID, 256) {
		return nil, fmt.Errorf("explicit native bootstrap identity, namespace and digest authority required")
	}
	for _, p := range []string{d.TaskProbe.ObjectPath, d.AuthorityPolicyPath, d.GrantPolicyPath, d.CatalogPath, d.MasterKeyPath, d.Socket.Path, d.ConfinementPolicyPath} {
		if !bootstrapPath(p) {
			return nil, fmt.Errorf("absolute clean native bootstrap paths required")
		}
	}
	if len(d.Socket.Path) > 107 || d.Socket.TimeoutMS < 10 || d.Socket.TimeoutMS > 10000 || d.Socket.MaxConnections < 1 || d.Socket.MaxConnections > 64 || d.Socket.PerUID < 1 || d.Socket.PerUID > 8 || d.Socket.PerUID > d.Socket.MaxConnections {
		return nil, fmt.Errorf("explicit bounded native socket policy required")
	}
	b := &BootstrapPolicy{NodeID: d.NodeID, BootID: d.BootID, Controller: d.Controller, Instance: d.Instance, HostNamespaces: HostNamespaces{PID: d.HostNamespaces.PID, Cgroup: d.HostNamespaces.Cgroup, User: d.HostNamespaces.User, Mount: d.HostNamespaces.Mount}, TaskProbe: taskprobe.Config{ObjectPath: d.TaskProbe.ObjectPath, ObjectSHA256: d.TaskProbe.ObjectSHA256, BootID: d.BootID}, MasterKeyPath: d.MasterKeyPath, SealerKeyID: d.SealerKeyID, AuthorityPolicyPath: d.AuthorityPolicyPath, GrantPolicyPath: d.GrantPolicyPath, CatalogPath: d.CatalogPath, Socket: SocketConfig{Path: d.Socket.Path, Timeout: time.Duration(d.Socket.TimeoutMS) * time.Millisecond, MaxConnections: d.Socket.MaxConnections, PerUID: d.Socket.PerUID}}
	b.ConfinementPolicyPath = d.ConfinementPolicyPath
	v3Fields := []string{d.ReplicaStoreDirectory, d.ReplicaTrustPolicyPath, d.ReplicaOriginStoreDirectory, d.ReplicaOriginPolicyPath, d.ReplicaResourcePolicyPath}
	v3Count := 0
	for _, p := range v3Fields {
		if p != "" {
			v3Count++
		}
	}
	if v3Count != 0 && v3Count != len(v3Fields) {
		return nil, fmt.Errorf("all explicit V3 store and policy paths are required together")
	}
	if v3Count == len(v3Fields) {
		if !bootstrapPath(d.ReplicaStoreDirectory) || !bootstrapPath(d.ReplicaTrustPolicyPath) || !bootstrapPath(d.ReplicaOriginStoreDirectory) || !bootstrapPath(d.ReplicaOriginPolicyPath) || !bootstrapPath(d.ReplicaResourcePolicyPath) {
			return nil, fmt.Errorf("absolute clean V3 store and policy paths required")
		}
		b.ReplicaV3Enabled = true
		b.ReplicaStoreDirectory, b.ReplicaTrustPolicyPath = d.ReplicaStoreDirectory, d.ReplicaTrustPolicyPath
		b.ReplicaOriginStoreDirectory, b.ReplicaOriginPolicyPath = d.ReplicaOriginStoreDirectory, d.ReplicaOriginPolicyPath
		b.ReplicaResourcePolicyPath = d.ReplicaResourcePolicyPath
		if err := loadBootstrapJSON(d.ReplicaTrustPolicyPath, workloadidentity.MaxReplicaTrustPolicyBytes, &b.ReplicaTrustPolicy); err != nil {
			return nil, fmt.Errorf("native replica trust policy: %w", err)
		}
		if err := loadBootstrapJSON(d.ReplicaOriginPolicyPath, 1<<20, &b.ReplicaOriginPolicy); err != nil {
			return nil, fmt.Errorf("native replica origin policy: %w", err)
		}
		if err := loadBootstrapJSON(d.ReplicaResourcePolicyPath, 4<<20, &b.ReplicaResourcePolicy); err != nil {
			return nil, fmt.Errorf("native replica resource policy: %w", err)
		}
		b.ReplicaOriginPolicy.Directory, b.ReplicaOriginPolicy.NodeID, b.ReplicaOriginPolicy.BootID = d.ReplicaOriginStoreDirectory, b.NodeID, b.BootID
		if b.ReplicaTrustPolicy.Version != 2 || len(b.ReplicaTrustPolicy.Keys) == 0 || len(b.ReplicaOriginPolicy.LauncherKeys) == 0 || len(b.ReplicaOriginPolicy.AdmissionKeys) == 0 || len(b.ReplicaOriginPolicy.Floors) == 0 || b.ReplicaResourcePolicy.Version != 3 || len(b.ReplicaResourcePolicy.Authorities) == 0 {
			return nil, fmt.Errorf("explicit nonempty V3 trust, origin and resource floors required")
		}
	}
	if err := loadBootstrapJSON(d.ConfinementPolicyPath, 1<<20, &b.Confinement); err != nil {
		return nil, fmt.Errorf("native confinement policy: %w", err)
	}
	if b.Confinement.NodeID != b.NodeID || b.Confinement.BootID != b.BootID || b.Confinement.HostNamespaces != b.HostNamespaces {
		return nil, fmt.Errorf("native confinement identity differs from bootstrap")
	}
	if err := ValidateAppArmorConfinementConfig(b.Confinement); err != nil {
		return nil, err
	}
	object, err := readBootstrapArtifact(d.TaskProbe.ObjectPath, 32<<20, false)
	if err != nil {
		return nil, fmt.Errorf("native task probe artifact: %w", err)
	}
	digest := sha256.Sum256(object)
	if hex.EncodeToString(digest[:]) != d.TaskProbe.ObjectSHA256 {
		return nil, fmt.Errorf("native task probe independent digest mismatch")
	}
	if err := loadBootstrapJSON(d.AuthorityPolicyPath, 256<<10, &b.Authority); err != nil {
		return nil, fmt.Errorf("native ownership policy: %w", err)
	}
	if err := validateBootstrapAuthority(b.Authority, b.NodeID, b.BootID, b.Controller); err != nil {
		return nil, err
	}
	var policy Policy
	if err := loadBootstrapJSON(d.GrantPolicyPath, 1<<20, &policy); err != nil {
		return nil, fmt.Errorf("native grant policy: %w", err)
	}
	var cat bootstrapCatalog
	if err := loadBootstrapJSON(d.CatalogPath, maxCatalogBytes, &cat); err != nil {
		return nil, fmt.Errorf("native catalog: %w", err)
	}
	if cat.Version != 1 {
		return nil, fmt.Errorf("native catalog version required")
	}
	objects := make(map[string]*credbroker.SealedFile, len(cat.Objects))
	for id, o := range cat.Objects {
		if o == nil {
			return nil, fmt.Errorf("nil native catalog object")
		}
		objects[id] = &credbroker.SealedFile{Meta: o.Meta, Ciphertext: o.Ciphertext}
		if o.Meta.KeyID != b.SealerKeyID {
			return nil, fmt.Errorf("native catalog key id differs from provisioned sealer")
		}
	}
	catalog, err := NewCatalog(objects)
	if err != nil {
		return nil, err
	}
	if err = validateBootstrapGrants(policy, b.NodeID, b.BootID, catalog); err != nil {
		return nil, err
	}
	if len(b.Confinement.RoleFloors) > 0 {
		if err := validateMeasuredBootstrapKeySeparation(b, policy); err != nil {
			return nil, err
		}
	}
	for _, authority := range policy.Authorities {
		for _, floor := range authority.Floors {
			owned, confined := false, false
			for _, owner := range b.Authority.OwnershipKeys {
				controller, resource := false, false
				for _, v := range owner.Controllers {
					controller = controller || v == b.Controller
				}
				for _, v := range owner.Resources {
					resource = resource || v == floor.SecretID
				}
				owned = owned || controller && resource
			}
			for _, signed := range b.Confinement.Policies {
				binding := signed.Policy.Binding
				confined = confined || binding.NodeID == floor.NodeID && binding.BootID == floor.BootID && binding.Scope == floor.Scope && binding.Generation == floor.Generation && binding.DeploymentDigest == floor.DeploymentDigest && binding.ManifestHash == floor.ManifestHash && binding.UID == floor.UID
			}
			if !owned || !confined {
				return nil, fmt.Errorf("native grant lacks matching controller resource or confinement authority")
			}
		}
		for _, resource := range authority.RoleFloors {
			var role *ConfinementRoleFloor
			for _, signed := range b.Confinement.RoleFloors {
				if ConfinementRoleFloorDigest(signed.Floor) == resource.FloorDigest {
					copy := signed.Floor
					role = &copy
					break
				}
			}
			owned := false
			for _, owner := range b.Authority.OwnershipKeys {
				controller, secret := false, false
				for _, value := range owner.Controllers {
					controller = controller || value == b.Controller
				}
				for _, value := range owner.Resources {
					secret = secret || value == resource.SecretID
				}
				owned = owned || controller && secret
			}
			if !owned || role == nil || role.Role.NodeID != b.NodeID || role.Role.BootID != b.BootID || role.Role.UID == 0 {
				return nil, fmt.Errorf("measured grant lacks exact approved role or controller/resource authority")
			}
		}
	}
	b.Release = Config{NodeID: b.NodeID, BootID: b.BootID, Policy: policy}
	b.Catalog = catalog
	return b, nil
}

func validateMeasuredBootstrapKeySeparation(b *BootstrapPolicy, policy Policy) error {
	seen := map[string]string{}
	add := func(role string, key ed25519.PublicKey) error {
		if previous, ok := seen[string(key)]; ok && previous != role {
			return fmt.Errorf("measured native authority key reused across %s and %s", previous, role)
		}
		seen[string(key)] = role
		return nil
	}
	for _, authority := range b.Authority.OwnershipKeys {
		if err := add("ownership", authority.PublicKey); err != nil {
			return err
		}
	}
	for _, key := range b.Authority.RecoveryKeys {
		if err := add("recovery", key); err != nil {
			return err
		}
	}
	for _, authority := range policy.Authorities {
		if len(authority.Floors) != 0 || policy.Version != 2 {
			return fmt.Errorf("measured native configuration requires version-2 resource role floors")
		}
		if err := add("secret approval", authority.PublicKey); err != nil {
			return err
		}
	}
	for role, keys := range map[string]map[string]ed25519.PublicKey{"policy review": b.Confinement.PolicyKeys, "deployment binding": b.Confinement.BindingKeys, "launcher": b.Confinement.LauncherKeys} {
		for _, key := range keys {
			if err := add(role, key); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateBootstrapAuthority(c nativecontrol.Config, node, boot, controller string) error {
	if c.Target != node || c.BootID != boot || !bootstrapPath(c.Directory) || len(c.OwnershipKeys) == 0 || len(c.OwnershipKeys) > 64 || len(c.RecoveryKeys) == 0 || len(c.RecoveryKeys) > 64 {
		return fmt.Errorf("native ownership authority identity/capacity invalid")
	}
	seen := map[string]bool{}
	total := 0
	allowed := false
	for name, a := range c.OwnershipKeys {
		if !bounded(name, 128) || len(a.PublicKey) != ed25519.PublicKeySize || len(a.Resources) == 0 || len(a.Resources) > 512 || len(a.Controllers) == 0 || len(a.Controllers) > 64 {
			return fmt.Errorf("invalid native ownership authority")
		}
		total += len(a.Resources) + len(a.Controllers)
		if total > 1024 {
			return fmt.Errorf("native ownership floors exceed budget")
		}
		for _, v := range a.Resources {
			if !bounded(v, 256) {
				return fmt.Errorf("invalid native resource floor")
			}
		}
		for _, v := range a.Controllers {
			if !bounded(v, 128) {
				return fmt.Errorf("invalid native controller floor")
			}
			if v == controller {
				allowed = true
			}
		}
		seen[string(a.PublicKey)] = true
	}
	for name, key := range c.RecoveryKeys {
		if !bounded(name, 128) || len(key) != ed25519.PublicKeySize || seen[string(key)] {
			return fmt.Errorf("distinct native recovery authority required")
		}
	}
	if !allowed {
		return fmt.Errorf("bootstrap controller has no ownership authority")
	}
	return nil
}
func validateBootstrapGrants(p Policy, node, boot string, c *Catalog) error {
	if p.Version != 1 && p.Version != 2 || len(p.Authorities) == 0 || len(p.Authorities) > 64 {
		return fmt.Errorf("bounded native grant authorities required")
	}
	total := 0
	for name, a := range p.Authorities {
		if !bounded(name, 128) || len(a.PublicKey) != ed25519.PublicKeySize || len(a.Floors)+len(a.RoleFloors) == 0 || len(a.Floors)+len(a.RoleFloors) > 512 || p.Version == 1 && len(a.RoleFloors) != 0 {
			return fmt.Errorf("invalid native grant authority")
		}
		total += len(a.Floors) + len(a.RoleFloors)
		if total > 512 {
			return fmt.Errorf("native grant floor budget exceeded")
		}
		for _, f := range a.Floors {
			if f.validate() != nil || f.NodeID != node || f.BootID != boot || f.UID == 0 {
				return fmt.Errorf("native grant requires exact unprivileged node/boot binding")
			}
			o, ok := c.objects[f.SecretID]
			h, err := ObjectHash(&o)
			if !ok || err != nil || h != f.ObjectHash || o.Meta.Purpose != f.Purpose {
				return fmt.Errorf("native grant catalog binding mismatch")
			}
		}
		for _, floor := range a.RoleFloors {
			if err := floor.validate(); err != nil {
				return err
			}
			object, ok := c.objects[floor.SecretID]
			hash, err := ObjectHash(&object)
			if !ok || err != nil || hash != floor.ObjectHash || object.Meta.Purpose != floor.Purpose {
				return fmt.Errorf("measured native grant catalog binding mismatch")
			}
		}
	}
	return nil
}

// LoadNativeBroker loads an existing private binary 32-byte key. It never creates
// or repairs key material and installs no legacy authorization contract.
func LoadNativeBroker(masterKeyPath, sealerKeyID string) (*credbroker.Broker, error) {
	if !bounded(sealerKeyID, 256) {
		return nil, fmt.Errorf("explicit native sealer key id required")
	}
	raw, err := readBootstrapArtifact(masterKeyPath, 32, true)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) != 32 || bytes.Equal(raw, make([]byte, 32)) {
		return nil, fmt.Errorf("existing nonzero 32-byte native master key required")
	}
	sealer, err := credbroker.NewAESGCMSealer(raw, sealerKeyID)
	if err != nil {
		return nil, err
	}
	return credbroker.NewBroker(sealer, 1024), nil
}
func loadBootstrapJSON(path string, limit int, out any) error {
	raw, err := readBootstrapArtifact(path, limit, false)
	if err != nil {
		return err
	}
	return strictBootstrapJSON(raw, out)
}

// Validate lexical objects before decoding typed structs: encoding/json alone
// accepts duplicate and case-insensitive struct fields. Map identities remain
// case-sensitive; duplicate spellings and aliases of struct fields are rejected.
func strictBootstrapJSON(raw []byte, out any) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("bootstrap JSON must be UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tokens := 0
	var walk func(int) (any, error)
	walk = func(depth int) (any, error) {
		tokens++
		if depth > 32 || tokens > 100000 {
			return nil, fmt.Errorf("bootstrap JSON structure budget exceeded")
		}
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return t, nil
		}
		switch delim {
		case '{':
			m := map[string]any{}
			for dec.More() {
				tokens++
				key, e := dec.Token()
				if e != nil {
					return nil, e
				}
				k, ok := key.(string)
				if !ok || len(k) > 1024 {
					return nil, fmt.Errorf("invalid JSON key")
				}
				if _, ok = m[k]; ok {
					return nil, fmt.Errorf("duplicate bootstrap JSON field")
				}
				v, e := walk(depth + 1)
				if e != nil {
					return nil, e
				}
				m[k] = v
			}
			_, err = dec.Token()
			return m, err
		case '[':
			a := []any{}
			for dec.More() {
				v, e := walk(depth + 1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			_, err = dec.Token()
			return a, err
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter")
		}
	}
	value, err := walk(0)
	if err != nil {
		return err
	}
	if _, err = dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing bootstrap JSON data")
	}
	if err = bootstrapExactFields(value, reflect.TypeOf(out)); err != nil {
		return err
	}
	typed := json.NewDecoder(bytes.NewReader(raw))
	typed.DisallowUnknownFields()
	return typed.Decode(out)
}
func bootstrapExactFields(value any, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeOf(time.Time{}) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("bootstrap object required")
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			fields[name] = f.Type
		}
		for k, v := range m {
			ft, ok := fields[k]
			if !ok {
				return fmt.Errorf("unknown bootstrap field %q", k)
			}
			if err := bootstrapExactFields(v, ft); err != nil {
				return err
			}
		}
	case reflect.Map:
		if m, ok := value.(map[string]any); ok {
			for _, v := range m {
				if err := bootstrapExactFields(v, t.Elem()); err != nil {
					return err
				}
			}
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("base64 bootstrap byte string required")
			}
			return nil
		}
		if a, ok := value.([]any); ok {
			for _, v := range a {
				if err := bootstrapExactFields(v, t.Elem()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
