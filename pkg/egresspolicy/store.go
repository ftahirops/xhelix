package egresspolicy

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// Store loads + caches SignedPolicy files from a directory. Files are
// <sanitized-binary>.yaml. A periodic re-scan (StartWatcher) keeps the
// in-memory map fresh; we deliberately avoid fsnotify to stay
// dependency-free.
type Store struct {
	dir        string
	publicKey  ed25519.PublicKey
	opMu       sync.Mutex // serializes local reload/save/delete transactions
	mu         sync.RWMutex
	policies   map[string]SignedPolicy // key = Policy.Binary
	invalid    map[string]string       // policy filename => fail-closed load state
	index      map[string]string       // policy filename => last authorized file digest
	indexErr   string                  // corrupt/unavailable inventory fails every evaluation closed
	generation uint64                  // in-memory policy inventory generation
}

// RuntimeStatus reports verified policy state without inferring enforcement
// from policy mode. Generation advances only when a verified inventory changes.
type RuntimeStatus struct {
	Generation uint64                `json:"generation"`
	Loaded     int                   `json:"loaded"`
	Invalid    map[string]string     `json:"invalid"`
	LastError  string                `json:"last_error,omitempty"`
	Policies   []PolicyRuntimeStatus `json:"policies"`
}

type PolicyRuntimeStatus struct {
	Binary           string `json:"binary"`
	DesiredMode      Mode   `json:"desired_mode"`
	Validated        bool   `json:"validated"`
	Enforcing        bool   `json:"enforcing"`
	EnforcementState string `json:"enforcement_state"`
	Reason           string `json:"reason,omitempty"`
}

func (s *Store) Status() RuntimeStatus {
	if s == nil {
		return RuntimeStatus{LastError: "policy store unavailable"}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	invalid := make(map[string]string, len(s.invalid))
	policies := make([]PolicyRuntimeStatus, 0, len(s.policies))
	for _, policy := range s.policies {
		policies = append(policies, PolicyRuntimeStatus{Binary: policy.Policy.Binary, DesiredMode: policy.Policy.Mode, Validated: true, Enforcing: false, EnforcementState: "decision_only", Reason: "policy decisions are recorded; no egress enforcement backend is attached to this policy engine"})
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Binary < policies[j].Binary })
	last := s.indexErr
	for name, reason := range s.invalid {
		invalid[name] = reason
		if last == "" {
			last = reason
		}
	}
	return RuntimeStatus{Generation: s.generation, Loaded: len(s.policies), Invalid: invalid, LastError: last, Policies: policies}
}

const policyIndexName = ".xhelix-policy-index.json"
const policyIndexLimit = 1 << 20

// Keep the inventory beside the policy directory so removing or renaming the
// entire policy directory while the daemon is stopped cannot erase the only
// record that a binary had a reviewed policy.
func policyIndexPath(dir string) string { return filepath.Clean(dir) + policyIndexName }

func lockPolicyIndex(dir string) (*os.File, error) {
	path := policyIndexPath(dir) + ".lock"
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	owner, ownerOK := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || !ownerOK || owner.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errors.New("policy inventory lock is not a private regular file")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func unlockPolicyIndex(f *os.File) error {
	if f == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return errors.Join(unlockErr, f.Close())
}

func (s *Store) blockAll(reason string) {
	s.mu.Lock()
	s.indexErr = reason
	s.policies = map[string]SignedPolicy{}
	s.mu.Unlock()
}

type policyIndexEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}
type policyIndexFile struct {
	Version int                `json:"version"`
	Entries []policyIndexEntry `json:"entries"`
	Hash    string             `json:"hash"`
}

func indexPayload(index map[string]string) ([]byte, error) {
	names := make([]string, 0, len(index))
	for name := range index {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]policyIndexEntry, 0, len(names))
	for _, name := range names {
		entries = append(entries, policyIndexEntry{Name: name, SHA256: index[name]})
	}
	return json.Marshal(policyIndexFile{Version: 1, Entries: entries})
}

func loadPolicyIndex(path string) (map[string]string, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > policyIndexLimit || st.Mode().Perm()&0o022 != 0 {
		return nil, true, errors.New("policy inventory is not a bounded protected regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, policyIndexLimit+1))
	if err != nil {
		return nil, true, err
	}
	if len(raw) > policyIndexLimit {
		return nil, true, errors.New("policy inventory exceeds size limit")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var disk policyIndexFile
	if err := dec.Decode(&disk); err != nil {
		return nil, true, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, true, errors.New("policy inventory has trailing data")
	}
	if disk.Version != 1 || len(disk.Entries) > 4096 {
		return nil, true, errors.New("policy inventory version or capacity invalid")
	}
	index := make(map[string]string, len(disk.Entries))
	for _, entry := range disk.Entries {
		if entry.Name == "" || filepath.Base(entry.Name) != entry.Name || !strings.HasSuffix(entry.Name, ".yaml") || entry.Name == "operator.pub.yaml" || len(entry.SHA256) != 64 {
			return nil, true, errors.New("policy inventory entry invalid")
		}
		if _, err := hex.DecodeString(entry.SHA256); err != nil {
			return nil, true, errors.New("policy inventory digest invalid")
		}
		if _, duplicate := index[entry.Name]; duplicate {
			return nil, true, errors.New("duplicate policy inventory entry")
		}
		index[entry.Name] = entry.SHA256
	}
	payload, err := indexPayload(index)
	if err != nil {
		return nil, true, err
	}
	sum := sha256.Sum256(payload)
	if disk.Hash != hex.EncodeToString(sum[:]) {
		return nil, true, errors.New("policy inventory checksum mismatch")
	}
	return index, true, nil
}

func persistPolicyIndex(dir string, index map[string]string) error {
	payload, err := indexPayload(index)
	if err != nil {
		return err
	}
	var disk policyIndexFile
	if err := json.Unmarshal(payload, &disk); err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	disk.Hash = hex.EncodeToString(sum[:])
	raw, err := json.Marshal(disk)
	if err != nil || len(raw) > policyIndexLimit {
		return errors.New("policy inventory exceeds persistence limit")
	}
	path := policyIndexPath(dir)
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".policy-index-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	d, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func loadSignedFileWithDigest(path string) (SignedPolicy, string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return SignedPolicy{}, "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return SignedPolicy{}, "", errors.New("policy file is not a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return SignedPolicy{}, "", err
	}
	if len(raw) > 1<<20 {
		return SignedPolicy{}, "", errors.New("policy file exceeds size limit")
	}
	sum := sha256.Sum256(raw)
	var sp SignedPolicy
	if err := yaml.Unmarshal(raw, &sp); err != nil {
		return SignedPolicy{}, "", fmt.Errorf("unmarshal: %w", err)
	}
	return sp, hex.EncodeToString(sum[:]), nil
}

func loadVerifiedPolicyInventory(dir string, index map[string]string, publicKey ed25519.PublicKey) (map[string]SignedPolicy, error) {
	loaded := make(map[string]SignedPolicy, len(index))
	for name, expectedDigest := range index {
		sp, digest, err := loadSignedFileWithDigest(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("inventory entry %s unavailable: %w", name, err)
		}
		if digest != expectedDigest {
			return nil, fmt.Errorf("inventory entry %s digest mismatch", name)
		}
		if err := Verify(sp, publicKey); err != nil {
			return nil, fmt.Errorf("inventory entry %s signature invalid: %w", name, err)
		}
		if name != sanitizeBinary(sp.Policy.Binary)+".yaml" {
			return nil, fmt.Errorf("inventory entry %s policy identity mismatch", name)
		}
		loaded[sp.Policy.Binary] = sp
	}
	return loaded, nil
}

// NewStore creates a Store rooted at dir. The directory does not need
// to exist; an absent directory is treated as "no policies loaded yet".
// pub must be a valid ed25519 public key — without one we cannot verify
// any policy on disk and the constructor errors.
func NewStore(dir string, pub ed25519.PublicKey) (*Store, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size %d (want %d)", len(pub), ed25519.PublicKeySize)
	}
	if dir == "" {
		return nil, errors.New("dir is required")
	}
	return &Store{
		dir:       dir,
		publicKey: append(ed25519.PublicKey(nil), pub...),
		policies:  map[string]SignedPolicy{},
		invalid:   map[string]string{},
		index:     map[string]string{},
	}, nil
}

// Reload re-scans dir. Returns count loaded + first parse / verify
// error encountered (later policies are still loaded). A missing dir
// is not an error — it just means no policies.
func (s *Store) Reload() (int, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	lock, lockErr := lockPolicyIndex(s.dir)
	if lockErr != nil {
		s.blockAll("policy inventory lock is unavailable")
		return 0, fmt.Errorf("lock policy inventory: %w", lockErr)
	}
	defer unlockPolicyIndex(lock)
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			index, hasIndex, indexErr := loadPolicyIndex(policyIndexPath(s.dir))
			s.mu.Lock()
			invalid := make(map[string]string, len(s.invalid)+len(s.policies))
			for filename, reason := range s.invalid {
				invalid[filename] = reason
			}
			for _, sp := range s.policies {
				invalid[sanitizeBinary(sp.Policy.Binary)+".yaml"] = "previously loaded policy directory is unavailable"
			}
			s.policies = map[string]SignedPolicy{}
			s.invalid = invalid
			if indexErr != nil {
				s.indexErr = "durable policy inventory is corrupt or unavailable"
			} else if hasIndex && len(index) != 0 {
				s.index = index
				s.indexErr = "policy directory disappeared while inventoried policies remain"
			} else {
				s.indexErr = ""
			}
			failClosed := s.indexErr != ""
			s.mu.Unlock()
			if len(invalid) != 0 || failClosed {
				return 0, errors.New("previously loaded signed policy directory is unavailable")
			}
			return 0, nil
		}
		s.mu.Lock()
		invalid := make(map[string]string, len(s.invalid)+len(s.policies))
		for filename, reason := range s.invalid {
			invalid[filename] = reason
		}
		for _, sp := range s.policies {
			invalid[sanitizeBinary(sp.Policy.Binary)+".yaml"] = "previously loaded policy directory could not be read"
		}
		s.policies = map[string]SignedPolicy{}
		s.invalid = invalid
		s.indexErr = "policy directory could not be read"
		s.mu.Unlock()
		return 0, fmt.Errorf("read dir: %w", err)
	}
	loaded := map[string]SignedPolicy{}
	invalid := map[string]string{}
	present := map[string]bool{}
	var firstErr error
	index, hasIndex, indexErr := loadPolicyIndex(policyIndexPath(s.dir))
	if indexErr != nil {
		firstErr = fmt.Errorf("policy inventory unavailable: %w", indexErr)
		loaded = map[string]SignedPolicy{}
	} else if !hasIndex {
		index = map[string]string{}
	}
	seenIndex := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") {
			continue
		}
		present[name] = true
		// Skip the operator public key file (well-known name).
		if name == "operator.pub" || name == "operator.pub.yaml" {
			continue
		}
		path := filepath.Join(s.dir, name)
		sp, digest, readErr := loadSignedFileWithDigest(path)
		if readErr != nil {
			invalid[name] = "signed policy file is unavailable or invalid"
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", name, readErr)
			}
			continue
		}
		if indexErr == nil {
			if want, known := index[name]; known {
				seenIndex[name] = want
				if digest != want {
					invalid[name] = "signed policy differs from durable policy inventory"
					if firstErr == nil {
						firstErr = fmt.Errorf("%s: policy changed outside verified store update", name)
					}
					continue
				}
			} else {
				index[name] = digest
				seenIndex[name] = digest
			}
		}
		if err := Verify(sp, s.publicKey); err != nil {
			invalid[name] = "signed policy signature or schema is invalid"
			if sp.Policy.Binary != "" {
				invalid[sanitizeBinary(sp.Policy.Binary)+".yaml"] = "matching signed policy signature or schema is invalid"
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: verify: %w", name, err)
			}
			continue
		}
		if name != sanitizeBinary(sp.Policy.Binary)+".yaml" {
			invalid[name] = "signed policy filename does not match its binary identity"
			invalid[sanitizeBinary(sp.Policy.Binary)+".yaml"] = "matching signed policy filename is inconsistent"
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: signed policy filename does not match binary identity", name)
			}
			continue
		}
		loaded[sp.Policy.Binary] = sp
	}
	s.mu.Lock()
	if indexErr != nil {
		s.indexErr = firstErr.Error()
		s.policies = map[string]SignedPolicy{}
		s.invalid = invalid
		s.mu.Unlock()
		return 0, firstErr
	}
	for filename, reason := range s.invalid {
		if !present[filename] {
			if _, exists := invalid[filename]; !exists {
				invalid[filename] = reason
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: previously invalid signed policy remains unavailable", filename)
				}
			}
		}
	}
	for _, previous := range s.policies {
		filename := sanitizeBinary(previous.Policy.Binary) + ".yaml"
		if !present[filename] {
			invalid[filename] = "previously loaded signed policy disappeared"
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: previously loaded signed policy disappeared", filename)
			}
		}
	}
	for filename := range index {
		if !present[filename] {
			if _, ok := invalid[filename]; !ok {
				invalid[filename] = "previously inventoried signed policy disappeared; explicit verified deletion required"
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: previously inventoried signed policy disappeared", filename)
				}
			}
		}
	}
	if !hasIndex || len(seenIndex) != len(index) {
		if err := persistPolicyIndex(s.dir, index); err != nil {
			s.indexErr = "policy inventory could not be durably updated"
			s.policies = map[string]SignedPolicy{}
			s.invalid = invalid
			s.mu.Unlock()
			return 0, errors.Join(firstErr, fmt.Errorf("persist policy inventory: %w", err))
		}
	}
	s.index = index
	s.indexErr = ""
	s.policies = loaded
	s.invalid = invalid
	s.generation++
	s.mu.Unlock()
	return len(loaded), firstErr
}

// Get returns a deep-copied valid policy for a binary, or nil if none is
// loaded. Use InvalidForEvaluation to distinguish no policy from a matching
// file that failed verification. Both full path and basename are checked.
func (s *Store) Get(binary string) *SignedPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sp, ok := s.policies[binary]; ok {
		copy := cloneSignedPolicy(sp)
		return &copy
	}
	base := filepath.Base(binary)
	if base != binary {
		if sp, ok := s.policies[base]; ok {
			copy := cloneSignedPolicy(sp)
			return &copy
		}
	}
	return nil
}

// lookupForEvaluation returns an immutable internal snapshot and invalid-state
// bit under one read lock. Policies are only replaced as whole values; this
// avoids allocating deep copies or taking a second lock on each network event.
func (s *Store) lookupForEvaluation(binary string) (*SignedPolicy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.indexErr != "" {
		return nil, true
	}
	if _, bad := s.invalid[sanitizeBinary(binary)+".yaml"]; bad {
		return nil, true
	}
	if sp, ok := s.policies[binary]; ok {
		copy := sp
		return &copy, false
	}
	base := filepath.Base(binary)
	if base != binary {
		if _, bad := s.invalid[sanitizeBinary(base)+".yaml"]; bad {
			return nil, true
		}
		if sp, ok := s.policies[base]; ok {
			copy := sp
			return &copy, false
		}
	}
	return nil, false
}

// InvalidForEvaluation reports a matching policy artifact that failed reload
// or disappeared after it was previously loaded. A known-invalid signed policy
// must not collapse to the no-policy observe default.
func (s *Store) InvalidForEvaluation(binary string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.invalid[sanitizeBinary(binary)+".yaml"]; ok {
		return true
	}
	base := filepath.Base(binary)
	if base != binary {
		_, ok := s.invalid[sanitizeBinary(base)+".yaml"]
		return ok
	}
	return false
}

// All returns a snapshot of all loaded policies (for review CLI).
// Returned slice is owned by caller; safe to sort/modify.
func (s *Store) All() []SignedPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SignedPolicy, 0, len(s.policies))
	for _, sp := range s.policies {
		out = append(out, cloneSignedPolicy(sp))
	}
	return out
}

// Save writes only a policy that verifies against this store's trust key to
// <sanitized-binary>.yaml. Keeping an unverified entry in the hot cache would
// turn a persistence helper into an authorization bypass.
func (s *Store) Save(sp SignedPolicy) error {
	sp = cloneSignedPolicy(sp)
	if sp.Policy.Binary == "" {
		return errors.New("policy.binary is required")
	}
	if err := Verify(sp, s.publicKey); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", s.dir, err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	lock, err := lockPolicyIndex(s.dir)
	if err != nil {
		s.blockAll("policy inventory lock is unavailable")
		return fmt.Errorf("lock policy inventory: %w", err)
	}
	defer unlockPolicyIndex(lock)
	data, err := yaml.Marshal(sp)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	path := filepath.Join(s.dir, sanitizeBinary(sp.Policy.Binary)+".yaml")
	s.mu.Lock()
	defer s.mu.Unlock()
	diskIndex, hasIndex, indexErr := loadPolicyIndex(policyIndexPath(s.dir))
	if indexErr != nil {
		s.indexErr = "policy inventory is corrupt; verified policy update refused"
		return indexErr
	}
	if hasIndex {
		s.index = diskIndex
	}
	if err := atomicPolicyFile(path, data, 0o644); err != nil {
		s.indexErr = "policy file write outcome is uncertain"
		s.policies = map[string]SignedPolicy{}
		return fmt.Errorf("write %s: %w", path, err)
	}
	digest := sha256.Sum256(data)
	s.index[sanitizeBinary(sp.Policy.Binary)+".yaml"] = hex.EncodeToString(digest[:])
	if err := persistPolicyIndex(s.dir, s.index); err != nil {
		s.indexErr = "policy inventory update failed after policy write"
		delete(s.policies, sp.Policy.Binary)
		return fmt.Errorf("persist verified policy inventory: %w", err)
	}
	loaded, verifyErr := loadVerifiedPolicyInventory(s.dir, s.index, s.publicKey)
	if verifyErr != nil {
		s.indexErr = "one or more inventoried policies remain unavailable or changed"
		s.policies = map[string]SignedPolicy{}
		return fmt.Errorf("verify complete policy inventory after save: %w", verifyErr)
	}
	s.indexErr = ""
	s.policies = loaded
	for _, policy := range loaded {
		delete(s.invalid, sanitizeBinary(policy.Policy.Binary)+".yaml")
	}
	s.generation++
	return nil
}

// VerifyAndSave verifies sp against the store's public key before
// writing. Use this when accepting a policy from an external source.
func (s *Store) VerifyAndSave(sp SignedPolicy) error {
	return s.Save(sp)
}

// Delete removes a policy file and drops it from the in-memory cache.
// Not-found is not an error (idempotent).
func (s *Store) Delete(binary string) error {
	if strings.TrimSpace(binary) == "" {
		return errors.New("policy binary is required")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	lock, err := lockPolicyIndex(s.dir)
	if err != nil {
		s.blockAll("policy inventory lock is unavailable")
		return fmt.Errorf("lock policy inventory: %w", err)
	}
	defer unlockPolicyIndex(lock)
	path := filepath.Join(s.dir, sanitizeBinary(binary)+".yaml")
	s.mu.Lock()
	defer s.mu.Unlock()
	diskIndex, hasIndex, indexErr := loadPolicyIndex(policyIndexPath(s.dir))
	if indexErr != nil {
		s.indexErr = "policy inventory is corrupt; deletion refused"
		return indexErr
	}
	if hasIndex {
		s.index = diskIndex
	}
	removed := false
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", path, err)
	} else if err == nil {
		removed = true
	}
	if removed {
		if err := syncDirectory(s.dir); err != nil {
			s.indexErr = "policy deletion durability is uncertain"
			s.policies = map[string]SignedPolicy{}
			return fmt.Errorf("sync policy directory after delete: %w", err)
		}
	}
	delete(s.policies, binary)
	delete(s.invalid, sanitizeBinary(binary)+".yaml")
	delete(s.index, sanitizeBinary(binary)+".yaml")
	if hasIndex || len(s.index) != 0 {
		if err := persistPolicyIndex(s.dir, s.index); err != nil {
			s.indexErr = "explicit policy deletion could not be durably recorded"
			return fmt.Errorf("persist policy inventory deletion: %w", err)
		}
	}
	loaded, verifyErr := loadVerifiedPolicyInventory(s.dir, s.index, s.publicKey)
	if verifyErr != nil {
		s.indexErr = "one or more inventoried policies remain unavailable or changed"
		s.policies = map[string]SignedPolicy{}
		return fmt.Errorf("verify complete policy inventory after deletion: %w", verifyErr)
	}
	s.indexErr = ""
	s.policies = loaded
	for _, policy := range loaded {
		delete(s.invalid, sanitizeBinary(policy.Policy.Binary)+".yaml")
	}
	s.generation++
	return nil
}

func atomicPolicyFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".policy-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// StartWatcher begins a periodic re-scan (every 30s). It returns a
// concurrent-safe stop function that cancels and joins the watcher; the
// watcher also exits when ctx is cancelled. The first reload runs
// inline so the cache is warm before this returns.
func (s *Store) StartWatcher(ctx context.Context) func() {
	_, _ = s.Reload()
	done := make(chan struct{})
	joined := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() { close(done) })
		<-joined
	}
	go func() {
		defer close(joined)
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-t.C:
				_, _ = s.Reload()
			}
		}
	}()
	return stop
}

// PublicKey returns the public key used to verify policies. Exposed so
// the CLI can show it during keygen / inspect commands.
func (s *Store) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), s.publicKey...) }

func cloneSignedPolicy(sp SignedPolicy) SignedPolicy {
	p := sp.Policy
	p.OnlyUIDs = append([]uint32(nil), p.OnlyUIDs...)
	p.OnlyCgroups = append([]string(nil), p.OnlyCgroups...)
	p.ExceptUIDs = append([]uint32(nil), p.ExceptUIDs...)
	p.ExceptCgroups = append([]string(nil), p.ExceptCgroups...)
	p.Allow = cloneRules(p.Allow)
	p.Deny = cloneRules(p.Deny)
	if p.WorkloadScope != nil {
		scope := *p.WorkloadScope
		p.WorkloadScope = &scope
	}
	p.Selector = p.Selector.Clone()
	sp.Policy = p
	return sp
}

func cloneRules(in []Rule) []Rule {
	if in == nil {
		return nil
	}
	out := make([]Rule, len(in))
	copy(out, in)
	for i := range out {
		out[i].Ports = append([]uint16(nil), in[i].Ports...)
		out[i].Protocols = append([]string(nil), in[i].Protocols...)
	}
	return out
}

// Dir returns the on-disk directory the store was initialised with.
func (s *Store) Dir() string { return s.dir }

func loadSignedFile(path string) (SignedPolicy, error) {
	sp, _, err := loadSignedFileWithDigest(path)
	return sp, err
}

// sanitizeBinary turns a binary path/name into a safe filename
// component. Strips leading slash, replaces path separators and
// other unsafe characters with "_".
func sanitizeBinary(binary string) string {
	b := strings.TrimPrefix(binary, "/")
	b = strings.ReplaceAll(b, "/", "_")
	b = strings.ReplaceAll(b, "\\", "_")
	b = strings.ReplaceAll(b, "..", "_")
	b = strings.ReplaceAll(b, " ", "_")
	if b == "" {
		b = "unnamed"
	}
	return b
}
