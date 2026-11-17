package egresspolicy

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Store loads + caches SignedPolicy files from a directory. Files are
// <sanitized-binary>.yaml. A periodic re-scan (StartWatcher) keeps the
// in-memory map fresh; we deliberately avoid fsnotify to stay
// dependency-free.
type Store struct {
	dir       string
	publicKey ed25519.PublicKey
	mu        sync.RWMutex
	policies  map[string]SignedPolicy // key = Policy.Binary
	invalid   map[string]string       // policy filename => fail-closed load state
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
		publicKey: pub,
		policies:  map[string]SignedPolicy{},
		invalid:   map[string]string{},
	}, nil
}

// Reload re-scans dir. Returns count loaded + first parse / verify
// error encountered (later policies are still loaded). A missing dir
// is not an error — it just means no policies.
func (s *Store) Reload() (int, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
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
			s.mu.Unlock()
			if len(invalid) != 0 {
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
		s.mu.Unlock()
		return 0, fmt.Errorf("read dir: %w", err)
	}
	loaded := map[string]SignedPolicy{}
	invalid := map[string]string{}
	present := map[string]bool{}
	var firstErr error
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
		sp, err := loadSignedFile(path)
		if err != nil {
			invalid[name] = "signed policy could not be parsed"
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", name, err)
			}
			continue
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
	s.policies = loaded
	s.invalid = invalid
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
	if sp.Policy.Binary == "" {
		return errors.New("policy.binary is required")
	}
	if err := Verify(sp, s.publicKey); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", s.dir, err)
	}
	data, err := yaml.Marshal(sp)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	path := filepath.Join(s.dir, sanitizeBinary(sp.Policy.Binary)+".yaml")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	s.mu.Lock()
	s.policies[sp.Policy.Binary] = cloneSignedPolicy(sp)
	delete(s.invalid, sanitizeBinary(sp.Policy.Binary)+".yaml")
	s.mu.Unlock()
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
	path := filepath.Join(s.dir, sanitizeBinary(binary)+".yaml")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	s.mu.Lock()
	delete(s.policies, binary)
	delete(s.invalid, sanitizeBinary(binary)+".yaml")
	s.mu.Unlock()
	return nil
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
	data, err := os.ReadFile(path)
	if err != nil {
		return SignedPolicy{}, err
	}
	var sp SignedPolicy
	if err := yaml.Unmarshal(data, &sp); err != nil {
		return SignedPolicy{}, fmt.Errorf("unmarshal: %w", err)
	}
	return sp, nil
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
