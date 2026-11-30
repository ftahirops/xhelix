package tracepolicy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
)

const maxStoreBytes = 4 << 20

type StoredPolicy struct {
	Pack    Pack `json:"pack"`
	Enabled bool `json:"enabled"`
}

type storeDocument struct {
	Version  int            `json:"version"`
	Policies []StoredPolicy `json:"policies"`
}

type HookRuntimeStatus struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Symbol   string `json:"symbol"`
	Loaded   bool   `json:"loaded"`
	Attached bool   `json:"attached"`
	Reason   string `json:"reason,omitempty"`
}

type PolicyRuntimeStatus struct {
	Name           string              `json:"name"`
	DesiredMode    Mode                `json:"desired_mode"`
	Enabled        bool                `json:"enabled"`
	Validated      bool                `json:"validated"`
	Attached       bool                `json:"attached"`
	Enforcing      bool                `json:"enforcing"`
	EffectiveState string              `json:"effective_state"`
	Reason         string              `json:"reason,omitempty"`
	Hooks          []HookRuntimeStatus `json:"hooks"`
}

type RuntimeStatus struct {
	Generation uint64                `json:"generation"`
	Loaded     int                   `json:"loaded"`
	Invalid    map[string]string     `json:"invalid"`
	LastError  string                `json:"last_error,omitempty"`
	Policies   []PolicyRuntimeStatus `json:"policies"`
}

// Store persists validated trace packs as one atomically replaced document.
// It never reports a policy attached or enforcing: this repo has no generic
// trace-policy attachment backend yet.
type Store struct {
	mu         sync.RWMutex
	path       string
	roots      []string
	publicKey  ed25519.PublicKey
	policies   map[string]StoredPolicy
	invalid    map[string]string
	lastError  string
	generation uint64
}

func OpenStore(path string, allowedTargets []string, promotionKey ed25519.PublicKey) (*Store, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("trace policy store path must be absolute")
	}
	s := &Store{path: filepath.Clean(path), roots: append([]string(nil), allowedTargets...), publicKey: append(ed25519.PublicKey(nil), promotionKey...), policies: map[string]StoredPolicy{}, invalid: map[string]string{}}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Reload() error {
	if s == nil {
		return errors.New("trace policy store unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.policies = map[string]StoredPolicy{}
		s.invalid = map[string]string{}
		s.lastError = ""
		return nil
	}
	if err != nil {
		s.lastError = err.Error()
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		s.lastError = "trace policy store must be a private regular, non-symlink file"
		return errors.New(s.lastError)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		s.lastError = "trace policy store is not owned by the daemon user"
		return errors.New(s.lastError)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		s.lastError = err.Error()
		return err
	}
	if len(data) > maxStoreBytes {
		err := fmt.Errorf("trace policy store exceeds %d bytes", maxStoreBytes)
		s.lastError = err.Error()
		return err
	}
	var doc storeDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		s.lastError = "invalid trace policy store document: " + err.Error()
		return errors.New(s.lastError)
	}
	if doc.Version != 1 || len(doc.Policies) > 256 {
		s.lastError = "unsupported trace policy store version or policy count"
		return errors.New(s.lastError)
	}
	next := make(map[string]StoredPolicy, len(doc.Policies))
	invalid := make(map[string]string)
	seen := map[string]bool{}
	for _, stored := range doc.Policies {
		name := stored.Pack.Name
		if name == "" {
			name = "<unnamed>"
		}
		if seen[name] {
			invalid[name] = "duplicate policy name"
			delete(next, name)
			continue
		}
		seen[name] = true
		if err := s.validatePack(stored.Pack); err != nil {
			invalid[name] = err.Error()
			continue
		}
		next[name] = cloneStored(stored)
	}
	s.policies, s.invalid, s.lastError = next, invalid, ""
	s.generation++
	return nil
}

func (s *Store) Install(pack Pack) error {
	if s == nil {
		return errors.New("trace policy store unavailable")
	}
	if err := s.validatePack(pack); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clonePolicies(s.policies)
	old := next[pack.Name]
	next[pack.Name] = StoredPolicy{Pack: clonePack(pack), Enabled: old.Enabled}
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.policies = next
	delete(s.invalid, pack.Name)
	s.generation++
	return nil
}

func (s *Store) SetEnabled(name string, enabled bool) error {
	return s.update(name, func(stored *StoredPolicy) error { stored.Enabled = enabled; return nil })
}

func (s *Store) SetMode(name string, mode Mode) error {
	return s.update(name, func(stored *StoredPolicy) error {
		if mode != ModeMonitor && mode != ModeEnforce {
			return fmt.Errorf("unsupported trace policy mode %q", mode)
		}
		candidate := clonePack(stored.Pack)
		candidate.Mode = mode
		if mode == ModeEnforce {
			if err := VerifyPromotionTargets(candidate, s.publicKey, s.roots); err != nil {
				return fmt.Errorf("enforcement mode requires a valid operator promotion: %w", err)
			}
		} else {
			candidate.Promotion = nil
		}
		stored.Pack = candidate
		return nil
	})
}

func (s *Store) Delete(name string) error {
	if s == nil {
		return errors.New("trace policy store unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[name]; !ok {
		return fmt.Errorf("trace policy %q not found", name)
	}
	next := clonePolicies(s.policies)
	delete(next, name)
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.policies = next
	s.generation++
	return nil
}

func (s *Store) update(name string, mutate func(*StoredPolicy) error) error {
	if s == nil {
		return errors.New("trace policy store unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.policies[name]
	if !ok {
		return fmt.Errorf("trace policy %q not found", name)
	}
	next := clonePolicies(s.policies)
	updated := cloneStored(current)
	if err := mutate(&updated); err != nil {
		return err
	}
	if err := s.validatePack(updated.Pack); err != nil {
		return err
	}
	next[name] = updated
	if err := s.persistLocked(next); err != nil {
		return err
	}
	s.policies = next
	s.generation++
	return nil
}

func (s *Store) validatePack(pack Pack) error {
	if err := pack.ValidateTargets(s.roots); err != nil {
		return err
	}
	if pack.Mode == ModeEnforce {
		if err := VerifyPromotionTargets(pack, s.publicKey, s.roots); err != nil {
			return fmt.Errorf("invalid operator promotion: %w", err)
		}
	}
	return nil
}

func (s *Store) persistLocked(policies map[string]StoredPolicy) error {
	list := make([]StoredPolicy, 0, len(policies))
	for _, stored := range policies {
		list = append(list, cloneStored(stored))
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Pack.Name < list[j].Pack.Name })
	data, err := json.Marshal(storeDocument{Version: 1, Policies: list})
	if err != nil {
		return err
	}
	if len(data) > maxStoreBytes {
		return fmt.Errorf("trace policy store exceeds %d bytes", maxStoreBytes)
	}
	parent := filepath.Dir(s.path)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	parentStat, ok := parentInfo.Sys().(*syscall.Stat_t)
	if !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentInfo.Mode().Perm()&0o022 != 0 || !ok || parentStat.Uid != uint32(os.Geteuid()) {
		return errors.New("trace policy store directory must be daemon-owned, non-symlink, and not group/world writable")
	}
	if info, err := os.Lstat(s.path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("trace policy store must be a regular, non-symlink file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temp, err := os.CreateTemp(parent, ".trace-policies-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempName, s.path); err != nil {
		return err
	}
	if dir, err := os.Open(parent); err == nil {
		defer dir.Close()
		if err := dir.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) List() []StoredPolicy {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredPolicy, 0, len(s.policies))
	for _, stored := range s.policies {
		out = append(out, cloneStored(stored))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pack.Name < out[j].Pack.Name })
	return out
}

func (s *Store) Status() RuntimeStatus {
	if s == nil {
		return RuntimeStatus{LastError: "trace policy store unavailable"}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	invalid := make(map[string]string, len(s.invalid))
	for name, reason := range s.invalid {
		invalid[name] = reason
	}
	status := RuntimeStatus{Generation: s.generation, Loaded: len(s.policies), Invalid: invalid, LastError: s.lastError}
	for _, stored := range s.policies {
		policy := PolicyRuntimeStatus{Name: stored.Pack.Name, DesiredMode: stored.Pack.Mode, Enabled: stored.Enabled, Validated: true, EffectiveState: "disabled"}
		if stored.Enabled {
			policy.EffectiveState = "unattached"
			policy.Reason = "no generic trace-policy attachment backend is configured"
		}
		for _, hook := range stored.Pack.Policy.Hooks {
			policy.Hooks = append(policy.Hooks, HookRuntimeStatus{Name: hook.Name, Type: string(hook.Type), Symbol: hook.Symbol, Reason: "no generic trace-policy attachment backend is configured"})
		}
		status.Policies = append(status.Policies, policy)
	}
	return status
}

func clonePolicies(in map[string]StoredPolicy) map[string]StoredPolicy {
	out := make(map[string]StoredPolicy, len(in))
	for name, stored := range in {
		out[name] = cloneStored(stored)
	}
	return out
}

func cloneStored(in StoredPolicy) StoredPolicy {
	in.Pack = clonePack(in.Pack)
	return in
}

func clonePack(in Pack) Pack {
	raw, _ := json.Marshal(in)
	var out Pack
	_ = json.Unmarshal(raw, &out)
	return out
}
