package intel

import (
	"encoding/hex"
	"fmt"
	"strings"
)

const maxStaticSHA256 = 65536

func canonicalSHA256(value string) (string, bool) {
	if len(value) != 64 {
		return "", false
	}
	_, err := hex.DecodeString(value)
	if err != nil {
		return "", false
	}
	return strings.ToLower(value), true
}

// AddApprovedSHA256 imports explicit operator-approved malicious hashes. Never
// call this with strings extracted from attacker traffic: provenance that an
// attacker mentioned a hash does not prove the corresponding binary malicious.
// Validation and capacity checks precede mutation; there is no partial import.
func (m *Manager) AddApprovedSHA256(values []string) (int, error) {
	if m == nil || len(values) > maxStaticSHA256 {
		return 0, fmt.Errorf("bounded explicit malicious-hash source required")
	}
	validated := make(map[string]struct{}, len(values))
	for _, v := range values {
		hash, ok := canonicalSHA256(v)
		if !ok {
			return 0, fmt.Errorf("invalid SHA-256 indicator")
		}
		validated[hash] = struct{}{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	newCount := 0
	for h := range validated {
		if _, ok := m.badSHA256[h]; !ok {
			newCount++
		}
	}
	if len(m.badSHA256)+newCount > maxStaticSHA256 {
		return 0, fmt.Errorf("malicious-hash indicator capacity exceeded")
	}
	if newCount > 0 && !m.advanceNegativeLocked() {
		return 0, fmt.Errorf("negative intelligence revision exhausted")
	}
	if m.badSHA256 == nil {
		m.badSHA256 = map[string]struct{}{}
	}
	for h := range validated {
		m.badSHA256[h] = struct{}{}
	}
	return newCount, nil
}

// IsBadSHA256 is an exact known-malicious match, not a benignity or feed-health
// verdict. Missing/unconfigured indicators and malformed hashes do not match.
func (m *Manager) IsBadSHA256(value string) bool {
	if m == nil {
		return false
	}
	hash, ok := canonicalSHA256(value)
	if !ok {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok = m.badSHA256[hash]
	return ok
}
