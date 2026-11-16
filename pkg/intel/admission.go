package intel

import (
	"fmt"
	"net"
)

// Revision is a process-local catalog fence, not an independent rollback anchor.
// Failed refreshes retain negatives; source eligibility is checked separately.
func (m *Manager) NegativeRevision() (uint64, error) {
	if m == nil {
		return 0, fmt.Errorf("negative intelligence unavailable")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closing.Load() {
		return 0, fmt.Errorf("negative intelligence closed")
	}
	return m.negativeRevision, nil
}
func (m *Manager) advanceNegativeLocked() bool {
	if m.negativeRevision == ^uint64(0) {
		m.closing.Store(true)
		return false
	}
	m.negativeRevision++
	return true
}

// CheckAdmission evaluates a bounded candidate against one locked catalog view.
// Absence of a match is never a benignity, freshness or instrumentation verdict.
func (m *Manager) CheckAdmission(hashes, destinations []string) error {
	if m == nil || len(hashes)+len(destinations) > maxStaticSHA256 {
		return fmt.Errorf("negative admission evidence unavailable or oversized")
	}
	normalized := make([]string, 0, len(hashes))
	ips := make([]net.IP, 0, len(destinations))
	for _, v := range hashes {
		hash, ok := canonicalSHA256(v)
		if !ok {
			return fmt.Errorf("invalid observed executable hash")
		}
		normalized = append(normalized, hash)
	}
	for _, v := range destinations {
		ip := net.ParseIP(v)
		if ip == nil {
			return fmt.Errorf("invalid observed destination")
		}
		ips = append(ips, ip)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closing.Load() {
		return fmt.Errorf("negative intelligence closed")
	}
	for _, h := range normalized {
		if _, ok := m.badSHA256[h]; ok {
			return fmt.Errorf("known malicious executable hash")
		}
	}
	for _, ip := range ips {
		if m.isBadLocked(ip) {
			return fmt.Errorf("known malicious destination")
		}
	}
	return nil
}
