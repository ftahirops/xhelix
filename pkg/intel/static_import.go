package intel

import (
	"fmt"
	"net"
)

// ImportStaticIndicators accepts only an unchanged snapshot returned by the
// protected loader. Version 1 remains useful negative evidence but cannot prove
// freshness for a required source. Version 2 binds operator validity metadata.
func (m *Manager) ImportStaticIndicators(name string, doc StaticIndicators) (ipCount, hashCount int, result error) {
	if m == nil || (name != "static:operator" && name != "static:packaged") {
		return 0, 0, fmt.Errorf("explicit static intelligence source required")
	}
	defer func() {
		if result != nil {
			m.RecordSourceFailure(name)
		}
	}()
	if !doc.Present {
		m.RecordSourceFailure(name)
		return 0, 0, nil
	}
	if doc.seal == "" || doc.seal != sourceHash(doc) {
		return 0, 0, fmt.Errorf("unvalidated or changed static intelligence snapshot")
	}
	wall, boot, clockErr := m.sourceTime()
	ips := map[string]struct{}{}
	hashes := map[string]struct{}{}
	for _, v := range doc.IPs {
		ip := net.ParseIP(v)
		if ip == nil {
			return 0, 0, fmt.Errorf("invalid static IP")
		}
		ips[ip.String()] = struct{}{}
	}
	for _, v := range doc.SHA256 {
		hash, ok := canonicalSHA256(v)
		if !ok {
			return 0, 0, fmt.Errorf("invalid static hash")
		}
		hashes[hash] = struct{}{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.sourceStates[name]
	if previous.PolicyVersion > 0 && (doc.PolicyVersion != 2 || doc.Revision < previous.PolicyVersion || doc.Revision == previous.PolicyVersion && previous.ContentHash != doc.seal) {
		return 0, 0, fmt.Errorf("static intelligence revision rollback or conflict")
	}
	newIPs, newHashes := 0, 0
	for ip := range ips {
		if _, ok := m.badIPs[ip]; !ok {
			newIPs++
		}
	}
	for hash := range hashes {
		if _, ok := m.badSHA256[hash]; !ok {
			newHashes++
		}
	}
	if len(m.badIPs)+len(m.badPrefixes)+newIPs > maxStaticSHA256 || len(m.badSHA256)+newHashes > maxStaticSHA256 {
		return 0, 0, fmt.Errorf("static intelligence capacity exceeded")
	}
	if newIPs+newHashes > 0 && !m.advanceNegativeLocked() {
		return 0, 0, fmt.Errorf("negative intelligence revision exhausted")
	}
	for ip := range ips {
		m.badIPs[ip] = struct{}{}
	}
	for hash := range hashes {
		m.badSHA256[hash] = struct{}{}
	}
	state := SourceState{QualifiedAt: m.qualificationTimeLocked(wall), Name: name, Present: true, Qualified: doc.PolicyVersion == 2, Failed: clockErr != nil || m.closing.Load(), ContentHash: doc.seal, ObservedBootNS: boot, ObservedAt: wall}
	if doc.PolicyVersion == 2 {
		state.PolicyVersion = doc.Revision
		state.ObservedAt = doc.ReviewedAt
		state.ValidUntil = doc.ExpiresAt
	}
	m.setSourceLocked(state)
	return newIPs, newHashes, nil
}

func (m *Manager) RecordSourceFailure(name string) {
	if m == nil || !sourceName(name) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.sourceStates[name]
	state.Name = name
	state.Failed = true
	m.setSourceLocked(state)
}
