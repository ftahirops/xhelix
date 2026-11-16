package baseline

import "fmt"

func mapForFeature(b *binaryBaseline, featureClass string) map[string]struct{} {
	switch featureClass {
	case "endpoint":
		return b.endpoints
	case "child":
		return b.children
	case "file_write":
		return b.fileWrites
	case "syscall":
		return b.syscalls
	default:
		return nil
	}
}

func profileStateEntries(b *binaryBaseline) int {
	if b == nil {
		return 0
	}
	return len(b.artifactSHAs) + len(b.endpoints) + len(b.children) + len(b.fileWrites) + len(b.syscalls)
}

func (s *Scorer) deleteProfileLocked(key string) {
	if b := s.baselines[key]; b != nil {
		bytes := scorerProfileCost(key, b)
		entries := int64(1)
		for _, set := range []map[string]struct{}{b.artifactSHAs, b.endpoints, b.children, b.fileWrites, b.syscalls} {
			for value := range set {
				bytes += stateEntryBaseBytes + int64(len(value))
				entries++
			}
		}
		if repeats := s.repeats[key]; repeats != nil {
			for repeatKey := range repeats {
				bytes += stateEntryBaseBytes + int64(len(key)+len(repeatKey))
				entries++
			}
		}
		if err := s.adjustScorerInventoryLocked(-bytes, -entries); err != nil {
			s.evidenceBlocked = true
			s.capacityBlocked = true
			return
		}
		s.stateEntries -= profileStateEntries(b)
		if s.stateEntries < 0 {
			s.stateEntries = 0
		}
	}
	if repeats := s.repeats[key]; repeats != nil {
		s.repeatEntries -= len(repeats)
		if s.repeatEntries < 0 {
			s.repeatEntries = 0
		}
	}
	delete(s.baselines, key)
	delete(s.repeats, key)
}

// addScorerFeatureLocked adds one distinct feature to a live scorer profile.
// The caller holds Scorer.mu. Capacity loss is sticky because a truncated
// profile is not complete enough to review or seal.
func (s *Scorer) addScorerFeatureLocked(b *binaryBaseline, dst map[string]struct{}, value string) bool {
	if _, exists := dst[value]; exists {
		return true
	}
	if value == "" || len(value) > s.cfg.MaxStateKeyBytes || s.stateEntries >= s.cfg.MaxStateEntries {
		b.incomplete = true
		s.evidenceBlocked = true
		s.capacityBlocked = true
		return false
	}
	if err := s.adjustScorerInventoryLocked(stateEntryBaseBytes+int64(len(value)), 1); err != nil {
		b.incomplete = true
		s.evidenceBlocked = true
		s.capacityBlocked = true
		return false
	}
	dst[value] = struct{}{}
	s.stateEntries++
	return true
}

func (s *Scorer) admitProfileLocked(key string, b *binaryBaseline) bool {
	if err := s.adjustScorerInventoryLocked(scorerProfileCost(key, b), 1); err != nil {
		s.evidenceBlocked = true
		s.capacityBlocked = true
		return false
	}
	return true
}

func (s *Scorer) retainArtifactHashesLocked(b *binaryBaseline, hashes map[string]uint64) {
	for h := range hashes {
		if !evidenceDigest(h) {
			b.incomplete = true
			continue
		}
		if b.artifactSHAs == nil {
			b.artifactSHAs = map[string]struct{}{}
		}
		if _, exists := b.artifactSHAs[h]; exists {
			continue
		}
		if len(b.artifactSHAs) >= maxArtifactHashes {
			b.incomplete = true
			continue
		}
		s.addScorerFeatureLocked(b, b.artifactSHAs, h)
	}
}

func admitLoadedFeature(dst map[string]struct{}, value string, entries *int, cfg ScorerConfig) bool {
	if _, exists := dst[value]; exists {
		return true
	}
	if value == "" || len(value) > cfg.MaxStateKeyBytes || *entries >= cfg.MaxStateEntries {
		return false
	}
	dst[value] = struct{}{}
	*entries++
	return true
}

// scorerStateEntries validates persisted or candidate state before it becomes
// live. It also provides the exact entry count needed to continue bounded
// admission after a successful replacement.
func scorerStateEntries(baselines map[string]*binaryBaseline, cfg ScorerConfig) (int, error) {
	if len(baselines) > cfg.MaxProfiles {
		return 0, fmt.Errorf("scorer profile capacity exceeded")
	}
	entries := 0
	for key, b := range baselines {
		if key == "" || len(key) > cfg.MaxStateKeyBytes || b == nil {
			return 0, fmt.Errorf("invalid scorer profile identity")
		}
		for _, set := range []map[string]struct{}{b.artifactSHAs, b.endpoints, b.children, b.fileWrites, b.syscalls} {
			for value := range set {
				if value == "" || len(value) > cfg.MaxStateKeyBytes {
					return 0, fmt.Errorf("scorer feature key exceeds capacity")
				}
				entries++
				if entries > cfg.MaxStateEntries {
					return 0, fmt.Errorf("scorer state-entry capacity exceeded")
				}
			}
		}
	}
	return entries, nil
}

func scorerWindowWithinLimits(w *Window, cfg ScorerConfig) bool {
	if w == nil {
		return false
	}
	count := 0
	for _, values := range []map[string]uint64{w.Endpoints, w.Peers, w.Children, w.FileWrites, w.Syscalls, w.BinarySHAs, w.RelatedSHAs, w.SensitivePaths} {
		count += len(values)
		if count > cfg.MaxStateEntries {
			return false
		}
		for value := range values {
			if value == "" || len(value) > cfg.MaxStateKeyBytes {
				return false
			}
		}
	}
	return true
}

func boundedProfileKey(w *Window, maxBytes int) (string, bool) {
	if !profileInputWithinLimits(w, maxBytes) {
		return "", false
	}
	key := ProfileKey(w)
	if len(key) > maxBytes {
		return "", false
	}
	return key, true
}

// profileInputWithinLimits avoids constructing ProfileKey's base64 JSON value
// until its source fields are known to fit within the configured bound.
func profileInputWithinLimits(w *Window, maxBytes int) bool {
	if w == nil || len(w.Binary) == 0 || len(w.Binary) > maxBytes {
		return false
	}
	if w.Subject == nil {
		return true
	}
	fields := []string{w.Subject.Application, w.Subject.Organization, w.Subject.Tenant, w.Subject.Version, w.Subject.Role, w.Subject.BindingRole, w.Subject.Phase, w.Subject.Workflow, w.Subject.Module, w.Subject.IdentitySource, w.Subject.Fidelity, w.Subject.AttributionConfidence}
	estimated := len(w.Binary) + 256
	for _, field := range fields {
		if len(field) > maxBytes {
			return false
		}
		estimated += len(field)
	}
	// ProfileKey is base64 of JSON. This conservative bound rejects before
	// allocation if the encoded identity could exceed maxBytes.
	return estimated <= maxBytes*3/4
}
