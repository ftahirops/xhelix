package baseline

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const maxArtifactHashes = 256
const negativeBlocker = "negative intelligence: "

// AdmissionIndicators includes observed hashes and exact destinations only.
// The startup callback is trusted policy; event data cannot install a checker.
type AdmissionIndicators struct{ SHA256, Destinations []string }

func admissionIndicators(hashes map[string]struct{}, peers map[string]struct{}) (AdmissionIndicators, error) {
	out := AdmissionIndicators{}
	if len(hashes)+len(peers) > 65536 {
		return out, fmt.Errorf("negative admission evidence capacity exceeded")
	}
	for h := range hashes {
		if !evidenceDigest(h) {
			return out, fmt.Errorf("invalid observed executable hash")
		}
		out.SHA256 = append(out.SHA256, h)
	}
	for peer := range peers {
		if strings.HasPrefix(peer, "unix:") && !strings.Contains(peer, "://") {
			continue
		}
		protocol, address, ok := strings.Cut(peer, "://")
		if !ok || protocol == "" {
			return out, fmt.Errorf("exact destination evidence required")
		}
		host, port, err := net.SplitHostPort(address)
		ip := net.ParseIP(host)
		p, perr := strconv.Atoi(port)
		if err != nil || ip == nil || perr != nil || p < 1 || p > 65535 {
			return out, fmt.Errorf("invalid exact destination evidence")
		}
		out.Destinations = append(out.Destinations, ip.String())
	}
	return out, nil
}
func (s *Scorer) windowNegativeAllowed(w *Window) error {
	if s.cfg.NegativeAdmission == nil {
		return nil
	}
	if w == nil {
		return fmt.Errorf("missing window")
	}
	if len(w.BinarySHAs)+len(w.RelatedSHAs)+len(scoringEndpoints(w)) > 65536 {
		return fmt.Errorf("window negative admission capacity exceeded")
	}
	hashes, peers := map[string]struct{}{}, map[string]struct{}{}
	for h := range w.BinarySHAs {
		hashes[h] = struct{}{}
	}
	for h := range w.RelatedSHAs {
		hashes[h] = struct{}{}
	}
	for p := range scoringEndpoints(w) {
		peers[p] = struct{}{}
	}
	indicators, err := admissionIndicators(hashes, peers)
	if err != nil {
		return err
	}
	return s.cfg.NegativeAdmission(indicators)
}
func (s *Scorer) binaryNegativeAllowed(b ApprovedBinary) error {
	if len(b.ObservedSHAs) > maxArtifactHashes {
		return fmt.Errorf("artifact hash capacity exceeded")
	}
	for h := range b.ObservedSHAs {
		if !evidenceDigest(h) {
			return fmt.Errorf("invalid artifact evidence")
		}
	}
	if s.cfg.NegativeAdmission == nil {
		return nil
	}
	indicators, err := admissionIndicators(b.ObservedSHAs, b.Endpoints)
	if err != nil {
		return err
	}
	return s.cfg.NegativeAdmission(indicators)
}
func (s *Scorer) qualifyNegativeReview(r *Review) {
	kept := r.Blockers[:0]
	for _, b := range r.Blockers {
		if !strings.HasPrefix(b, negativeBlocker) {
			kept = append(kept, b)
		}
	}
	r.Blockers = kept
	for id, b := range r.Binaries {
		if s.binaryNegativeAllowed(b) != nil {
			r.Blockers = append(r.Blockers, negativeBlocker+"candidate rejected: "+id)
		}
	}
	r.Ready = len(r.Blockers) == 0
}
func (s *Scorer) negativeRevision() (uint64, error) {
	if s.cfg.NegativeRevision == nil {
		return 0, nil
	}
	return s.cfg.NegativeRevision()
}
func (s *Scorer) negativeRevisionUnchanged(expected uint64) error {
	current, err := s.negativeRevision()
	if err != nil || current != expected {
		return fmt.Errorf("negative intelligence changed during evidence scan")
	}
	return nil
}
func retainArtifactHashes(b *binaryBaseline, hashes map[string]uint64) {
	for h := range hashes {
		if !evidenceDigest(h) {
			b.incomplete = true
			continue
		}
		if b.artifactSHAs == nil {
			b.artifactSHAs = map[string]struct{}{}
		}
		if _, ok := b.artifactSHAs[h]; ok {
			continue
		}
		if len(b.artifactSHAs) >= maxArtifactHashes {
			b.incomplete = true
			continue
		}
		b.artifactSHAs[h] = struct{}{}
	}
}
