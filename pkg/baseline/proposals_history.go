package baseline

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ProposalRequest struct {
	ProfileID  string    `json:"profile_id"`
	From       time.Time `json:"from"`
	Until      time.Time `json:"until"`
	Reason     string    `json:"reason"`
	EvidenceID string    `json:"evidence_id"`
}

// BuildProposal reads an explicit, bounded interval of already persisted
// observations. It never adds the result to an active or initial baseline.
// The scan runs outside the scorer lock; context/revision checks prevent a
// concurrent incident from making its evidence silently admissible.
func (s *Scorer) BuildProposal(ctx context.Context, req ProposalRequest, actor string) (Proposal, error) {
	if req.ProfileID == "" || len(req.ProfileID) > 8192 || strings.TrimSpace(actor) == "" || len(actor) > 4096 || strings.TrimSpace(req.Reason) == "" || len(req.Reason) > 4096 || strings.TrimSpace(req.EvidenceID) == "" || len(req.EvidenceID) > 4096 {
		return Proposal{}, fmt.Errorf("bounded profile, actor, rationale and evidence reference required")
	}
	if req.From.IsZero() || !req.From.Before(req.Until) || req.Until.Sub(req.From) > 31*24*time.Hour || !req.From.Equal(req.From.Truncate(time.Hour)) || !req.Until.Equal(req.Until.Truncate(time.Hour)) || req.Until.After(time.Now().UTC().Truncate(time.Hour)) {
		return Proposal{}, fmt.Errorf("choose a completed hourly observation interval of at most 31 days")
	}
	s.mu.RLock()
	dir, target, incidentRevision, warmup := s.cfg.BaselineDir, s.cfg.ApprovalTarget, s.incidents.Revision, s.cfg.WarmupHours
	stateErr := s.proposalErr
	s.mu.RUnlock()
	if stateErr != nil {
		return Proposal{}, stateErr
	}
	if dir == "" {
		return Proposal{}, fmt.Errorf("proposal requires persisted observations")
	}
	negativeRevision, err := s.negativeRevision()
	if err != nil {
		return Proposal{}, err
	}
	p := Proposal{RequiredEvidencePolicy: s.cfg.RequiredEvidencePolicy, Version: 1, Target: target, ProfileID: req.ProfileID, From: req.From.UTC(), Until: req.Until.UTC(), CreatedAt: time.Now().UTC(), Actor: actor, Reason: req.Reason, EvidenceID: req.EvidenceID, IncidentRevision: incidentRevision, Blockers: []string{}}
	p.Profile = ApprovedBinary{ObservedSHAs: map[string]struct{}{}, Endpoints: map[string]struct{}{}, Children: map[string]struct{}{}, FileWrites: map[string]struct{}{}, Syscalls: map[string]struct{}{}}
	blockers := map[string]bool{}
	hours := map[int64]bool{}
	evidence := sha256.New()
	matched := 0
	visit := func(raw []byte) error {
		var w Window
		if err := json.Unmarshal(raw, &w); err != nil {
			return fmt.Errorf("invalid observation JSON: %w", err)
		}
		if w.Binary == "" || w.Hour.Before(req.From) || !w.Hour.Before(req.Until) || ProfileKey(&w) != req.ProfileID {
			return nil
		}
		matched++
		evidence.Write(raw)
		evidence.Write([]byte{'\n'})
		if !w.Hour.Equal(w.Hour.Truncate(time.Hour)) {
			blockers["unaligned observation hour"] = true
			return nil
		}
		if !s.subjectLearningAllowed(w.Subject) || !windowEvidenceEligible(&w) || s.windowNegativeAllowed(&w) != nil || !s.windowPolicyEligible(&w) || s.learningWindowAllowed(w.Subject, w.Hour) != nil {
			blockers["excluded or incomplete observations in requested interval"] = true
			return nil
		}
		if w.Peers == nil && len(w.Endpoints) > 0 {
			blockers["legacy network cohorts do not establish exact peer permissions"] = true
		}
		if p.Profile.Binary == "" {
			p.Profile.Binary = w.Binary
			p.Profile.Subject = cloneSubject(w.Subject)
			p.Profile.FirstSeen = w.Hour
			p.Profile.LastSeen = w.Hour
		}
		if w.Hour.Before(p.Profile.FirstSeen) {
			p.Profile.FirstSeen = w.Hour
		}
		if w.Hour.After(p.Profile.LastSeen) {
			p.Profile.LastSeen = w.Hour
		}
		allHashes := make(map[string]uint64, len(w.BinarySHAs)+len(w.RelatedSHAs))
		for h := range w.BinarySHAs {
			allHashes[h] = 1
		}
		for h := range w.RelatedSHAs {
			allHashes[h] = 1
		}
		for h := range allHashes {
			if _, exists := p.Profile.ObservedSHAs[h]; exists {
				continue
			}
			if !evidenceDigest(h) || len(p.Profile.ObservedSHAs) >= maxArtifactHashes {
				blockers["artifact hash capacity or validity failed"] = true
				continue
			}
			p.Profile.ObservedSHAs[h] = struct{}{}
		}
		hours[w.Hour.Unix()] = true
		if ^uint64(0)-p.Profile.TotalEvents < w.Events {
			blockers["event count overflow"] = true
		} else {
			p.Profile.TotalEvents += w.Events
		}
		for _, pair := range []struct {
			dst map[string]struct{}
			src map[string]uint64
		}{{p.Profile.Endpoints, scoringEndpoints(&w)}, {p.Profile.Children, w.Children}, {p.Profile.FileWrites, w.FileWrites}, {p.Profile.Syscalls, w.Syscalls}} {
			for k := range pair.src {
				if len(k) == 0 || len(k) > 4096 {
					blockers["invalid observation feature size"] = true
					continue
				}
				if _, ok := pair.dst[k]; ok {
					continue
				}
				if len(pair.dst) >= maxProposalFeatures {
					blockers["proposal feature capacity exceeded"] = true
					continue
				}
				pair.dst[k] = struct{}{}
			}
		}
		return nil
	}
	if err := scanProposalHistory(ctx, dir, req.From, req.Until, visit); err != nil {
		return Proposal{}, err
	}
	if matched == 0 {
		return Proposal{}, fmt.Errorf("no observations for requested profile and interval")
	}
	if p.Profile.Binary == "" {
		return Proposal{}, fmt.Errorf("no admissible observations; start a clean observation interval")
	}
	p.Profile.TotalWindows = len(hours)
	if p.Profile.TotalEvents == 0 {
		blockers["no observed events"] = true
	}
	if p.Profile.Subject == nil || p.Profile.Subject.Application == "" || p.Profile.Subject.Version == "" || p.Profile.Subject.IdentitySource == "" {
		blockers["application, version and identity-source evidence required for new admission"] = true
	}
	if len(hours) < warmup+1 || p.Profile.LastSeen.Sub(p.Profile.FirstSeen) < time.Duration(warmup)*time.Hour {
		blockers["insufficient distinct clean observation hours"] = true
	}
	s.mu.RLock()
	requireAuth := s.cfg.RequireAuthenticatedIdentity
	s.mu.RUnlock()
	if requireAuth && !AuthenticatedSubject(p.Profile.Subject) {
		blockers["authenticated workload intent required"] = true
	}
	if target == "" {
		blockers["approval target unavailable"] = true
	}
	for b := range blockers {
		p.Blockers = append(p.Blockers, b)
	}
	sort.Strings(p.Blockers)
	p.EvidenceHash = hex.EncodeToString(evidence.Sum(nil))
	p.ID = proposalID(p)
	if raw, _ := json.Marshal(p); len(raw) > 512<<10 {
		return Proposal{}, fmt.Errorf("proposal snapshot exceeds 512 KiB")
	}
	if err := ctx.Err(); err != nil {
		return Proposal{}, err
	}
	if err := s.negativeRevisionUnchanged(negativeRevision); err != nil {
		return Proposal{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := lockBehaviorStore(dir, ".behavior-proposals.lock")
	if err != nil {
		return Proposal{}, err
	}
	defer unlock()
	if err := s.loadProposalsLocked(); err != nil {
		return Proposal{}, err
	}
	if s.incidents.Revision != incidentRevision || s.incidentErr != nil {
		return Proposal{}, fmt.Errorf("incident context changed during proposal scan")
	}
	if len(s.proposals.Records) >= maxProposals {
		return Proposal{}, fmt.Errorf("proposal capacity reached; archive through an audited migration")
	}
	next := s.proposals
	next.Records = append(append([]ProposalRecord(nil), next.Records...), ProposalRecord{Proposal: p})
	if err := s.saveProposalsLocked(next); err != nil {
		return Proposal{}, err
	}
	return cloneProposalRecord(ProposalRecord{Proposal: p}).Proposal, nil
}

// Aggregate JSONL scans have explicit decompressed-byte, line and file budgets.
// Exceeding a budget is an error, never a silently truncated candidate.
func scanProposalHistory(ctx context.Context, dir string, from, until time.Time, visit func([]byte) error) error {
	if err := ValidateEvidenceDirectory(dir); err != nil {
		return fmt.Errorf("proposal evidence custody: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	first, last := from.UTC().Format("2006-01-02"), until.Add(-time.Nanosecond).UTC().Format("2006-01-02")
	files := []string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || len(name) < 10 || name[:10] < first || name[:10] > last || (!strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz")) {
			continue
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("proposal history source is not a regular file")
		}
		files = append(files, filepath.Join(dir, name))
		if len(files) > 64 {
			return fmt.Errorf("proposal scan file budget exceeded")
		}
	}
	sort.Strings(files)
	remaining := int64(64 << 20)
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := openEvidenceFile(dir, filepath.Base(path), maxEvidenceFileBytes)
		if err != nil {
			return err
		}
		var reader io.Reader = f
		var gz *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			gz, err = gzip.NewReader(f)
			if err != nil {
				f.Close()
				return err
			}
			reader = gz
		}
		limited := &io.LimitedReader{R: reader, N: remaining + 1}
		scanner := bufio.NewScanner(limited)
		scanner.Buffer(make([]byte, 64<<10), 1<<20)
		for scanner.Scan() {
			if err = ctx.Err(); err != nil {
				break
			}
			raw := bytes.TrimSpace(scanner.Bytes())
			if len(raw) > 0 {
				if err = visit(raw); err != nil {
					break
				}
			}
		}
		used := remaining + 1 - limited.N
		remaining -= used
		if err == nil {
			err = scanner.Err()
		}
		if gz != nil {
			_ = gz.Close()
		}
		_ = f.Close()
		if remaining < 0 {
			return fmt.Errorf("proposal decompressed scan budget exceeded")
		}
		if err != nil {
			return err
		}
	}
	return nil
}
