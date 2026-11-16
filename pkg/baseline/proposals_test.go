//go:build linux

package baseline

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func proposalFixture(t *testing.T) (*Scorer, ScorerConfig, ed25519.PrivateKey, ProposalRequest) {
	t.Helper()
	s, cfg, key := incidentFixture(t)
	s.cfg.RequireSignedApprovals = true
	cfg.RequireSignedApprovals = true
	now := time.Now().UTC().Truncate(time.Hour)
	subject := &Subject{Application: "checkout", Tenant: "tenant-a", Version: "release-2", IdentitySource: "declaration", Workflow: "request"}
	windows := []Window{}
	for i := 4; i >= 2; i-- {
		windows = append(windows, Window{Binary: "/usr/bin/php", Subject: subject, Hour: now.Add(-time.Duration(i) * time.Hour), Events: 10, Peers: map[string]uint64{"tcp://127.0.0.1:5432": 10}})
	}
	writeProposalHistory(t, cfg.BaselineDir, windows, false)
	return s, cfg, key, ProposalRequest{ProfileID: ProfileKey(&windows[0]), From: now.Add(-4 * time.Hour), Until: now.Add(-time.Hour), Reason: "review new release", EvidenceID: "recording:test"}
}

func writeProposalHistory(t *testing.T, dir string, windows []Window, compressed bool) {
	t.Helper()
	byDay := map[string][]Window{}
	for _, w := range windows {
		day := w.Hour.Format("2006-01-02")
		byDay[day] = append(byDay[day], w)
	}
	for day, ws := range byDay {
		suffix := ".jsonl"
		if compressed {
			suffix += ".gz"
		}
		f, err := os.Create(filepath.Join(dir, day+suffix))
		if err != nil {
			t.Fatal(err)
		}
		if compressed {
			gz := gzip.NewWriter(f)
			enc := json.NewEncoder(gz)
			for _, w := range ws {
				if err := enc.Encode(w); err != nil {
					t.Fatal(err)
				}
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			enc := json.NewEncoder(f)
			for _, w := range ws {
				if err := enc.Encode(w); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func approveProposal(t *testing.T, s *Scorer, key ed25519.PrivateKey, ids []string) error {
	t.Helper()
	r, err := s.ReviewAdmissions(nil, ids)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	a, err := SignAuthorization(Authorization{ProposalIDs: ids, Target: s.cfg.ApprovalTarget, Hash: r.Hash, Signer: "reviewer", Reason: "reviewed new workload", Workflows: []string{"startup", "request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		return err
	}
	return s.SealAuthorized(a)
}

func rejectProposal(t *testing.T, s *Scorer, key ed25519.PrivateKey, id string) ProposalRejection {
	t.Helper()
	revision, _, err := s.Proposals()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a, err := SignProposalRejection(ProposalRejection{Target: s.cfg.ApprovalTarget, ProposalID: id, StoreRevision: revision, Signer: "reviewer", Reason: "unexplained database access", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestProposalRequiresExplicitSignedAdmissionAndSurvivesRestart(t *testing.T) {
	s, cfg, key, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Blockers) != 0 || p.Profile.TotalWindows != 3 {
		t.Fatalf("unexpected blockers/support: %+v", p)
	}
	if s.Stats(time.Now()).Binaries != 0 {
		t.Fatal("proposal created active permissions")
	}
	_, statuses, err := s.Proposals()
	if err != nil || statuses[0].Status != "pending" {
		t.Fatal("proposal not pending", err)
	}
	// Neither caller mutation nor restart may change the immutable candidate.
	p.Profile.Endpoints["attacker"] = struct{}{}
	loaded := NewScorer(cfg)
	_, statuses, err = loaded.Proposals()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := statuses[0].Proposal.Profile.Endpoints["attacker"]; ok {
		t.Fatal("caller mutation entered proposal")
	}
	if proposalID(statuses[0].Proposal) != statuses[0].Proposal.ID {
		t.Fatal("detached API snapshot changed canonical proposal identity")
	}
	id := statuses[0].Proposal.ID
	if err := approveProposal(t, loaded, key, []string{id}); err != nil {
		t.Fatal(err)
	}
	active := NewScorer(cfg)
	if _, err := active.LoadBaseline(time.Now()); err != nil {
		t.Fatal(err)
	}
	_, statuses, err = active.Proposals()
	if err != nil || statuses[0].Status != "admitted" {
		t.Fatal("committed admission missing", err)
	}
	w := &Window{Binary: statuses[0].Proposal.Profile.Binary, Subject: statuses[0].Proposal.Profile.Subject, Hour: time.Now().UTC().Truncate(time.Hour), Peers: map[string]uint64{"tcp://127.0.0.1:5432": 1}}
	if v := active.Score(w, w.Hour); v != nil {
		t.Fatalf("approved endpoint rejected: %+v", v)
	}
	w.Peers = map[string]uint64{"tcp://198.51.100.9:443": 1}
	if v := active.Score(w, w.Hour); v == nil || len(v.NewEndpoints) != 1 {
		t.Fatal("unapproved destination became normal")
	}
	if active.RejectProposal(rejectProposal(t, active, key, id)) == nil {
		t.Fatal("rejection erased an active admission")
	}
}

func TestProposalSignedRejectionSurvivesRestartAndBlocksStaleApproval(t *testing.T) {
	s, cfg, key, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.ReviewAdmissions(nil, []string{p.ID})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a, err := SignAuthorization(Authorization{ProposalIDs: []string{p.ID}, Target: cfg.ApprovalTarget, Hash: r.Hash, Signer: "reviewer", Reason: "reviewed", Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	reject := rejectProposal(t, s, key, p.ID)
	tampered := reject
	tampered.Reason = "changed"
	if s.RejectProposal(tampered) == nil {
		t.Fatal("tampered rejection accepted")
	}
	if err := s.RejectProposal(reject); err != nil {
		t.Fatal(err)
	}
	if s.RejectProposal(reject) == nil {
		t.Fatal("rejection replay accepted")
	}
	if s.SealAuthorized(a) == nil {
		t.Fatal("stale approval overrode rejection")
	}
	loaded := NewScorer(cfg)
	_, statuses, err := loaded.Proposals()
	if err != nil || statuses[0].Status != "rejected" {
		t.Fatal("rejection lost on restart", err)
	}
	if err := approveProposal(t, loaded, key, []string{p.ID}); err == nil {
		t.Fatal("rejected proposal admitted after restart")
	}
}

func TestProposalFailureDoesNotFabricateAdmission(t *testing.T) {
	s, cfg, key, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.approvedPath(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := approveProposal(t, s, key, []string{p.ID}); err == nil {
		t.Fatal("failed approval write reported success")
	}
	_, statuses, err := s.Proposals()
	if err != nil || statuses[0].Status != "pending" || s.Stats(time.Now()).Binaries != 0 {
		t.Fatal("failed approval created permissions or accepted status", err)
	}
	if err := os.Remove(s.approvedPath()); err != nil {
		t.Fatal(err)
	}
	if err := approveProposal(t, s, key, []string{p.ID}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.proposalPath()); err != nil {
		t.Fatal(err)
	}
	loaded := NewScorer(cfg)
	if _, err := loaded.LoadBaseline(time.Now()); err == nil {
		t.Fatal("approval ignored missing proposal history")
	}
	if loaded.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("missing proposal history allowed learning")
	}
}

func TestProposalCannotHideExcludedHistoryOrSkipDistinctHours(t *testing.T) {
	s, _, _, req := proposalFixture(t)
	w := Window{Binary: "/usr/bin/php", Subject: &Subject{Application: "checkout", Tenant: "tenant-a", Version: "release-2", IdentitySource: "declaration", Workflow: "request"}, Hour: req.From, Events: 10, LearningExcluded: true, Peers: map[string]uint64{"attacker": 1}}
	excluded := []Window{w}
	for i := 1; i < 3; i++ {
		next := w
		next.Hour = req.From.Add(time.Duration(i) * time.Hour)
		excluded = append(excluded, next)
	}
	writeProposalHistory(t, s.cfg.BaselineDir, excluded, false)
	if _, err := s.BuildProposal(context.Background(), req, "local-root"); err == nil {
		t.Fatal("all-excluded observations created admissible proposal")
	}
	w.LearningExcluded = false
	writeProposalHistory(t, s.cfg.BaselineDir, []Window{w, w}, true)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Blockers) == 0 || p.Profile.TotalWindows != 1 {
		t.Fatal("duplicate hours counted as workflow coverage")
	}
	if _, err := s.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("blocked proposal accepted for review")
	}
}

func TestProposalBoundedCanceledAndCorruptHistoryDoesNotPublish(t *testing.T) {
	s, _, _, req := proposalFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.BuildProposal(ctx, req, "local-root"); err == nil {
		t.Fatal("canceled scan published proposal")
	}
	path := filepath.Join(s.cfg.BaselineDir, req.From.Format("2006-01-02")+".jsonl")
	if err := os.WriteFile(path, []byte("broken JSON\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuildProposal(context.Background(), req, "local-root"); err == nil {
		t.Fatal("corrupt history published proposal")
	}
	_, statuses, err := s.Proposals()
	if err != nil || len(statuses) != 0 {
		t.Fatal("failed scan changed proposal store", err)
	}
}

func TestProposalAdmissionAmbiguousCommitBlocksUntilAuthoritativeReload(t *testing.T) {
	s, cfg, key, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	s.checkpointWriter = func(path string, raw []byte) error {
		return replaceDurableWithSync(path, raw, func(string) error { return fmt.Errorf("simulated directory fsync failure") })
	}
	if err := approveProposal(t, s, key, []string{p.ID}); !errors.Is(err, ErrCheckpointAmbiguous) {
		t.Fatalf("ambiguous commit hidden: %v", err)
	}
	if s.Review().Ready || !s.Review().ApprovalBlocked || s.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("ambiguous commit permitted continued admission")
	}
	if s.Stats(time.Now()).Binaries != 0 {
		t.Fatal("failed acknowledgement published in-memory permissions")
	}
	// The rename did happen. A restart must validate and report the signed
	// committed state, rather than pretending the disk transaction rolled back.
	loaded := NewScorer(cfg)
	if _, err := loaded.LoadBaseline(time.Now()); err != nil {
		t.Fatal(err)
	}
	_, statuses, err := loaded.Proposals()
	if err != nil || statuses[0].Status != "admitted" {
		t.Fatal("authoritative reload lost committed signed receipt", err)
	}
}

func TestProposalCorruptionFailsClosedEvenWithRecomputedStoreHash(t *testing.T) {
	s, cfg, _, req := proposalFixture(t)
	if _, err := s.BuildProposal(context.Background(), req, "local-root"); err != nil {
		t.Fatal(err)
	}
	state := s.proposals
	state.Records[0].Proposal.Profile.Endpoints["tcp://198.51.100.9:443"] = struct{}{}
	state.Hash = proposalStoreHash(state)
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.proposalPath(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded := NewScorer(cfg)
	if loaded.Review().Ready || loaded.LearningAllowed(nil, time.Now()) == nil {
		t.Fatal("modified proposal resumed learning")
	}
	v := loaded.Score(&Window{Binary: "new", Hour: time.Now()}, time.Now())
	if v == nil || !v.LearningFrozen || loaded.Stats(time.Now()).Binaries != 0 {
		t.Fatal("corrupt proposal state trained scorer")
	}
}

func TestProposalCannotOutliveIncidentContext(t *testing.T) {
	s, _, key, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "confirmed incident", "alert:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("proposal admitted during incident")
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, r.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("pre-incident proposal reused after recovery")
	}
}

func TestProposalDoesNotPromoteCoarseNetworkCohorts(t *testing.T) {
	s, _, _, req := proposalFixture(t)
	for i := 0; i < 3; i++ {
		w := Window{Binary: "/usr/bin/php", Subject: &Subject{Application: "checkout", Tenant: "tenant-a", Version: "release-2", IdentitySource: "declaration", Workflow: "request"}, Hour: req.From.Add(time.Duration(i) * time.Hour), Events: 10, Endpoints: map[string]uint64{"203.0.113.0/16:443": 10}}
		path := filepath.Join(s.cfg.BaselineDir, w.Hour.Format("2006-01-02")+".jsonl")
		// Replace the fixture once per day, then append the remaining windows.
		flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
		if i == 0 || w.Hour.Format("2006-01-02") != req.From.Add(time.Duration(i-1)*time.Hour).Format("2006-01-02") {
			flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		}
		f, err := os.OpenFile(path, flags, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(f).Encode(w); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Blockers) == 0 {
		t.Fatal("CIDR cohort presented as exact destination capability")
	}
	if _, err := s.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("coarse peer proposal was admissible")
	}
}

func TestProposalRechecksCurrentAdmissionRequirements(t *testing.T) {
	s, cfg, _, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "local-root")
	if err != nil {
		t.Fatal(err)
	}
	cfg.WarmupHours = 24
	stricter := NewScorer(cfg)
	if _, err := stricter.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("proposal bypassed stronger observation requirements")
	}
	cfg.WarmupHours = 1
	cfg.IgnoreBinaries = map[string]bool{p.Profile.Binary: true}
	ignored := NewScorer(cfg)
	if _, err := ignored.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("admitted a profile the detector was configured to ignore")
	}
}
