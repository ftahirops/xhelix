//go:build linux

package baseline

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestProposalRequiresHistoricalSourcePolicy(t *testing.T) {
	for _, mode := range []string{"clean", "missing", "wrong", "changed", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			s, cfg, _, req := proposalFixture(t)
			policy := strings.Repeat("a", 64)
			s.cfg.RequiredEvidencePolicy = policy
			s.cfg.EvidenceStamp = func() (string, error) { return strings.Repeat("b", 64), nil }
			subject := &Subject{Application: "checkout", Tenant: "tenant-a", Version: "release-2", IdentitySource: "declaration", Workflow: "request"}
			windows := []Window{}
			for i := 0; i < 3; i++ {
				h := req.From.Add(time.Duration(i) * time.Hour)
				w := evidenceFixture(h, policy)
				w.Binary = "/usr/bin/php"
				w.Subject = subject
				w.Peers = map[string]uint64{"tcp://127.0.0.1:5432": 1}
				if i > 0 {
					switch mode {
					case "missing":
						w.LearningEvidence = nil
					case "wrong":
						w.LearningEvidence.PolicyHash = strings.Repeat("c", 64)
					case "rejected":
						w.LearningEvidence.Rejected = true
					}
				}
				windows = append(windows, *w)
			}
			writeProposalHistory(t, cfg.BaselineDir, windows, false)
			p, err := s.BuildProposal(context.Background(), req, "root")
			if err != nil {
				t.Fatal(err)
			}
			if p.RequiredEvidencePolicy != policy {
				t.Fatal("proposal lost policy binding")
			}
			clean := mode == "clean" || mode == "changed"
			if (len(p.Blockers) == 0) != clean {
				t.Fatalf("%s admission mismatch: %v", mode, p.Blockers)
			}
			if mode == "changed" {
				s.cfg.RequiredEvidencePolicy = strings.Repeat("c", 64)
			}
			_, err = s.ReviewAdmissions(nil, []string{p.ID})
			if (err == nil) != (mode == "clean") {
				t.Fatalf("%s immutable proposal bypass: %v", mode, err)
			}
		})
	}
}
func TestOldProposalCannotBypassNewRequiredSourcePolicy(t *testing.T) {
	s, _, _, req := proposalFixture(t)
	p, err := s.BuildProposal(context.Background(), req, "root")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Blockers) != 0 {
		t.Fatal(p.Blockers)
	}
	s.cfg.RequiredEvidencePolicy = strings.Repeat("a", 64)
	s.cfg.EvidenceStamp = func() (string, error) { return strings.Repeat("b", 64), nil }
	if _, err := s.ReviewAdmissions(nil, []string{p.ID}); err == nil {
		t.Fatal("old markerless proposal admitted after policy change")
	}
}
