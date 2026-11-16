//go:build linux

package baseline

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/intel"
)

func TestFrozenProposalRechecksCurrentNegativeIntelligence(t *testing.T) {
	for _, mode := range []string{"endpoint", "hash", "changed-scan", "clean"} {
		t.Run(mode, func(t *testing.T) {
			s, cfg, _, req := proposalFixture(t)
			m := intel.NewManager(nil, "", nil)
			s.cfg.NegativeAdmission = func(in AdmissionIndicators) error { return m.CheckAdmission(in.SHA256, in.Destinations) }
			s.cfg.NegativeRevision = m.NegativeRevision
			// The fixture's entire interval is exact loopback DB peers. No socket is used.
			if mode == "hash" {
				subject := &Subject{Application: "checkout", Tenant: "tenant-a", Version: "release-2", IdentitySource: "declaration", Workflow: "request"}
				windows := []Window{}
				for i := 0; i < 3; i++ {
					windows = append(windows, Window{Binary: "/usr/bin/php", Subject: subject, Hour: req.From.Add(time.Duration(i) * time.Hour), Events: 1, Peers: map[string]uint64{"tcp://127.0.0.1:5432": 1}, BinarySHAs: map[string]uint64{strings.Repeat("ab", 32): 1}})
				}
				writeProposalHistory(t, cfg.BaselineDir, windows, false)
			}
			if mode == "changed-scan" {
				check := s.cfg.NegativeAdmission
				once := false
				s.cfg.NegativeAdmission = func(in AdmissionIndicators) error {
					if !once {
						once = true
						m.AddStatic([]string{"192.0.2.7"})
					}
					return check(in)
				}
			}
			p, err := s.BuildProposal(context.Background(), req, "root")
			if mode == "changed-scan" {
				if err == nil {
					t.Fatal("proposal committed mixed catalog scan")
				}
				_, rows, listErr := s.Proposals()
				if listErr != nil || len(rows) != 0 {
					t.Fatal("failed scan persisted proposal", listErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Blockers) != 0 {
				t.Fatal(p.Blockers)
			}
			switch mode {
			case "endpoint":
				m.AddStatic([]string{"127.0.0.1"})
			case "hash":
				if _, err := m.AddApprovedSHA256([]string{strings.Repeat("ab", 32)}); err != nil {
					t.Fatal(err)
				}
			}
			_, err = s.ReviewAdmissions(nil, []string{p.ID})
			if (err == nil) != (mode == "clean") {
				t.Fatalf("%s proposal bypass: %v", mode, err)
			}
		})
	}
}
