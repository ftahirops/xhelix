//go:build linux

package baseline

import (
	"context"
	"testing"
	"time"
)

func TestPostApprovalCoverageBudgetDoesNotAllocateOverflowProfiles(t *testing.T) {
	coverage := make(map[string]map[int64]postApprovalWindow)
	entries := 0
	var retained bool
	entries, retained = retainPostApprovalWindow(coverage, "profile-a", 1, postApprovalWindow{completed: 1, ends: 1, events: 2}, entries, 2)
	if !retained || entries != 1 {
		t.Fatalf("first profile-hour was not admitted: entries=%d retained=%v", entries, retained)
	}
	entries, retained = retainPostApprovalWindow(coverage, "profile-a", 1, postApprovalWindow{completed: 1, ends: 2, events: 3}, entries, 2)
	if !retained || entries != 1 || coverage["profile-a"][1].ends != 2 {
		t.Fatalf("duplicate profile-hour was not merged: entries=%d coverage=%v", entries, coverage)
	}
	entries, retained = retainPostApprovalWindow(coverage, "profile-b", 2, postApprovalWindow{completed: 1, ends: 1, events: 2}, entries, 2)
	if !retained || entries != 2 {
		t.Fatalf("second profile-hour was not admitted: entries=%d retained=%v", entries, retained)
	}
	if _, retained = retainPostApprovalWindow(coverage, "overflow-profile", 3, postApprovalWindow{completed: 1, ends: 1, events: 2}, entries, 2); retained {
		t.Fatal("profile-hour beyond cap was admitted")
	}
	if len(coverage) != 2 || len(coverage["overflow-profile"]) != 0 {
		t.Fatalf("overflow allocated uncharged profile state: profiles=%d overflow=%v", len(coverage), coverage["overflow-profile"])
	}
	if _, retained = retainPostApprovalWindow(coverage, "profile-a", 1, postApprovalWindow{completed: 2, ends: 3, events: 4}, entries, 2); !retained {
		t.Fatal("existing admitted profile-hour could not be reconciled at capacity")
	}
}

func TestRuntimeHistoryAndProposalRequireCompletedLifecycleEvidence(t *testing.T) {
	for _, mode := range []string{"complete", "pending", "legacy", "rejected", "v1-complete"} {
		t.Run(mode, func(t *testing.T) {
			s, cfg, _, req := proposalFixture(t)
			var windows []Window
			for i := 4; i >= 2; i-- {
				hour := time.Now().UTC().Truncate(time.Hour).Add(-time.Duration(i) * time.Hour)
				a := NewAggregator(Config{})
				begin := coverageEvent("begin", "one", hour)
				begin.Tags["app_identity_source"] = "signed_intent"
				op := coverageEvent("operation", "one", hour)
				op.Tags["app_identity_source"] = "signed_intent"
				end := coverageEvent("end", "one", hour)
				end.Tags["app_identity_source"] = "signed_intent"
				a.Observe(begin)
				a.Observe(op)
				a.Observe(end)
				w := a.FlushAll()[0]
				// Retain one clean hour so a rejected candidate can still expose blockers.
				if i != 4 {
					switch mode {
					case "pending":
						w.RuntimeCoverage = &RuntimeCoverage{Version: 1, Pending: 1}
					case "legacy":
						w.RuntimeCoverage = nil
					case "rejected":
						w.RuntimeCoverage = &RuntimeCoverage{Version: 1, Completed: 1, Rejected: true}
					case "v1-complete":
						w.RuntimeCoverage = &RuntimeCoverage{Version: 1, Completed: 1}
					}
				}
				windows = append(windows, *w)
			}
			writeProposalHistory(t, cfg.BaselineDir, windows, false)
			fresh := NewScorer(cfg)
			if _, err := fresh.LoadBaseline(time.Now()); err != nil {
				t.Fatal(err)
			}
			b := fresh.baselines[ProfileKey(&windows[0])]
			if b == nil {
				t.Fatal("clean hour lost")
			}
			want := 1
			if mode == "complete" {
				want = 3
			}
			if b.totalWindows != want {
				t.Fatalf("%s history trained %d windows, want %d", mode, b.totalWindows, want)
			}
			req.ProfileID = ProfileKey(&windows[0])
			p, err := s.BuildProposal(context.Background(), req, "root")
			if err != nil {
				t.Fatal(err)
			}
			if p.Profile.TotalWindows != want {
				t.Fatal("proposal inflated clean support", p.Profile.TotalWindows)
			}
			if (len(p.Blockers) == 0) != (mode == "complete") {
				t.Fatalf("%s proposal admission incorrect: %v", mode, p.Blockers)
			}
		})
	}
}
