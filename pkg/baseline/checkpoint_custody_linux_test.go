//go:build linux

package baseline

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The JSON bytes remain valid in every fixture. Rejection must come from the
// opened object's custody rather than broken decoding, checksum or signature.
func unsafeCheckpointFixture(t *testing.T, path, mode string) func() {
	t.Helper()
	other := filepath.Join(t.TempDir(), "copy")
	switch mode {
	case "writable":
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
		}
	case "symlink":
		if err := os.Rename(path, other); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, path); err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(other, path); err != nil {
				t.Fatal(err)
			}
		}
	case "hardlink":
		if err := os.Link(path, other); err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			if err := os.Remove(other); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Fatal("unknown checkpoint custody fixture")
	return nil
}
func signedCustodyFixture(t *testing.T) *Scorer {
	t.Helper()
	s := reviewedScorer(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.RequireSignedApprovals = true
	s.cfg.ApprovalTarget = "test-host"
	s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
	now := time.Now().UTC()
	grant, err := SignAuthorization(Authorization{Target: "test-host", Signer: "operator", Reason: "reviewed workflow", Hash: s.Review().Hash, Workflows: []string{"startup"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SealAuthorized(grant); err != nil {
		t.Fatal(err)
	}
	return s
}
func TestValidSignedApprovalAtUnsafeObjectCannotQualify(t *testing.T) {
	for _, mode := range []string{"writable", "symlink", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			original := signedCustodyFixture(t)
			restore := unsafeCheckpointFixture(t, original.approvedPath(), mode)
			s := NewScorer(original.cfg)
			if _, err := s.LoadBaseline(time.Now()); err == nil {
				t.Fatal("unsafe but valid signed approval accepted")
			}
			if !s.approvalBlocked || s.Review().Ready || len(s.baselines) != 0 {
				t.Fatal("unsafe approval fell back to clean state")
			}
			s.Score(&Window{Binary: "untrusted", Hour: time.Now(), Events: 1}, time.Now())
			if _, ok := s.baselines["untrusted"]; ok {
				t.Fatal("unsafe approval restarted warmup")
			}
			restore()
			if _, err := s.LoadBaseline(time.Now()); err != nil {
				t.Fatal("restored valid signature/custody could not recover", err)
			}
			if s.approvedRevision != original.approvedRevision || s.approvedHash != original.approvedHash {
				t.Fatal("read hardening changed valid signed encoding")
			}
		})
	}
}
func TestUnsafeIncidentCheckpointCannotClearKnownRestriction(t *testing.T) {
	for _, mode := range []string{"writable", "symlink", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			writer, cfg, key := incidentFixture(t)
			active, err := writer.OpenLearningIncident(IncidentScope{Kind: "host"}, "root", "confirmed incident", "fixture:active")
			if err != nil {
				t.Fatal(err)
			}
			held := NewScorer(cfg)
			if held.LearningAllowed(nil, time.Now()) == nil {
				t.Fatal("fixture did not retain active restriction")
			}
			// A genuinely signed later release is valid JSON/authorization, but cannot
			// clear held state through an unsafe checkpoint object.
			if err := writer.ReleaseLearningIncident(releaseFor(t, writer, key, active.ID)); err != nil {
				t.Fatal(err)
			}
			restore := unsafeCheckpointFixture(t, writer.incidentPath(), mode)
			if _, err := held.LoadBaseline(time.Now()); err == nil {
				t.Fatal("unsafe incident checkpoint accepted")
			}
			if held.incidentErr == nil || held.incidents.Revision != 1 || len(held.incidents.Records) != 1 || !held.incidents.Records[0].ReleasedAt.IsZero() {
				t.Fatal("unsafe file reset known restriction")
			}
			if held.LearningAllowed(nil, time.Now()) == nil {
				t.Fatal("unsafe incident store became permissive")
			}
			fresh := NewScorer(cfg)
			if fresh.incidentErr == nil || fresh.LearningAllowed(nil, time.Now()) == nil {
				t.Fatal("unsafe store became an absent incident state")
			}
			restore()
			if held.LearningAllowed(nil, time.Now()) == nil {
				t.Fatal("custody repair silently cleared sticky incident failure")
			}
			valid := NewScorer(cfg)
			if err := valid.LearningAllowed(nil, time.Now()); err != nil {
				t.Fatal("valid signed release no longer reloads", err)
			}
		})
	}
}
func TestUnsafeProposalCheckpointCannotQualifyOrResetStickyFailure(t *testing.T) {
	for _, mode := range []string{"writable", "symlink", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			writer, cfg, _, request := proposalFixture(t)
			proposal, err := writer.BuildProposal(context.Background(), request, "root")
			if err != nil {
				t.Fatal(err)
			}
			restore := unsafeCheckpointFixture(t, writer.proposalPath(), mode)
			s := NewScorer(cfg)
			if s.proposalErr == nil {
				t.Fatal("unsafe proposal object parsed as trusted state")
			}
			if _, _, err := s.Proposals(); err == nil {
				t.Fatal("unsafe proposals became clean queue")
			}
			if _, err := s.ReviewAdmissions(nil, []string{proposal.ID}); err == nil {
				t.Fatal("unsafe frozen proposal qualified")
			}
			if _, err := s.LoadBaseline(time.Now()); err == nil {
				t.Fatal("unsafe proposal store allowed history rebuild")
			}
			restore()
			if _, _, err := s.Proposals(); err == nil {
				t.Fatal("metadata repair silently reset sticky proposal failure")
			}
			valid := NewScorer(cfg)
			_, records, err := valid.Proposals()
			if err != nil || len(records) != 1 || records[0].Proposal.ID != proposal.ID {
				t.Fatal("valid proposal encoding no longer loads", err)
			}
		})
	}
}
func TestAbsentCheckpointsRemainAbsentWithoutInventingApproval(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir()})
	if s.incidentErr != nil || s.proposalErr != nil {
		t.Fatal("missing initial checkpoint became corruption")
	}
	if _, err := s.LoadBaseline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if s.approvedRevision != 0 || s.approvalBlocked || len(s.baselines) != 0 {
		t.Fatal("missing approval invented authority")
	}
}
