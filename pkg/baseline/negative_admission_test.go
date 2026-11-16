package baseline

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/intel"
	"github.com/xhelix/xhelix/pkg/model"
)

func negativeScorer(t *testing.T) (*Scorer, *intel.Manager) {
	t.Helper()
	m := intel.NewManager(nil, "", nil)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, HysteresisN: 1, MinFeatureClasses: 1, NegativeAdmission: func(in AdmissionIndicators) error { return m.CheckAdmission(in.SHA256, in.Destinations) }, NegativeRevision: m.NegativeRevision})
	now := time.Now().UTC().Truncate(time.Hour)
	for _, ago := range []int{4, 2} {
		w := &Window{Binary: "app", Hour: now.Add(-time.Duration(ago) * time.Hour), Events: 1, Peers: map[string]uint64{"tcp://203.0.113.7:443": 1}, BinarySHAs: map[string]uint64{strings.Repeat("ab", 32): 1}}
		s.Score(w, now)
	}
	if !s.Review().Ready {
		t.Fatal(s.Review().Blockers)
	}
	return s, m
}
func TestLateIOCRejectsAllApprovalPathsAndKeepsCandidateDetached(t *testing.T) {
	for _, mode := range []string{"ip", "hash"} {
		t.Run(mode, func(t *testing.T) {
			s, m := negativeScorer(t)
			review := s.Review()
			if len(review.Binaries["app"].ObservedSHAs) != 1 {
				t.Fatal("observed hashes lost")
			}
			review.Binaries["app"].ObservedSHAs["mutated"] = struct{}{}
			if len(s.baselines["app"].artifactSHAs) != 1 {
				t.Fatal("review aliases trusted hash evidence")
			}
			if mode == "ip" {
				m.AddStatic([]string{"203.0.113.7"})
			} else {
				if _, err := m.AddApprovedSHA256([]string{strings.Repeat("ab", 32)}); err != nil {
					t.Fatal(err)
				}
			}
			if s.Review().Ready {
				t.Fatal("new negative intelligence did not block review")
			}
			if err := s.SealApproved("root", "bypass"); err == nil {
				t.Fatal("direct approval bypass")
			}
			if err := s.SealReviewed("root", "review", review.Hash, []string{"request"}); err == nil {
				t.Fatal("review approval bypass")
			}
			if err := s.MarkBenign("app", "endpoint", "tcp://198.51.100.7:443"); err == nil {
				t.Fatal("explicit admission bypass")
			}
			if _, ok := s.baselines["app"].endpoints["tcp://198.51.100.7:443"]; ok {
				t.Fatal("failed admission mutated candidate")
			}
			if _, err := os.Stat(s.approvedPath()); !os.IsNotExist(err) {
				t.Fatal("failed approval persisted")
			}
		})
	}
}
func TestNegativeEndpointRemovalCanRecoverReview(t *testing.T) {
	s, m := negativeScorer(t)
	m.AddStatic([]string{"203.0.113.7"})
	changes := []PermissionChange{{Binary: "app", Class: "endpoint", Operation: "remove", Value: "tcp://203.0.113.7:443"}}
	r, err := s.ReviewChanges(changes)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Ready {
		t.Fatal("removing bad permission retained obsolete blocker", r.Blockers)
	}
	if len(s.baselines["app"].endpoints) != 1 {
		t.Fatal("review mutated live permissions")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.RequireSignedApprovals = true
	s.cfg.ApprovalTarget = "fixture"
	s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
	r, err = s.ReviewChanges(changes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	grant, err := SignAuthorization(Authorization{Target: "fixture", Signer: "operator", Reason: "remove newly listed destination", Hash: r.Hash, Changes: changes, Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SealAuthorized(grant); err != nil {
		t.Fatal("reviewed negative removal could not commit", err)
	}
	if len(s.baselines["app"].endpoints) != 0 || len(s.baselines["app"].artifactSHAs) != 1 {
		t.Fatal("signed removal changed unrelated evidence")
	}
}
func TestSignedApprovalPersistsAndAuthenticatesObservedHashes(t *testing.T) {
	s, m := negativeScorer(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.RequireSignedApprovals = true
	s.cfg.ApprovalTarget = "fixture"
	s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
	now := time.Now().UTC()
	a, err := SignAuthorization(Authorization{Target: "fixture", Signer: "operator", Reason: "review", Hash: s.Review().Hash, Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkBenign("app", "endpoint", "tcp://198.51.100.7:443"); err == nil {
		t.Fatal("signed policy bypassed by direct feedback")
	}
	if err := s.SealAuthorized(a); err != nil {
		t.Fatal(err)
	}
	restored := NewScorer(s.cfg)
	if _, err := restored.LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	if len(restored.baselines["app"].artifactSHAs) != 1 {
		t.Fatal("reload lost executable hash evidence")
	}
	if _, err := m.AddApprovedSHA256([]string{strings.Repeat("ab", 32)}); err != nil {
		t.Fatal(err)
	}
	if restored.Review().Ready {
		t.Fatal("signed reload forgot late hash rejection")
	}
	// Existing signed state remains loadable, while new promotion is blocked.
	if _, err := NewScorer(s.cfg).LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.approvedPath())
	if err != nil {
		t.Fatal(err)
	}
	var p ApprovedProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	b := p.Binaries["app"]
	b.ObservedSHAs = map[string]struct{}{strings.Repeat("cd", 32): {}}
	p.Binaries["app"] = b
	p.Hash, err = profileHash(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.approvedPath(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewScorer(s.cfg).LoadBaseline(now); err == nil {
		t.Fatal("rehash forged signed artifact evidence")
	}
}
func TestHistoryRejectsLateIndicatorsAndCatalogChanges(t *testing.T) {
	for _, mode := range []string{"ip", "hash", "changed", "legacy", "clean"} {
		t.Run(mode, func(t *testing.T) {
			s, m := negativeScorer(t)
			s.baselines = map[string]*binaryBaseline{}
			now := time.Now().UTC().Truncate(time.Hour)
			h := now.Add(-4 * time.Hour)
			windows := []Window{{Binary: "app", Hour: h, Events: 1, Peers: map[string]uint64{"tcp://198.51.100.7:443": 1}, BinarySHAs: map[string]uint64{strings.Repeat("cd", 32): 1}}, {Binary: "app", Hour: h.Add(time.Hour), Events: 1, Peers: map[string]uint64{"tcp://203.0.113.7:443": 1}, BinarySHAs: map[string]uint64{strings.Repeat("ab", 32): 1}}}
			switch mode {
			case "ip":
				m.AddStatic([]string{"203.0.113.7"})
			case "hash":
				if _, err := m.AddApprovedSHA256([]string{strings.Repeat("ab", 32)}); err != nil {
					t.Fatal(err)
				}
			case "legacy":
				windows[1].Peers = nil
				windows[1].Endpoints = map[string]uint64{"203.0.0.0/16:443": 1}
			}
			f, err := os.Create(filepath.Join(s.cfg.BaselineDir, h.Format("2006-01-02")+".jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			enc := json.NewEncoder(f)
			for _, w := range windows {
				if err := enc.Encode(w); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "changed" {
				original := s.cfg.NegativeAdmission
				once := false
				s.cfg.NegativeAdmission = func(in AdmissionIndicators) error {
					if !once {
						once = true
						m.AddStatic([]string{"192.0.2.7"})
					}
					return original(in)
				}
			}
			_, err = s.LoadBaseline(now)
			if mode == "changed" {
				if err == nil || len(s.baselines) != 0 {
					t.Fatal("mixed-catalog history committed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if mode == "clean" {
				want = 2
			}
			if b := s.baselines["app"]; b == nil || b.totalWindows != want {
				t.Fatalf("%s invalid warmup support: %+v", mode, b)
			}
		})
	}
}
func TestObservedHashCapacityCannotTruncateIntoApproval(t *testing.T) {
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1000})
	now := time.Now().UTC().Truncate(time.Hour)
	for i := 0; i <= maxArtifactHashes; i++ {
		s.Score(&Window{Binary: "app", Hour: now.Add(time.Duration(i) * time.Hour), BinarySHAs: map[string]uint64{fmt.Sprintf("%064x", i): 1}}, now)
	}
	b := s.baselines["app"]
	if b == nil || !b.incomplete || len(b.artifactSHAs) != maxArtifactHashes {
		t.Fatal("artifact evidence silently truncated")
	}
	if s.Review().Ready {
		t.Fatal("truncated artifact evidence approved")
	}
}

func TestLateIOCRejectsSignedGrantAndPrePersistTransition(t *testing.T) {
	for _, mode := range []string{"before-review", "before-persist"} {
		t.Run(mode, func(t *testing.T) {
			s, m := negativeScorer(t)
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			s.cfg.RequireSignedApprovals = true
			s.cfg.ApprovalTarget = "fixture"
			s.cfg.ApprovalKeys = map[string]ed25519.PublicKey{"operator": pub}
			now := time.Now().UTC()
			a, err := SignAuthorization(Authorization{Target: "fixture", Signer: "operator", Reason: "review", Hash: s.Review().Hash, Workflows: []string{"request"}, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, key)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "before-review" {
				m.AddStatic([]string{"203.0.113.7"})
			} else {
				check := s.cfg.NegativeAdmission
				calls := 0
				s.cfg.NegativeAdmission = func(in AdmissionIndicators) error {
					calls++
					if calls == 2 {
						m.AddStatic([]string{"203.0.113.7"})
					}
					return check(in)
				}
			}
			if err := s.SealAuthorized(a); err == nil {
				t.Fatal("signed approval ignored late negative intelligence")
			}
			if s.approvedRevision != 0 || s.authorization != nil {
				t.Fatal("failed signed approval changed committed state")
			}
			if _, err := os.Stat(s.approvedPath()); !os.IsNotExist(err) {
				t.Fatal("failed signed approval persisted")
			}
		})
	}
}

func TestLateChildHashCannotBecomeParentPermission(t *testing.T) {
	m := intel.NewManager(nil, "", nil)
	cfg := ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, NegativeAdmission: func(in AdmissionIndicators) error { return m.CheckAdmission(in.SHA256, in.Destinations) }, NegativeRevision: m.NegativeRevision}
	a := NewAggregator(Config{})
	hash := strings.Repeat("ab", 32)
	now := time.Now().UTC().Truncate(time.Hour)
	for _, ago := range []int{4, 2} {
		e := model.NewEvent("proc.exec", model.SeverityInfo)
		e.Time = now.Add(-time.Duration(ago) * time.Hour)
		e.Image = "child"
		e.Comm = "child"
		e.Tags = map[string]string{"parent_comm": "parent", "exe_sha256": hash}
		a.Observe(e)
	}
	windows := a.FlushAll()
	sort.Slice(windows, func(i, j int) bool { return windows[i].Hour.Before(windows[j].Hour) })
	s := NewScorer(cfg)
	for _, w := range windows {
		s.Score(w, now)
		if w.Binary == "parent" {
			if len(w.BinarySHAs) != 0 || len(w.RelatedSHAs) != 1 {
				t.Fatal("child hash misrepresented parent identity")
			}
		}
	}
	if b := s.baselines["parent"]; b == nil || len(b.artifactSHAs) != 1 {
		t.Fatal("parent permission lost related child artifact")
	}
	if !s.Review().Ready {
		t.Fatal("clean parent/child candidate failed", s.Review().Blockers)
	}
	if _, err := m.AddApprovedSHA256([]string{hash}); err != nil {
		t.Fatal(err)
	}
	if s.Review().Ready {
		t.Fatal("late child artifact IOC bypassed parent permission review")
	}
	for _, w := range windows {
		if s.WindowLearningAllowed(w) == nil {
			t.Fatal("late child artifact bypassed historical admission")
		}
	}
	for _, w := range cohortWindows(windows) {
		if len(w.RelatedSHAs) != 0 {
			t.Fatal("related child artifact leaked to cohort")
		}
	}
}
func TestUnixLikeProtocolCannotHideNetworkDestination(t *testing.T) {
	s, m := negativeScorer(t)
	m.AddStatic([]string{"203.0.113.7"})
	for _, peer := range []string{"unix:://203.0.113.7:443", "unix://203.0.113.7:443", "tcp://[::ffff:203.0.113.7]:443"} {
		if s.binaryNegativeAllowed(ApprovedBinary{Endpoints: map[string]struct{}{peer: {}}}) == nil {
			t.Fatal("network destination hidden by peer encoding", peer)
		}
	}
	if err := s.binaryNegativeAllowed(ApprovedBinary{Endpoints: map[string]struct{}{"unix:/run/db.sock": {}}}); err != nil {
		t.Fatal("ordinary Unix peer rejected", err)
	}
}
