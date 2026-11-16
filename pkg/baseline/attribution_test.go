package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
)

func attributedFixture(now time.Time) model.Event {
	e := model.NewEvent("ebpf.net", model.SeverityInfo)
	e.Time = now
	e.PID = 42
	e.CGroupID = 99
	e.Image = "app"
	e.Workload = &model.WorkloadContext{Authenticated: true, Organization: "org", Tenant: "tenant", Application: "shop", DeploymentDigest: "release", Generation: 1, Role: "web", Signer: "operator", ManifestHash: strings.Repeat("a", 64)}
	e.KernelIdentity = &model.KernelIdentity{Observed: true, BootID: "boot", StartBootNS: 10, EventBootNS: 20}
	return e
}
func TestSignedScopeOverridesRawLabelsWithoutInventingRequests(t *testing.T) {
	e := attributedFixture(time.Now().UTC())
	e.Tags = map[string]string{"app_id": "other", "tenant_id": "other", "deployment_digest": "forged", "route_template": "GET /admin", "phase": "maintenance", "module_id": "secrets"}
	s := SubjectFromEvent(e)
	if !AuthenticatedSubject(s) || s.Application != "shop" || s.Tenant != "tenant" || s.Version != "release" || s.Workflow != "" || s.Phase != "" || s.Module != "" {
		t.Fatalf("raw labels overrode scope: %+v", s)
	}
}
func TestUnknownHistoryCannotWarmUpOrBecomePermission(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	dir := t.TempDir()
	a := NewAggregator(Config{RequireAuthenticatedAttribution: true})
	raw := model.NewEvent("ebpf.net", model.SeverityInfo)
	raw.Time = now.Add(-3 * time.Hour)
	raw.Image = "app"
	raw.Tags["app_id"] = "guessed"
	a.Observe(raw)
	ws := a.FlushAll()
	if len(ws) != 1 || !ws[0].LearningExcluded || a.Stats().AttributionExcluded != 1 {
		t.Fatal("unknown observation lost or learned")
	}
	// Markerless pre-upgrade history is equally ineligible under strict policy.
	ws[0].LearningExcluded = false
	f, err := os.Create(filepath.Join(dir, raw.Time.Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(ws[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s := NewScorer(ScorerConfig{BaselineDir: dir, WarmupHours: 1, RequireAuthenticatedIdentity: true})
	if _, err := s.LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	if len(s.baselines) != 0 {
		t.Fatal("unknown history supplied initial trust")
	}
	v := s.Score(ws[0], now)
	if v == nil || !v.AttributionUnknown || !v.LearningFrozen || len(v.NewEndpoints) != 0 {
		t.Fatal("uncertainty became a behavioral anomaly or trust", v)
	}
	if err := s.WindowLearningAllowed(ws[0]); err == nil {
		t.Fatal("secondary learner bypassed attribution")
	}
	if err := s.SealApproved("root", "bypass"); err == nil {
		t.Fatal("unknown scope approved")
	}
}

func TestQualifiedProcessScopeCanBuildReviewedCandidate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	s := NewScorer(ScorerConfig{BaselineDir: t.TempDir(), WarmupHours: 1, RequireAuthenticatedIdentity: true})
	for _, ago := range []int{4, 2} {
		a := NewAggregator(Config{RequireAuthenticatedAttribution: true})
		e := attributedFixture(now.Add(-time.Duration(ago) * time.Hour))
		a.Observe(e)
		for _, w := range a.FlushAll() {
			if w.LearningExcluded {
				t.Fatal("qualified process scope rejected")
			}
			s.Score(w, now)
		}
	}
	r := s.Review()
	if !r.Ready {
		t.Fatal("qualified process candidate blocked", r.Blockers)
	}
	if err := s.SealReviewed("root", "reviewed process scope", r.Hash, []string{"startup"}); err != nil {
		t.Fatal(err)
	}
	restored := NewScorer(s.cfg)
	if _, err := restored.LoadBaseline(now); err != nil {
		t.Fatal(err)
	}
	if !restored.Review().Ready {
		t.Fatal(restored.Review().Blockers)
	}
}

func TestUnsafeHistoryDirectoryCannotQualifyReview(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux custody")
	}
	dir := t.TempDir()
	s := reviewedScorer(t)
	s.cfg.BaselineDir = dir
	if !s.Review().Ready {
		t.Fatal("safe fixture not ready", s.Review().Blockers)
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if s.Review().Ready {
		t.Fatal("unsafe history custody qualified approval")
	}
	if _, err := s.LoadBaseline(time.Now()); err == nil {
		t.Fatal("unsafe history directory read as trusted evidence")
	}
	if err := s.SealApproved("root", "bypass"); err == nil {
		t.Fatal("direct approval bypassed custody")
	}
}

func TestChildAttributionDoesNotAuthorizeUnobservedParentScope(t *testing.T) {
	a := NewAggregator(Config{RequireAuthenticatedAttribution: true})
	e := attributedFixture(time.Now().UTC())
	e.Comm = "child"
	e.Tags["parent_comm"] = "parent"
	e.Tags["parent_app_id"] = "shop"
	a.Observe(e)
	ws := a.FlushAll()
	if len(ws) != 2 {
		t.Fatal("derived parent observation lost", len(ws))
	}
	for _, w := range ws {
		if w.Binary == "parent" {
			if w.Subject != nil || !w.LearningExcluded {
				t.Fatal("child intent authenticated a guessed parent", w)
			}
		} else if w.LearningExcluded || !AuthenticatedSubject(w.Subject) {
			t.Fatal("child's independently bound scope lost")
		}
	}
}
func TestExcludedWindowWithoutReferenceDoesNotInventDeviations(t *testing.T) {
	s := NewScorer(ScorerConfig{})
	v := s.Score(&Window{Binary: "app", Hour: time.Now().UTC(), LearningExcluded: true, Endpoints: map[string]uint64{"observed": 1}}, time.Now())
	if v == nil || !v.ReferenceUnavailable || !v.LearningFrozen || len(v.NewEndpoints) != 0 || len(v.NewChildren) != 0 {
		t.Fatal("missing reference labeled anomaly", v)
	}
}
