//go:build linux

package baseline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/tier"
)

func criticalEvidence(i int) string { return fmt.Sprintf("critical-item:%064x", i) }

// reviewedTierFixture is newTierFixture with a scorer that can verify
// signed incident releases.
func reviewedTierFixture(t *testing.T) (*tierFixture, func(id string) IncidentRelease) {
	t.Helper()
	f := newTierFixture(t)
	s, _, key := incidentFixture(t)
	f.scorer = s
	f.runner.Incidents = s
	return f, func(id string) IncidentRelease { return releaseFor(t, s, key, id) }
}

// Review fix 3: a flood of CRITICAL evidence never saturates the unit
// incident into the unreleasable overflow state.
func TestCriticalItemFloodStaysReleasable(t *testing.T) {
	s, _, key := incidentFixture(t)
	var inc LearningIncident
	for i := 0; i < 100; i++ {
		r, err := s.RestrictCriticalItem("nginx.service", criticalEvidence(i), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		inc = r
	}
	state, _ := s.IncidentState()
	if len(state.Records) != 1 || state.Records[0].EvidenceOverflow || inc.EvidenceOverflow {
		t.Fatalf("flood saturated or split the incident: %+v", state.Records)
	}
	if err := s.ReleaseLearningIncident(releaseFor(t, s, key, inc.ID)); err != nil {
		t.Fatalf("CRITICAL incident not releasable after a flood: %v", err)
	}
}

// Review fix 3: 100 distinct CRITICAL items of one reason class collapse to
// one evidence ID in one incident, which stays releasable.
func TestTierRunCriticalFloodCollapses(t *testing.T) {
	f, release := reviewedTierFixture(t)
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, day, fullSources)
	for i := 0; i < 100; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		w.NetOut[ip+"|443"] = dest(ip, 443, day, map[string]uint64{tier.FlagBeacon: 5})
	w.SignalSources = dnsFullSources
	}
	f.write(t, w)
	st := f.runner.Run(day.AddDate(0, 0, 1))
	if st.NewCritical != 100 || st.IncidentErrors != 0 {
		t.Fatalf("%+v", st)
	}
	state, _ := f.scorer.IncidentState()
	if len(state.Records) != 1 || len(state.Records[0].EvidenceIDs) != 1 || state.Records[0].EvidenceOverflow {
		t.Fatalf("incident %+v", state.Records)
	}
	if err := f.scorer.ReleaseLearningIncident(release(state.Records[0].ID)); err != nil {
		t.Fatal(err)
	}
}

func logRecords(t *testing.T, dir string) []tier.Record {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "items-*.jsonl"))
	var out []tier.Record
	for _, p := range m {
		fh, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var r tier.Record
			if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		fh.Close()
	}
	return out
}

// Review fix 4: a reviewed release of the unit incident lifts stickiness;
// an item that is still CRITICAL re-escalates into a NEW incident + alert;
// an item no longer CRITICAL re-tiers on current evidence.
func TestCriticalReleaseReescalatesWithNewIncident(t *testing.T) {
	f, release := reviewedTierFixture(t)
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, day, fullSources)
	w.NetOut["203.0.113.66|443"] = dest("203.0.113.66", 443, day, map[string]uint64{tier.FlagBeacon: 9}) // stays CRITICAL
	w.NetOut["198.51.100.10|443"] = dest("198.51.100.10", 443, day, nil)                                 // CRITICAL only while listed
	w.SignalSources = dnsFullSources
	f.write(t, w)
	f.bad["198.51.100.10"] = true
	now := day.AddDate(0, 0, 1)
	if st := f.runner.Run(now); st.NewCritical != 2 || st.Alerts != 2 {
		t.Fatalf("run1 %+v", st)
	}
	state, _ := f.scorer.IncidentState()
	if len(state.Records) != 1 {
		t.Fatalf("%+v", state.Records)
	}
	first := state.Records[0].ID
	f.bad["198.51.100.10"] = false
	// Sticky until released.
	if st := f.runner.Run(now.Add(time.Hour)); st.Counts["CRITICAL"] != 2 || st.Alerts != 0 {
		t.Fatalf("not sticky before release %+v", st)
	}
	if err := f.scorer.ReleaseLearningIncident(release(first)); err != nil {
		t.Fatal(err)
	}
	st := f.runner.Run(now.Add(2 * time.Hour))
	if st.Released != 2 || st.NewCritical != 1 || st.Alerts != 1 || st.IncidentErrors != 0 || st.Counts["CRITICAL"] != 1 {
		t.Fatalf("after release %+v", st)
	}
	state, _ = f.scorer.IncidentState()
	if len(state.Records) != 2 || state.Records[1].ID == first || !state.Records[1].ReleasedAt.IsZero() || state.Records[0].ReleasedAt.IsZero() {
		t.Fatalf("expected a NEW open incident after release: %+v", state.Records)
	}
	if err := f.scorer.UnitLearningAllowed(UnitSubject("nginx.service", testSHA), now.Add(3*time.Hour)); err == nil {
		t.Fatal("re-escalated CRITICAL did not restrict learning")
	}
	var released int
	for _, r := range logRecords(t, f.logDir) {
		if r.Change == tier.ChangeCriticalReleased && r.IncidentID == first {
			released++
		}
	}
	if released != 2 {
		t.Fatalf("critical_released records %d", released)
	}
	if st, _ := f.runner.Log.State("nginx.service", testSHA, "egress:198.51.100.10|443"); st.Tier == tier.Critical || st.CriticalSeq != 0 {
		t.Fatalf("released non-critical item still sticky %+v", st)
	}
	// Restart keeps the result; nothing re-alerts.
	l2, err := tier.OpenItemLog(f.logDir, tier.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r2 := &TierRunner{Dir: f.dir, Days: 14, Env: f.env, Log: l2, Incidents: f.scorer, Emit: func(a model.Alert) { f.alerts = append(f.alerts, a) }}
	if st := r2.Run(now.Add(4 * time.Hour)); st.Alerts != 0 || st.Records != 0 || st.Released != 0 {
		t.Fatalf("restart %+v", st)
	}
}

// Review fix 5 (runner level): the CRITICAL record pruned + restart => still
// CRITICAL, no re-alert, no spurious first_seen for it.
func TestTierRunCriticalSurvivesPruneRestart(t *testing.T) {
	f := newTierFixture(t)
	opt := tier.LogOptions{SegmentBytes: 2000, MaxTotalBytes: 6000}
	f.logDir = filepath.Join(f.dir, "tier2")
	l, err := tier.OpenItemLog(f.logDir, opt)
	if err != nil {
		t.Fatal(err)
	}
	f.runner.Log = l
	day := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	w := unitWindow("nginx.service", testSHA, day, fullSources)
	w.NetOut["203.0.113.66|443"] = dest("203.0.113.66", 443, day, map[string]uint64{tier.FlagBeacon: 9})
	w.SignalSources = dnsFullSources
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("10.0.1.%d", i+1)
		w.NetOut[ip+"|5432"] = dest(ip, 5432, day, nil)
	}
	f.write(t, w)
	if st := f.runner.Run(day.AddDate(0, 0, 1)); st.Alerts != 1 {
		t.Fatalf("%+v", st)
	}
	if v, _ := tier.Verify(f.logDir); !v.OK || !v.Pruned || v.FirstSeq <= 1 {
		t.Fatalf("CRITICAL record not pruned: %+v", v)
	}
	l2, err := tier.OpenItemLog(f.logDir, opt)
	if err != nil {
		t.Fatal(err)
	}
	n := len(f.alerts)
	r2 := &TierRunner{Dir: f.dir, Days: 14, Env: f.env, Log: l2, Incidents: f.scorer, Emit: func(a model.Alert) { f.alerts = append(f.alerts, a) }}
	st := r2.Run(day.AddDate(0, 0, 1).Add(time.Hour))
	if st.Alerts != 0 || len(f.alerts) != n || st.NewCritical != 0 || st.Counts["CRITICAL"] != 1 {
		t.Fatalf("restart after prune re-alerted / lost CRITICAL: %+v", st)
	}
	for _, r := range logRecords(t, f.logDir) {
		if r.Key == "egress:203.0.113.66|443" && r.Change == tier.ChangeFirstSeen {
			t.Fatalf("spurious first_seen for the CRITICAL item: seq %d", r.Seq)
		}
	}
}

// Review fix 6: the unit-scoped CRITICAL-item incident does not match
// unattributed subjects nor delete empty-application baselines; other
// incidents keep the conservative semantics.
func TestCriticalItemIncidentIgnoresUnattributedSubjects(t *testing.T) {
	s, _, _ := incidentFixture(t)
	now := time.Now().UTC().Truncate(time.Hour)
	s.cfg.MinFeatureClasses = 1
	s.Score(&Window{Binary: "legacy", Hour: now, Events: 10, Syscalls: map[string]uint64{"read": 10}}, now)
	if s.baselines["legacy"] == nil {
		t.Fatal("setup: no legacy baseline")
	}
	if _, err := s.RestrictCriticalItem("nginx.service", criticalEvidence(1), now); err != nil {
		t.Fatal(err)
	}
	if s.baselines["legacy"] == nil {
		t.Fatal("unit CRITICAL incident deleted an unattributed baseline")
	}
	for _, sub := range []*Subject{nil, {}, {Application: ""}} {
		if err := s.UnitLearningAllowed(sub, now); err != nil {
			t.Fatalf("unattributed subject %+v excluded by unit incident: %v", sub, err)
		}
	}
	if err := s.UnitLearningAllowed(UnitSubject("nginx.service", testSHA), now); err == nil {
		t.Fatal("unit itself not excluded")
	}
	if ids, _ := s.OpenLearningIncidentIDs(&Subject{}); len(ids) != 0 {
		t.Fatalf("unattributed subject listed under unit incident %v", ids)
	}
	// Other incidents unchanged: unattributed evidence is still excluded.
	if _, err := s.OpenLearningIncident(IncidentScope{Kind: "application", Application: "checkout"}, "detector:test", "reason", "alert:1"); err != nil {
		t.Fatal(err)
	}
	if err := s.UnitLearningAllowed(&Subject{}, now); err == nil {
		t.Fatal("ordinary application incident no longer covers unattributed subjects")
	}
}

// Review fix 10: the unit-scoped rule cannot enter through the org/tenant
// subject API.
func TestRestrictDetectedBehaviorRejectsCriticalItemRule(t *testing.T) {
	s, _, _ := incidentFixture(t)
	sub := detectedSubject()
	sub.Application = "shop.service"
	if _, err := s.RestrictDetectedBehavior(sub, CriticalItemRule, criticalEvidence(1), time.Now()); err == nil {
		t.Fatal("CriticalItemRule accepted through RestrictDetectedBehavior")
	}
	if st, _ := s.IncidentState(); len(st.Records) != 0 {
		t.Fatalf("incident created %+v", st.Records)
	}
}

// Review fix 10 regression: existing detector rules keep saturating into
// the audited-recovery state and keep covering unattributed subjects.
func TestExistingDetectorRulesStillSaturate(t *testing.T) {
	s, _, _ := incidentFixture(t)
	sub := detectedSubject()
	var inc LearningIncident
	for i := 0; i <= maxDetectedEvidence; i++ {
		r, err := s.RestrictDetectedBehavior(sub, "runtime.module_sensitive_access", detectorEvidence(i), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		inc = r
	}
	if !inc.EvidenceOverflow || len(inc.EvidenceIDs) != maxDetectedEvidence {
		t.Fatalf("existing rule semantics changed: overflow=%v n=%d", inc.EvidenceOverflow, len(inc.EvidenceIDs))
	}
	if err := s.UnitLearningAllowed(nil, time.Now()); err == nil {
		t.Fatal("existing rule no longer covers unattributed subjects")
	}
}

// Review fix 12: alert dedupe is an LRU (evicts at cap instead of losing
// dedupe for every new item).
func TestTierAlertDedupeLRUAtCap(t *testing.T) {
	n := 0
	r := &TierRunner{Emit: func(model.Alert) { n++ }}
	mk := func(i int) *TieredItem {
		return &TieredItem{Unit: "nginx.service", SHA256: testSHA, Kind: tier.KindEgress, Key: fmt.Sprintf("egress:k%d", i), Tier: tier.Critical}
	}
	for i := 0; i < tierMaxAlerted; i++ {
		r.alertOnce(mk(i), "")
	}
	if n != tierMaxAlerted {
		t.Fatalf("alerts %d", n)
	}
	extra := mk(tierMaxAlerted + 1)
	if !r.alertOnce(extra, "") || r.alertOnce(extra, "") {
		t.Fatal("item beyond the cap is not deduped")
	}
}
