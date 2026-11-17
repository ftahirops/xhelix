package baseline

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type postApprovalWindow struct {
	completed uint64
	ends      uint64
	events    uint64
}

// retainPostApprovalWindow admits one profile/hour without allocating a new
// profile map after the global entry budget is exhausted. Existing hours can
// still be updated to their most conservative duplicate-record maximum.
func retainPostApprovalWindow(coverage map[string]map[int64]postApprovalWindow, profile string, hour int64, candidate postApprovalWindow, entries, limit int) (int, bool) {
	byHour := coverage[profile]
	if byHour == nil {
		if entries >= limit {
			return entries, false
		}
		byHour = make(map[int64]postApprovalWindow)
		coverage[profile] = byHour
	}
	prior, exists := byHour[hour]
	if exists {
		if prior.ends < candidate.ends || (prior.ends == candidate.ends && (prior.completed < candidate.completed || prior.events > candidate.events)) {
			byHour[hour] = candidate
		}
		return entries, true
	}
	if entries >= limit {
		return entries, false
	}
	byHour[hour] = candidate
	return entries + 1, true
}

// replayPostApprovalWorkflowHistory restores clean workflow measurements
// without rebuilding or widening the approved permission envelope. It counts
// at most one record per profile/hour and uses the greatest completion-hour
// count for duplicate records, so file duplication cannot inflate coverage.
func (s *Scorer) replayPostApprovalWorkflowHistory(now time.Time, expectedHash string) error {
	s.mu.RLock()
	approvedAt := s.approvedAt
	s.mu.RUnlock()
	if approvedAt.IsZero() {
		return fmt.Errorf("approved profile has no approval time")
	}
	entries, err := os.ReadDir(s.cfg.BaselineDir)
	if err != nil {
		return fmt.Errorf("read baseline directory: %w", err)
	}
	cutoff := now.UTC().AddDate(0, 0, -s.cfg.LookbackDays).Format("2006-01-02")
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if len(name) < 10 || (!strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz")) || name[:10] < cutoff {
			continue
		}
		files = append(files, filepath.Join(s.cfg.BaselineDir, name))
	}
	sort.Strings(files)
	sealHour := approvedAt.UTC().Truncate(time.Hour)
	coverage := make(map[string]map[int64]postApprovalWindow)
	entriesCount := 0
	capacityExceeded := false
	for _, path := range files {
		if err := walkHistory(path, func(w Window) {
			if w.Hour.IsZero() || !w.Hour.After(sealHour) || w.Hour.After(now.UTC().Truncate(time.Hour)) || w.Binary == "" || s.cfg.IgnoreBinaries[w.Binary] || w.Subject == nil || w.Subject.Workflow == "" || w.RuntimeCoverage == nil {
				return
			}
			c := w.RuntimeCoverage
			if c.Version != 2 || c.Pending != 0 || c.Rejected || c.Completed == 0 || c.Completed > w.Events || c.SuccessfulEnds == 0 || c.SuccessfulEnds > c.Completed || c.SuccessfulEnds > w.Events || s.WindowLearningAllowed(&w) != nil {
				return
			}
			profile, ok := boundedProfileKey(&w, s.cfg.MaxStateKeyBytes)
			if !ok {
				return
			}
			hour := w.Hour.UTC().Truncate(time.Hour).Unix()
			candidate := postApprovalWindow{completed: c.Completed, ends: c.SuccessfulEnds, events: w.Events}
			var retained bool
			entriesCount, retained = retainPostApprovalWindow(coverage, profile, hour, candidate, entriesCount, maxWorkflowHourEntries)
			if !retained {
				capacityExceeded = true
			}
		}); err != nil {
			return fmt.Errorf("read %s: %w", filepath.Base(path), err)
		}
	}
	if capacityExceeded {
		return fmt.Errorf("post-approval workflow replay reached its bounded capacity")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.approvedHash != expectedHash || !s.approvedAt.Equal(approvedAt) {
		return fmt.Errorf("approved profile changed during workflow history replay")
	}
	profiles := make([]string, 0, len(coverage))
	for profile := range coverage {
		profiles = append(profiles, profile)
	}
	sort.Strings(profiles)
	for _, profile := range profiles {
		b := s.baselines[profile]
		if b == nil || b.subject == nil || b.subject.Workflow == "" {
			continue
		}
		hours := make([]int64, 0, len(coverage[profile]))
		for hour := range coverage[profile] {
			hours = append(hours, hour)
		}
		sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
		for _, hour := range hours {
			measured := coverage[profile][hour]
			if b.workflowHours != nil && b.workflowHours[hour] >= measured.ends {
				continue
			}
			if measured.events > ^uint64(0)-b.totalEvents || b.totalWindows == int(^uint(0)>>1) {
				return fmt.Errorf("profile %q post-approval event counters overflow", profile)
			}
			b.totalEvents += measured.events
			b.totalWindows++
			w := &Window{Binary: b.binary, Subject: b.subject, Hour: time.Unix(hour, 0).UTC(), Events: measured.events, RuntimeCoverage: &RuntimeCoverage{Version: 2, Completed: measured.completed, SuccessfulEnds: measured.ends}}
			if err := s.addPostApprovalWorkflowMeasurementLocked(profile, b, w); err != nil {
				return err
			}
		}
	}
	return nil
}
