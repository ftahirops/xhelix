package main

import (
	"fmt"
	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/model"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/config"
	"github.com/xhelix/xhelix/pkg/intel"
)

type baselineIntelligenceGate struct {
	requirements []intel.SourceRequirement
	manager      atomic.Pointer[intel.Manager]
}

func newBaselineIntelligenceGate(policy []config.RequiredIntelligenceSource) (*baselineIntelligenceGate, error) {
	g := &baselineIntelligenceGate{}
	for _, r := range policy {
		g.requirements = append(g.requirements, intel.SourceRequirement{Name: r.Name, MaxAge: r.MaxAge})
	}
	if err := intel.ValidateSourceRequirements(g.requirements); err != nil {
		return nil, err
	}
	return g, nil
}
func (g *baselineIntelligenceGate) Evidence() intel.AdmissionEvidence {
	return g.manager.Load().AdmissionEvidence(g.requirements)
}
func (g *baselineIntelligenceGate) Stamp() (string, error) {
	e := g.Evidence()
	if !e.Ready {
		return "", fmt.Errorf("required intelligence unavailable: %s", strings.Join(e.Blockers, "; "))
	}
	return e.Hash, nil
}
func (g *baselineIntelligenceGate) Check() error { _, err := g.Stamp(); return err }

func (g *baselineIntelligenceGate) PolicyHash() string { return g.Evidence().PolicyHash }
func (g *baselineIntelligenceGate) ForEvent(event model.Event) (baseline.LearningEvidence, error) {
	e := g.Evidence()
	if !e.Ready {
		return baseline.LearningEvidence{}, fmt.Errorf("required intelligence unavailable")
	}
	if !e.Required {
		return baseline.LearningEvidence{}, nil
	}
	first := event.Time
	if event.Execution != nil && event.Execution.Authenticated {
		if event.Execution.StartedAt.IsZero() || event.Execution.StartedAt.After(first) {
			return baseline.LearningEvidence{}, fmt.Errorf("invalid execution evidence interval")
		}
		first = event.Execution.StartedAt
	}
	if first.IsZero() || event.Time.After(time.Now().UTC()) {
		return baseline.LearningEvidence{}, fmt.Errorf("invalid observation evidence time")
	}
	for _, s := range e.Sources {
		if first.Before(s.QualifiedAt) || first.Before(s.ObservedAt) {
			return baseline.LearningEvidence{}, fmt.Errorf("source did not qualify the observation interval")
		}
	}
	return baseline.LearningEvidence{PolicyHash: e.PolicyHash, SourceHash: e.Hash}, nil
}

func (g *baselineIntelligenceGate) NegativeAdmission(indicators baseline.AdmissionIndicators) error {
	return g.manager.Load().CheckAdmission(indicators.SHA256, indicators.Destinations)
}
func (g *baselineIntelligenceGate) NegativeRevision() (uint64, error) {
	return g.manager.Load().NegativeRevision()
}
