package pipeline

import "github.com/xhelix/xhelix/pkg/model"

func (p *Pipeline) stampAttribution(e *model.Event) {
	if e.Tags == nil {
		e.Tags = map[string]string{}
	}
	a := model.AssessAttribution(*e)
	// Keep the assessment reason as derived metadata so an event that is
	// deliberately retained for detection still explains why it cannot
	// establish a normal baseline. This is diagnostic only: tags never grant
	// attribution or learning authority.
	e.Tags["attribution_source_integrity"] = a.SourceIntegrity
	e.Tags["attribution_fidelity"] = a.Fidelity
	e.Tags["attribution_confidence"] = a.Confidence
	delete(e.Tags, "attribution_reason")
	if a.Reason != "" {
		e.Tags["attribution_reason"] = a.Reason
	}
	e.Tags["attribution_scope_complete"] = "false"
	if a.ScopeComplete {
		e.Tags["attribution_scope_complete"] = "true"
	}
}
func (p *Pipeline) baselineFamiliarityAllowed(e model.Event) bool {
	// Legacy image keys have no tenant/version scope and cannot attenuate
	// authenticated application findings. Signed scoped envelopes are separate.
	if p.RequireAuthenticatedAttribution {
		return false
	}
	return e.Tags["learning_exclusion"] == "" && p.learningAllowed(e) == nil
}
