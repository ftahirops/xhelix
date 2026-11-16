package pipeline

import (
	"github.com/xhelix/xhelix/pkg/model"
	"github.com/xhelix/xhelix/pkg/source"
)

// AttributionHealthSnapshot reports whether file-mediated causal history is
// still complete enough to be used without qualification. A degraded file
// provenance cache prevents subsequent events from silently appearing fully
// learnable.
type AttributionHealthSnapshot struct {
	Healthy   bool                  `json:"healthy"`
	FileTaint source.FileTaintStats `json:"file_taint"`
}

// AttributionHealth returns the current causal-history health for this
// pipeline. Missing FileTaint is treated as unavailable rather than healthy.
func (p *Pipeline) AttributionHealth() AttributionHealthSnapshot {
	if p == nil || p.FileTaint == nil {
		return AttributionHealthSnapshot{Healthy: false}
	}
	stats := p.FileTaint.Stats()
	return AttributionHealthSnapshot{Healthy: stats.Health.Healthy, FileTaint: stats}
}

func (p *Pipeline) markFileTaintLoss(ev *model.Event, reason string) {
	if ev == nil {
		return
	}
	if ev.Tags == nil {
		ev.Tags = map[string]string{}
	}
	ev.Tags["file_taint_history_state"] = "incomplete"
	ev.Tags["causal_attribution_complete"] = "false"
	ev.Tags["causal_attribution_reason"] = "file_writer_provenance_unavailable"
	ev.Tags["learnable"] = "false"
	if reason != "" {
		ev.Tags["file_taint_loss_reason"] = reason
	}
	if ev.Tags["learning_exclusion"] == "" {
		ev.Tags["learning_exclusion"] = "file taint causal history incomplete"
	}
	delete(ev.Tags, "baseline_known")
}

func (p *Pipeline) markPersistentFileTaintLoss(ev *model.Event) {
	if p != nil && p.FileTaint != nil && p.FileTaint.HasLoss() {
		p.markFileTaintLoss(ev, "tracker previously evicted or rejected provenance")
	}
}
