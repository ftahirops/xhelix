package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
)

// These methods share the root-only local control socket. They manage learning
// admission, not process/firewall effects or XGenStack deployment enforcement.
func registerBehaviorIncidentAPI(server *localapi.Server, scorer *baseline.Scorer, emit func(model.Alert)) {
	state := func() (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		s, err := scorer.IncidentState()
		if err != nil {
			return nil, err
		}
		return struct {
			Target string                 `json:"target"`
			State  baseline.IncidentState `json:"state"`
		}{scorer.Review().Target, s}, nil
	}
	audit := func(rule, id string) {
		if emit == nil {
			return
		}
		ev := model.NewEvent("behavior.control", model.SeverityNotice)
		ev.Tags["incident_id"] = id
		emit(model.Alert{Event: ev, RuleID: rule, Reason: "learning restriction changed; persisted incident record contains authority and rationale", Mode: model.ModeDetect, Action: "log", Class: 1})
	}
	server.RegisterHandler("behavior.incidents", func(_ context.Context, raw json.RawMessage) (any, error) {
		if len(raw) > 0 && string(raw) != "null" {
			var req struct{}
			if err := decodeBehaviorRequest(raw, &req); err != nil {
				return nil, err
			}
		}
		return state()
	})
	server.RegisterHandler("behavior.incident.open", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		var req struct {
			Scope      baseline.IncidentScope `json:"scope"`
			Reason     string                 `json:"reason"`
			EvidenceID string                 `json:"evidence_id"`
		}
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := scorer.OpenLearningIncident(req.Scope, "local-root", req.Reason, req.EvidenceID)
		if err != nil {
			return nil, err
		}
		audit("behavior.incident_opened", r.ID)
		return state()
	})
	server.RegisterHandler("behavior.incident.release", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		var req struct {
			Authorization baseline.IncidentRelease `json:"authorization"`
		}
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := scorer.ReleaseLearningIncident(req.Authorization); err != nil {
			return nil, err
		}
		audit("behavior.incident_released", req.Authorization.IncidentID)
		return state()
	})
}
