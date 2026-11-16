package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
)

func registerBehaviorProposalAPI(server *localapi.Server, scorer *baseline.Scorer, emit func(model.Alert)) {
	list := func() (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		revision, statuses, err := scorer.Proposals()
		if err != nil {
			return nil, err
		}
		return struct {
			Target    string                    `json:"target"`
			Revision  uint64                    `json:"revision"`
			Proposals []baseline.ProposalStatus `json:"proposals"`
		}{scorer.Review().Target, revision, statuses}, nil
	}
	audit := func(rule, id string) {
		if emit == nil {
			return
		}
		ev := model.NewEvent("behavior.control", model.SeverityNotice)
		ev.Tags["proposal_id"] = id
		emit(model.Alert{Event: ev, RuleID: rule, Reason: "immutable behavior proposal changed; durable record contains rationale and evidence", Mode: model.ModeDetect, Action: "log", Class: 1})
	}
	server.RegisterHandler("behavior.proposals", func(_ context.Context, raw json.RawMessage) (any, error) {
		if len(raw) > 0 && string(raw) != "null" {
			var req struct{}
			if err := decodeBehaviorRequest(raw, &req); err != nil {
				return nil, err
			}
		}
		return list()
	})
	server.RegisterHandler("behavior.proposal.create", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		var req baseline.ProposalRequest
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		p, err := scorer.BuildProposal(ctx, req, "local-root")
		if err != nil {
			return nil, err
		}
		audit("behavior.proposal_created", p.ID)
		return p, nil
	})
	server.RegisterHandler("behavior.proposal.reject", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		var req struct {
			Authorization baseline.ProposalRejection `json:"authorization"`
		}
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := scorer.RejectProposal(req.Authorization); err != nil {
			return nil, err
		}
		audit("behavior.proposal_rejected", req.Authorization.ProposalID)
		return list()
	})
}
