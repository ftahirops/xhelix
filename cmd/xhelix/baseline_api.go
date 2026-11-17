package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/xhelix/xhelix/pkg/baseline"
	"github.com/xhelix/xhelix/pkg/localapi"
	"github.com/xhelix/xhelix/pkg/model"
)

// Registered only on the root-only daemon socket. Actor identity is supplied
// by this authenticated boundary, never taken from caller JSON.
type behaviorApprovalAnchorFunc func(context.Context, string, string, string, string) (baseline.RemoteApprovalAnchor, error)

func registerBehaviorBaselineAPI(server *localapi.Server, scorer *baseline.Scorer, health func() error, emit func(model.Alert), sealBarrier func(func() error) error, anchorApproval behaviorApprovalAnchorFunc, incidentControl ...*baseline.Scorer) {
	control := scorer
	if len(incidentControl) > 0 {
		control = incidentControl[0]
	}
	registerBehaviorIncidentAPI(server, control, emit)
	registerBehaviorProposalAPI(server, scorer, emit)
	server.RegisterHandler("behavior.review", func(_ context.Context, raw json.RawMessage) (any, error) {
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		var req struct {
			Changes     []baseline.PermissionChange `json:"changes"`
			ProposalIDs []string                    `json:"proposal_ids"`
		}
		if len(raw) > 0 && string(raw) != "null" {
			if err := decodeBehaviorRequest(raw, &req); err != nil {
				return nil, err
			}
		}
		review, err := scorer.ReviewAdmissions(req.Changes, req.ProposalIDs)
		if err != nil {
			return nil, err
		}
		if health == nil {
			review.Ready = false
			review.Blockers = append(review.Blockers, "sensor coverage gate unavailable")
		} else if err := health(); err != nil {
			review.Ready = false
			review.Blockers = append(review.Blockers, err.Error())
		}
		return review, nil
	})
	server.RegisterHandler("behavior.seal", func(ctx context.Context, raw json.RawMessage) (any, error) {
		if sealBarrier == nil {
			return nil, fmt.Errorf("secret-taint admission barrier unavailable")
		}
		var result any
		var req struct {
			Hash          string                  `json:"hash"`
			Reason        string                  `json:"reason"`
			Workflows     []string                `json:"workflows"`
			Authorization *baseline.Authorization `json:"authorization,omitempty"`
		}
		if err := decodeBehaviorRequest(raw, &req); err != nil {
			return nil, err
		}
		if scorer == nil {
			return nil, fmt.Errorf("behavior scorer disabled")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if health == nil {
			return nil, fmt.Errorf("sensor coverage gate unavailable")
		}
		if err := health(); err != nil {
			return nil, err
		}
		actor, reason, candidateHash, signature := "local-root", req.Reason, req.Hash, ""
		var preflightErr error
		if req.Authorization != nil {
			actor = "signer:" + req.Authorization.Signer
			reason = req.Authorization.Reason
			candidateHash = req.Authorization.Hash
			signature = req.Authorization.Signature
			preflightErr = scorer.ValidateAuthorization(*req.Authorization)
		} else {
			preflightErr = scorer.ValidateReviewed(actor, reason, candidateHash, req.Workflows)
		}
		if preflightErr != nil {
			return nil, preflightErr
		}
		var remoteAnchor *baseline.RemoteApprovalAnchor
		if anchorApproval != nil {
			anchor, err := anchorApproval(ctx, candidateHash, actor, reason, signature)
			if err != nil {
				return nil, fmt.Errorf("remote behavior approval anchor failed: %w", err)
			}
			remoteAnchor = &anchor
		}
		seal := func() error {
			if scorer == nil {
				return fmt.Errorf("behavior scorer disabled")
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := health(); err != nil {
				return err
			}
			var sealErr error
			if req.Authorization != nil {
				if remoteAnchor != nil {
					sealErr = scorer.SealAuthorizedWithRemoteAnchor(*req.Authorization, remoteAnchor)
				} else {
					sealErr = scorer.SealAuthorized(*req.Authorization)
				}
			} else {
				if remoteAnchor != nil {
					sealErr = scorer.SealReviewedWithRemoteAnchor(actor, reason, candidateHash, req.Workflows, remoteAnchor)
				} else {
					sealErr = scorer.SealReviewed(actor, reason, candidateHash, req.Workflows)
				}
			}
			if sealErr != nil {
				return sealErr
			}
			review := scorer.Review()
			if emit != nil {
				ev := model.NewEvent("behavior.control", model.SeverityNotice)
				ev.Tags["approval_hash"] = review.ApprovedHash
				if review.ApprovalReceipt != nil {
					ev.Tags["approval_receipt_hash"] = review.ApprovalReceipt.Hash
				}
				ev.Tags["actor"] = actor
				ev.Tags["reason"] = reason
				emit(model.Alert{Event: ev, RuleID: "behavior.profile_approved", Reason: "reviewed behavior profile sealed", Mode: model.ModeDetect, Action: "log", Class: 3})
			}
			result = review
			return nil
		}
		err := sealBarrier(seal)
		return result, err
	})
}

// Machine identity is a target binding, not hardware attestation. Missing
// identity prevents approval instead of substituting a shared default target.
func behaviorApprovalTarget() string {
	raw, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(raw))
	if len(id) != 32 {
		return ""
	}
	return "machine:" + id
}

func decodeBehaviorRequest(raw json.RawMessage, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing request data")
	}
	return nil
}
