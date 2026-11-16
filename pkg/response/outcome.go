package response

import (
	"context"
	"errors"
	"time"

	"github.com/xhelix/xhelix/pkg/decision"
	"github.com/xhelix/xhelix/pkg/model"
)

var (
	ErrBackendUnavailable = errors.New("response backend unavailable")
	ErrInvalidTarget      = errors.New("response target missing or invalid")
)

type ActionFailure struct {
	Action string `json:"action"`
	Error  string `json:"error"`
}

// EffectState distinguishes execution of a backend call from proof that the
// requested effect actually holds. BackendAccepted is never a prevention or
// achieved-effect claim.
type EffectState string

const (
	EffectDeferred        EffectState = "deferred"
	EffectFailed          EffectState = "failed"
	EffectBackendAccepted EffectState = "backend_accepted_unverified"
	EffectVerified        EffectState = "effect_independently_verified"
	EffectUncertain       EffectState = "effect_uncertain"
)

// EffectReceipt is an honest per-action record. Verified can only be set by a
// configured verifier that observes state independently after the backend
// returns. No default verifier is installed, so current deployments continue
// to report backend success as unverified.
type EffectReceipt struct {
	PlanID      string      `json:"plan_id"`
	Action      string      `json:"action"`
	State       EffectState `json:"state"`
	Target      string      `json:"target,omitempty"`
	AttemptedAt time.Time   `json:"attempted_at,omitempty"`
	ObservedAt  time.Time   `json:"observed_at,omitempty"`
	Verifier    string      `json:"verifier,omitempty"`
	EvidenceID  string      `json:"evidence_id,omitempty"`
	Reason      string      `json:"reason,omitempty"`
}

// EffectVerifier must query an independent observation surface, not echo the
// action backend's return value. The contract is enforced structurally by
// requiring verifier identity, evidence ID, timestamp and target binding.
type EffectVerifier interface {
	VerifyEffect(context.Context, *decision.ActionPlan, model.Alert, string, string) (EffectVerification, error)
}

type EffectVerification struct {
	PlanID     string
	Action     string
	Verified   bool
	Target     string
	Verifier   string
	EvidenceID string
	ObservedAt time.Time
}

func (v EffectVerification) validate(planID, action, expectedTarget string, attemptedAt, now time.Time) error {
	if !v.Verified || v.PlanID == "" || v.Action == "" || v.Target == "" || v.Verifier == "" || v.EvidenceID == "" || v.ObservedAt.IsZero() {
		return errors.New("effect verifier returned incomplete evidence")
	}
	if v.PlanID != planID || v.Action != action || expectedTarget == "" || v.Target != expectedTarget {
		return errors.New("effect verifier evidence is bound to a different plan, action, or target")
	}
	if attemptedAt.IsZero() || v.ObservedAt.Before(attemptedAt) || v.ObservedAt.After(now) {
		return errors.New("effect verifier observation time is outside the action interval")
	}
	if len(v.PlanID) > 256 || len(v.Action) > 128 || len(v.Target) > 1024 || len(v.Verifier) > 256 || len(v.EvidenceID) > 512 {
		return errors.New("effect verifier evidence exceeds limits")
	}
	return nil
}
