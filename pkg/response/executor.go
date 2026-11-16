package response

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/xhelix/xhelix/pkg/decision"
	"github.com/xhelix/xhelix/pkg/model"
)

// Executor is the canonical consumer of decision.ActionPlan.
// Bridges the new planner output (pkg/decision) to the existing
// Engine backends (do* methods on Engine).
//
// Available actions share the Engine.do* backends with OnAlert. Unsupported
// actions are deferred explicitly. In particular, process suspension does not
// implement cgroup isolation. The walks order some effects differently; both
// attempt evidence first and require successful capture before process kill.
// See docs/RESPONSE_DUAL_PATH.md and equivalence_test.go.
//
// Why a separate type rather than expanding Engine: the existing
// Engine takes a model.Alert + a RuleID-keyed policy map. The new
// path takes an ActionPlan directly — no policy lookup, the planner
// already decided. Keeping them as siblings means the legacy
// OnAlert flow (rules-engine alerts) and the new Execute flow
// (planner-emitted plans) can coexist during the migration without
// either having to know about the other.
type Executor struct {
	Engine *Engine
	// Verifier is an optional independent read-back path. Nil means successful
	// backend calls remain explicitly unverified in the result.
	Verifier EffectVerifier

	// ResultSink, if set, is called once per Execute with the
	// recorded action outcomes. Lets the dispatcher push the
	// execution record into pkg/actionlog (transitions, audit).
	ResultSink func(*Result)

	// Stats
	plansExecuted   atomic.Int64
	actionsRun      atomic.Int64
	actionsDeferred atomic.Int64 // skipped because the backend isn't available
}

// Result records what Execute() actually did. Includes which
// actions ran, which were deferred (no backend), and any capability
// warnings already carried by the plan.
type Result struct {
	Failed []ActionFailure
	Error  string
	// Ran means backend-reported success; it is not a kernel effect receipt.
	PlanID    string
	LineageID uint64
	Tier      string          // requested tier, never proof of achieved containment
	Ran       []string        // action names that executed
	Deferred  []string        // action names skipped (no backend or unsupported)
	Warnings  []string        // copied from plan.CapabilityWarnings
	Effects   []EffectReceipt `json:"effects,omitempty"`
}

// NewExecutor wraps an Engine.
func NewExecutor(e *Engine) *Executor {
	return &Executor{Engine: e}
}

// Execute walks the plan's enabled actions in canonical order
// (matching ActionPlan.Actions()) and dispatches each to the
// matching Engine backend. The alert provides the Event +
// RuleID context the existing do* methods need.
//
// If the panic switch is armed, Execute logs and returns a Result
// with everything in Deferred — same semantics as OnAlert under
// panic.
func (x *Executor) Execute(ctx context.Context, plan *decision.ActionPlan, alert model.Alert) *Result {
	if plan == nil || x.Engine == nil {
		return nil
	}
	if !x.Engine.beginWork() {
		return nil
	}
	defer x.Engine.work.Done()
	x.plansExecuted.Add(1)
	res := &Result{
		PlanID:    plan.PlanID,
		LineageID: plan.LineageID,
		Tier:      plan.Tier,
		Warnings:  append([]string(nil), plan.CapabilityWarnings...),
	}
	for _, name := range plan.Actions() {
		res.Effects = append(res.Effects, EffectReceipt{PlanID: plan.PlanID, Action: name, State: EffectDeferred})
	}

	defer func() {
		x.actionsDeferred.Add(int64(len(res.Deferred)))
		if x.ResultSink != nil {
			x.ResultSink(res)
		}
	}()
	copy := *plan
	if copy.RuleID == "" {
		copy.RuleID = alert.RuleID
	}
	if copy.AlertID == "" {
		copy.AlertID = alert.Event.ID.String()
	}
	plan = &copy
	if plan.RuleID != alert.RuleID {
		res.Error = "action plan rule does not match alert provenance"
		res.Deferred = append(res.Deferred, plan.Actions()...)
		return res
	}
	if err := plan.Validate(); err != nil {
		res.Error = err.Error()
		res.Deferred = append(res.Deferred, plan.Actions()...)
		return res
	}
	if err := ctx.Err(); err != nil {
		res.Error = err.Error()
		res.Deferred = append(res.Deferred, plan.Actions()...)
		return res
	}
	if plan.HasExpired(time.Now()) {
		res.Error = "action plan expired"
		res.Deferred = append(res.Deferred, plan.Actions()...)
		return res
	}
	if x.Engine.panicSwitch != nil && x.Engine.panicSwitch.Armed() {
		// Defer everything — same posture as the OnAlert path.
		res.Deferred = append(res.Deferred, plan.Actions()...)
		return res
	}

	tags := alert.Event.Tags
	_, promoted := x.Engine.enforceRules[alert.RuleID]
	if (x.Engine.monitorMode && !promoted) || tags["baseline_observing"] == "true" {
		res.Deferred = append(res.Deferred, plan.Actions()...)
		res.Warnings = append(res.Warnings, "observe-only response gate")
		if x.Engine.webhook != nil {
			x.Engine.doWebhook(alert)
		}
		return res
	}
	if alert.Class != 1 && tags["baseline_known"] == "true" && x.Engine.baselineMayGate(alert.RuleID) {
		for _, action := range plan.Actions() {
			if action != "snapshot" && action != "memscan" {
				x.defer_(res, action)
			}
		}
		plan.Delay = 0
		plan.RequireStepUp = false
		plan.SuspendProcess = false
		plan.IsolateCgroup = false
		plan.BanRemoteIP = false
		plan.Tarpit = false
		plan.IsolateHost = false
		plan.RemediateFile = false
		plan.LockLocalUser = false
		plan.KillProcess = false
	}
	// Action order MUST match ActionPlan.Actions() — snapshot
	// FIRST (evidence preservation), kill_process LAST.
	snapshotOK := false
	if plan.Snapshot {
		snapshotOK = x.run(ctx, plan, alert, res, "snapshot", func() error { return x.Engine.doSnapshot(alert) })
	}
	if plan.Memscan {
		x.run(ctx, plan, alert, res, "memscan", func() error { return x.Engine.doMemScan(alert) })
	}
	if plan.Delay > 0 {
		// Soft-enforce: no backend yet. Record + defer.
		x.defer_(res, "delay")
	}
	if plan.RequireStepUp {
		x.defer_(res, "require_step_up")
	}
	if plan.SuspendProcess {
		x.run(ctx, plan, alert, res, "suspend_process", func() error { return x.Engine.doQuarantine(alert) })
	}
	if plan.IsolateCgroup {
		// SIGSTOP and an IP ban do not isolate a cgroup. Do not report a
		// stronger capability until an actual workload-scoped backend exists.
		x.defer_(res, "isolate_cgroup (backend unavailable)")
	}
	if plan.BanRemoteIP {
		x.run(ctx, plan, alert, res, "ban_remote_ip", func() error { return x.Engine.doNetBan(alert) })
	}
	if plan.Tarpit {
		// Tarpit backend will land in a follow-on (P-FT.15 / P-PS
		// integration). For now log it deferred so operators see
		// what the planner asked for vs what shipped.
		x.defer_(res, "tarpit (backend pending P-FT.15)")
	}
	if plan.IsolateHost {
		x.run(ctx, plan, alert, res, "isolate_host", func() error { return x.Engine.doHostQuarantine(alert) })
	}
	if plan.RemediateFile {
		x.run(ctx, plan, alert, res, "remediate_file", func() error { return x.Engine.doRemediate(alert) })
	}
	if plan.LockLocalUser {
		x.run(ctx, plan, alert, res, "lock_local_user", func() error { return x.Engine.doLockUser(alert) })
	}
	if plan.KillProcess {
		if !snapshotOK {
			x.defer_(res, "kill_process (snapshot did not complete)")
		} else {
			x.run(ctx, plan, alert, res, "kill_process", func() error { return x.Engine.doKill(alert) })
		}
	}

	// Webhook is not on ActionPlan — but the Engine ALWAYS sends a
	// webhook for the underlying alert when configured. Trigger it
	// here so the Execute path matches OnAlert observability.
	if x.Engine.webhook != nil {
		x.Engine.doWebhook(alert)
	}

	return res
}

func (x *Executor) run(ctx context.Context, plan *decision.ActionPlan, alert model.Alert, res *Result, name string, fn func() error) bool {
	receipt := x.effectReceipt(res, plan.PlanID, name)
	// Recheck between effects: evidence collection can take long enough for
	// cancellation, expiry or the operator panic switch to change.
	if err := ctx.Err(); err != nil {
		res.Error = err.Error()
		x.defer_(res, name)
		receipt.State, receipt.Reason = EffectDeferred, err.Error()
		return false
	}
	if plan.HasExpired(time.Now()) || (x.Engine.panicSwitch != nil && x.Engine.panicSwitch.Armed()) {
		x.defer_(res, name)
		receipt.State, receipt.Reason = EffectDeferred, "expired plan or response panic switch"
		return false
	}
	receipt.AttemptedAt = time.Now().UTC()

	if err := fn(); err != nil {
		if errors.Is(err, ErrBackendUnavailable) {
			x.defer_(res, name)
			receipt.State, receipt.Reason = EffectDeferred, err.Error()
		} else {
			res.Failed = append(res.Failed, ActionFailure{Action: name, Error: err.Error()})
			receipt.State, receipt.Reason = EffectFailed, err.Error()
		}
		return false
	}
	res.Ran = append(res.Ran, name)
	receipt.State = EffectBackendAccepted
	if x.Verifier == nil {
		receipt.Reason = "backend returned success; no independent effect verifier configured"
	} else if target := effectTarget(name, plan, alert); target == "" {
		receipt.State, receipt.Reason = EffectUncertain, "exact target binding unavailable for independent verification"
	} else if err := ctx.Err(); err != nil {
		receipt.State, receipt.Reason = EffectUncertain, err.Error()
	} else {
		verification, verifyErr := x.Verifier.VerifyEffect(ctx, plan, alert, name, target)
		if verifyErr != nil {
			receipt.State, receipt.Reason = EffectUncertain, verifyErr.Error()
		} else if err := verification.validate(plan.PlanID, name, receipt.AttemptedAt, time.Now()); err != nil || verification.Target != target {
			receipt.State = EffectUncertain
			if err != nil {
				receipt.Reason = err.Error()
			} else {
				receipt.Reason = "verifier evidence target does not match requested target"
			}
		} else {
			receipt.State = EffectVerified
			receipt.Target, receipt.Verifier, receipt.EvidenceID = target, verification.Verifier, verification.EvidenceID
			receipt.ObservedAt = verification.ObservedAt.UTC()
		}
	}
	x.actionsRun.Add(1)
	return true
}

func (x *Executor) effectReceipt(res *Result, planID, action string) *EffectReceipt {
	for i := range res.Effects {
		if res.Effects[i].PlanID == planID && res.Effects[i].Action == action {
			return &res.Effects[i]
		}
	}
	res.Effects = append(res.Effects, EffectReceipt{PlanID: planID, Action: action, State: EffectDeferred})
	return &res.Effects[len(res.Effects)-1]
}

// effectTarget binds verification to the object selected by the action. It
// deliberately refuses PID-only process checks because PID reuse can target
// an unrelated process before an independent read-back occurs.
func effectTarget(action string, plan *decision.ActionPlan, alert model.Alert) string {
	switch action {
	case "snapshot", "memscan", "suspend_process", "kill_process":
		if plan != nil && plan.ProcKey != "" {
			return "process:" + plan.ProcKey
		}
	case "ban_remote_ip":
		// Engine.doNetBan applies the alert's source address (src, then
		// src_ip), not dst_ip. Verification must name the exact object the
		// backend changed or a read-back of an unrelated destination could
		// falsely certify the action.
		src := alert.Event.Tags["src"]
		if src == "" {
			src = alert.Event.Tags["src_ip"]
		}
		if host, _, err := net.SplitHostPort(src); err == nil {
			src = host
		}
		if ip := net.ParseIP(src); ip != nil {
			return "network:src_ip:" + ip.String()
		}
	case "remediate_file":
		if alert.Event.Image != "" {
			return "file:image:" + alert.Event.Image
		}
	case "lock_local_user":
		return fmt.Sprintf("user:uid:%d", alert.Event.UID)
	case "isolate_host":
		if alert.Event.Host != "" {
			return "host:" + alert.Event.Host
		}
	}
	return ""
}

func (x *Executor) defer_(res *Result, name string) {
	res.Deferred = append(res.Deferred, name)
}

// ExecutorStats are observable counters for the Execute path.
type ExecutorStats struct {
	PlansExecuted   int64
	ActionsRun      int64
	ActionsDeferred int64
}

// Stats returns a snapshot of executor counters. Independent from
// Engine.Stats (which counts OnAlert dispatch).
func (x *Executor) Stats() ExecutorStats {
	return ExecutorStats{
		PlansExecuted:   x.plansExecuted.Load(),
		ActionsRun:      x.actionsRun.Load(),
		ActionsDeferred: x.actionsDeferred.Load(),
	}
}
