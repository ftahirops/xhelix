package response

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/xhelix/xhelix/pkg/decision"
	"github.com/xhelix/xhelix/pkg/enforce"
	"github.com/xhelix/xhelix/pkg/model"
)

type effectVerifierFunc func(context.Context, *decision.ActionPlan, model.Alert, string, string) (EffectVerification, error)

func (f effectVerifierFunc) VerifyEffect(ctx context.Context, p *decision.ActionPlan, a model.Alert, action, target string) (EffectVerification, error) {
	return f(ctx, p, a, action, target)
}

type snapshotFunc func(int, string, string) (string, error)

func (f snapshotFunc) Capture(pid int, comm, rule string) (string, error) {
	return f(pid, comm, rule)
}

func TestExecutorUnavailableAndFailedAreNotSuccess(t *testing.T) {
	for _, unavailable := range []bool{true, false} {
		t.Run(map[bool]string{true: "unavailable", false: "failed"}[unavailable], func(t *testing.T) {
			e := New(Config{})
			if !unavailable {
				e.snapshotter = snapshotFunc(func(int, string, string) (string, error) {
					return "", errors.New("evidence disk full")
				})
			}
			x := NewExecutor(e)
			callbacks := 0
			x.ResultSink = func(*Result) { callbacks++ }
			r := x.Execute(context.Background(), &decision.ActionPlan{PlanID: "p", Snapshot: true}, mkAlert())
			if len(r.Ran) != 0 || callbacks != 1 {
				t.Fatalf("false success or missing audit: %+v callbacks=%d", r, callbacks)
			}
			if unavailable && (!containsAction(r.Deferred, "snapshot") || x.Stats().ActionsDeferred != 1) {
				t.Fatalf("unavailable backend not deferred: %+v", r)
			}
			if !unavailable && (len(r.Failed) != 1 || r.Failed[0].Action != "snapshot") {
				t.Fatalf("backend error discarded: %+v", r)
			}
			if len(r.Effects) != 1 || (unavailable && r.Effects[0].State != EffectDeferred) || (!unavailable && r.Effects[0].State != EffectFailed) {
				t.Fatalf("effect receipt does not reflect backend outcome: %+v", r.Effects)
			}
		})
	}
}

func TestExecutorSeparatesBackendAcceptanceFromVerifiedEffect(t *testing.T) {
	e, _, _, _, _, _ := newTestEngine(t)
	plan := &decision.ActionPlan{PlanID: "verified-plan", Snapshot: true, ProcKey: "pid=41:start=9001"}
	alert := mkAlert()
	var called bool
	x := NewExecutor(e)
	x.Verifier = effectVerifierFunc(func(_ context.Context, gotPlan *decision.ActionPlan, gotAlert model.Alert, action, target string) (EffectVerification, error) {
		called = true
		if gotPlan.PlanID != plan.PlanID || gotAlert.Event.ID != alert.Event.ID || action != "snapshot" || target != "process:pid=41:start=9001" {
			t.Fatalf("verifier received wrong action binding: %s %s", action, target)
		}
		return EffectVerification{PlanID: plan.PlanID, Action: action, Verified: true, Target: target, Verifier: "proc-readback", EvidenceID: "readback-1", ObservedAt: time.Now()}, nil
	})
	r := x.Execute(context.Background(), plan, alert)
	if !called || len(r.Effects) != 1 || r.Effects[0].State != EffectVerified || r.Effects[0].EvidenceID != "readback-1" {
		t.Fatalf("independent verification not represented: %+v", r)
	}
}

func TestExecutorRejectsMismatchedEffectVerificationTarget(t *testing.T) {
	e, _, _, _, _, _ := newTestEngine(t)
	x := NewExecutor(e)
	x.Verifier = effectVerifierFunc(func(_ context.Context, plan *decision.ActionPlan, _ model.Alert, action, _ string) (EffectVerification, error) {
		return EffectVerification{PlanID: plan.PlanID, Action: action, Verified: true, Target: "process:other", Verifier: "proc-readback", EvidenceID: "wrong-object", ObservedAt: time.Now()}, nil
	})
	r := x.Execute(context.Background(), &decision.ActionPlan{PlanID: "p", Snapshot: true, ProcKey: "pid=41:start=9001"}, mkAlert())
	if len(r.Effects) != 1 || r.Effects[0].State != EffectUncertain || r.Effects[0].State == EffectVerified {
		t.Fatalf("mismatched read-back became achieved effect: %+v", r.Effects)
	}
}

func TestBanVerificationTargetsTheAddressActuallyBanned(t *testing.T) {
	e, nb, _, _, _, _ := newTestEngine(t)
	alert := mkAlert()
	// The backend accepts both forms and parses the source socket address;
	// dst_ip deliberately differs so the wrong read-back cannot pass.
	alert.Event.Tags["src"] = "[2001:db8::9]:8443"
	alert.Event.Tags["dst_ip"] = "198.51.100.77"
	x := NewExecutor(e)
	var gotTarget string
	x.Verifier = effectVerifierFunc(func(_ context.Context, plan *decision.ActionPlan, _ model.Alert, action, target string) (EffectVerification, error) {
		gotTarget = target
		return EffectVerification{PlanID: plan.PlanID, Action: action, Verified: true, Target: target, Verifier: "nft-readback", EvidenceID: "ban-state-1", ObservedAt: time.Now()}, nil
	})
	r := x.Execute(context.Background(), &decision.ActionPlan{PlanID: "ban-plan", BanRemoteIP: true}, alert)
	if len(nb.calls) != 1 || nb.calls[0] != "ban:2001:db8::9" {
		t.Fatalf("backend did not ban the source address: calls=%v", nb.calls)
	}
	if gotTarget != "network:src_ip:2001:db8::9" || len(r.Effects) != 1 || r.Effects[0].State != EffectVerified || r.Effects[0].Target != "network:src_ip:2001:db8::9" {
		t.Fatalf("verification scope did not match actual ban target: target=%q receipt=%+v", gotTarget, r.Effects)
	}
}

func TestBanVerificationCannotCertifyDestinationAddressInstead(t *testing.T) {
	e, _, _, _, _, _ := newTestEngine(t)
	alert := mkAlert()
	x := NewExecutor(e)
	x.Verifier = effectVerifierFunc(func(_ context.Context, plan *decision.ActionPlan, _ model.Alert, action, _ string) (EffectVerification, error) {
		return EffectVerification{PlanID: plan.PlanID, Action: action, Verified: true, Target: "network:dst_ip:10.20.30.40", Verifier: "nft-readback", EvidenceID: "wrong-target", ObservedAt: time.Now()}, nil
	})
	r := x.Execute(context.Background(), &decision.ActionPlan{PlanID: "ban-plan", BanRemoteIP: true}, alert)
	if len(r.Effects) != 1 || r.Effects[0].State != EffectUncertain {
		t.Fatalf("destination-only read-back certified a source ban: %+v", r.Effects)
	}
}

func TestEffectVerificationBindsPlanActionAndFreshObservationTime(t *testing.T) {
	attempted := time.Now().Add(-time.Second)
	now := time.Now()
	valid := EffectVerification{PlanID: "p", Action: "kill_process", Verified: true, Target: "process:stable", Verifier: "proc-readback", EvidenceID: "readback", ObservedAt: now}
	if err := valid.validate("p", "kill_process", "process:stable", attempted, now); err != nil {
		t.Fatalf("valid verification rejected: %v", err)
	}
	for name, mutate := range map[string]func(*EffectVerification){
		"wrong-plan":           func(v *EffectVerification) { v.PlanID = "other" },
		"wrong-action":         func(v *EffectVerification) { v.Action = "snapshot" },
		"wrong-target":         func(v *EffectVerification) { v.Target = "process:other" },
		"stale-before-attempt": func(v *EffectVerification) { v.ObservedAt = attempted.Add(-time.Nanosecond) },
		"future":               func(v *EffectVerification) { v.ObservedAt = now.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			v := valid
			mutate(&v)
			if err := v.validate("p", "kill_process", "process:stable", attempted, now); err == nil {
				t.Fatal("invalid verification accepted")
			}
		})
	}
}

func TestExecutorNeverPromotesBackendReturnToVerifiedEffect(t *testing.T) {
	e, _, _, _, _, _ := newTestEngine(t)
	r := NewExecutor(e).Execute(context.Background(), &decision.ActionPlan{PlanID: "p", Snapshot: true, ProcKey: "pid=41:start=9001"}, mkAlert())
	if len(r.Ran) != 1 || len(r.Effects) != 1 || r.Effects[0].State != EffectBackendAccepted {
		t.Fatalf("backend success was misrepresented as independently verified: %+v", r)
	}
}

func TestExecutorEvidenceFailurePreventsKill(t *testing.T) {
	signals := 0
	e := New(Config{
		Snapshotter: snapshotFunc(func(int, string, string) (string, error) { return "", errors.New("capture failed") }),
		Quarantine:  enforce.NewQuarantine(func(int, os.Signal) error { signals++; return nil }),
	})
	r := NewExecutor(e).Execute(context.Background(), &decision.ActionPlan{PlanID: "p", Snapshot: true, KillProcess: true}, mkAlert())
	if signals != 0 || len(r.Failed) != 1 || !containsAction(r.Deferred, "kill_process") {
		t.Fatalf("kill ran without evidence: signals=%d result=%+v", signals, r)
	}
}

func TestExecutorChecksCancellationBetweenActions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nb := &mockNetBanner{}
	e := New(Config{NetBanner: nb, Snapshotter: snapshotFunc(func(int, string, string) (string, error) {
		cancel()
		return "snapshot", nil
	})})
	r := NewExecutor(e).Execute(ctx, &decision.ActionPlan{PlanID: "p", Snapshot: true, BanRemoteIP: true}, mkAlert())
	if len(nb.calls) != 0 || !containsAction(r.Ran, "snapshot") || !containsAction(r.Deferred, "ban_remote_ip") {
		t.Fatalf("cancellation ignored after evidence collection: %+v", r)
	}
}

func TestExecutorRejectsInvalidAndExpiredPlans(t *testing.T) {
	for _, plan := range []*decision.ActionPlan{
		{PlanID: "p", Snapshot: true, Score: 101},
		{PlanID: "p", Snapshot: true, ExpiresAt: time.Now().Add(-time.Second)},
	} {
		e, _, _, _, sn, _ := newTestEngine(t)
		r := NewExecutor(e).Execute(context.Background(), plan, mkAlert())
		if sn.calls != 0 || r.Error == "" || !containsAction(r.Deferred, "snapshot") {
			t.Fatalf("invalid or expired plan reached backend: %+v", r)
		}
	}
}

func TestExecutorBaselineAndMonitorGates(t *testing.T) {
	for _, tc := range []struct {
		name                                          string
		monitor, observing, known, eligible, promoted bool
		wantBan                                       bool
	}{
		{name: "monitor", monitor: true},
		{name: "monitor promoted", monitor: true, promoted: true, wantBan: true},
		{name: "observe promoted", observing: true, promoted: true},
		{name: "known unrelated", known: true, wantBan: true},
		{name: "known eligible", known: true, eligible: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nb := &mockNetBanner{}
			cfg := Config{NetBanner: nb, MonitorMode: tc.monitor}
			if tc.eligible {
				cfg.BaselineEligibleRules = []string{"test.rule"}
			}
			if tc.promoted {
				cfg.EnforceRules = []string{"test.rule"}
			}
			a := mkAlert()
			if tc.known {
				a.Event.Tags["baseline_known"] = "true"
			}
			if tc.observing {
				a.Event.Tags["baseline_observing"] = "true"
			}
			plan := &decision.ActionPlan{PlanID: "p", BanRemoteIP: true}
			r := NewExecutor(New(cfg)).Execute(context.Background(), plan, a)
			if (len(nb.calls) == 1) != tc.wantBan || !plan.BanRemoteIP {
				t.Fatalf("unsafe gate or mutated plan: %+v", r)
			}
		})
	}
}

func TestResponsePathsPreserveHardInvariantClass(t *testing.T) {
	for _, planned := range []bool{false, true} {
		nb := &mockNetBanner{}
		e := New(Config{NetBanner: nb, BaselineEligibleRules: []string{"test.rule"}, Policy: Policy{"test.rule": ActionNetBan}})
		a := mkAlert()
		a.Class = 1
		a.Event.Tags["baseline_known"] = "true"
		if planned {
			NewExecutor(e).Execute(context.Background(), &decision.ActionPlan{PlanID: "p", BanRemoteIP: true}, a)
		} else {
			e.OnAlert(a)
		}
		if len(nb.calls) != 1 {
			t.Fatalf("hard invariant suppressed: planner=%v", planned)
		}
	}
}

func TestExecutorRejectsMismatchedAlertProvenance(t *testing.T) {
	e, nb, _, _, _, _ := newTestEngine(t)
	r := NewExecutor(e).Execute(context.Background(), &decision.ActionPlan{PlanID: "p", RuleID: "different.rule", BanRemoteIP: true}, mkAlert())
	if len(nb.calls) != 0 || r.Error == "" {
		t.Fatalf("mismatched alert reached backend: %+v", r)
	}
}
